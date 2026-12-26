"""Every scp site hands ``subprocess.run`` the argv it handed before the site
went through ``scp_cmd`` (conwrt#1099).

``scp_cmd`` builds the remote operand from the address it takes, so a caller
cannot leave the unit out. That refactor must not change a command: for a v4
address each site's argv is byte-identical to what it was when the site wrote
``root@<ip>:`` itself. Each test here drives one site with the unit's address
and the whole scp argv it produced before the change written out in full.
The expectations were written and run green against the unconverted sites
(origin/master 4dac93d6); the conversion then had to leave them green.

Nothing runs: every ``subprocess.run`` is a recorder that returns success, and
a run is stopped right after its scp where what follows needs a unit.

Not pinned here: ``bench_session.switch_put`` (``tests/test_bench_session.py``,
``test_switch_put_sends_exact_scp_argv``), the two overlay uploads and the
EdgeOS stage-2 check in their own test modules (full argv, same reason), and
the ssl and tollgate uploads (``test_ssl_hostside``, ``test_tollgate_resolve``).
"""
from __future__ import annotations

import io
import os
import queue
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

UNIT = "192.0.2.10"
V6 = "fe80::7ac5:7dff:fe13:919c%enp2s0.999"
KEY = "/tmp/unit-key"
# What scp_cmd puts between "scp" and the operands when nothing is overridden.
STD = ["-O", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
       "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]


class _Stopped(Exception):
    """Raised by the recorder to end a run right after its scp."""


class _Recorder:
    """A ``subprocess.run`` that notes each argv and answers success."""

    def __init__(self, stop_after_scp: bool = False) -> None:
        self.calls: list[list[str]] = []
        self.stop_after_scp = stop_after_scp

    def __call__(self, cmd, **kwargs):
        cmd = list(cmd)
        self.calls.append(cmd)
        if self.stop_after_scp and "scp" in cmd:
            raise _Stopped
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    @property
    def scps(self) -> list[list[str]]:
        return [call for call in self.calls if "scp" in call]


def _ok(stdout: str = "") -> SimpleNamespace:
    return SimpleNamespace(returncode=0, stdout=stdout, stderr="")


# ---------------------------------------------------------------- the starters


def test_flash_utils_names_the_unit_in_the_upload(monkeypatch):
    from conwrt import flash_utils

    rec = _Recorder()
    monkeypatch.setattr(flash_utils.subprocess, "run", rec)
    monkeypatch.setattr(flash_utils.os.path, "getsize", lambda path: 1024)
    assert flash_utils._scp_upload(UNIT, "/fw.bin", KEY) == (True, "/tmp/fw.bin")
    assert rec.scps == [["scp", *STD, "-i", KEY, "/fw.bin", f"root@{UNIT}:/tmp/fw.bin"]]


def test_profile_apply_names_the_unit_in_the_package_fallback(monkeypatch):
    from profile import apply as apply_mod

    rec = _Recorder()

    def fake_run(cmd, **kwargs):
        if cmd[0] == "ssh":
            rc = _ok()
            rc.stdout = "DISTRIB_RELEASE='24.10.8'\nDISTRIB_ARCH='aarch64_cortex-a53'\n"
            return rc
        rec.calls.append(list(cmd))
        return _ok()

    monkeypatch.setattr(apply_mod.subprocess, "run", fake_run)
    monkeypatch.setattr(apply_mod, "_download_package_index",
                        lambda base, log: "Package: pkg\nFilename: pkg.ipk\n")
    monkeypatch.setattr(apply_mod.urllib.request, "urlretrieve", lambda url, path: None)
    monkeypatch.setattr(apply_mod.tempfile, "mkdtemp", lambda *a, **k: "/tmp/conwrt-argv-pin")
    monkeypatch.setenv("CONWRT_SSH_PORT", "2222")
    assert apply_mod._scp_install_packages(UNIT, ["pkg"], KEY, lambda *a: None)
    assert rec.scps == [["scp", *STD, "-P", "2222", "-i", KEY,
                         "/tmp/conwrt-argv-pin/pkg.ipk", f"root@{UNIT}:/tmp/"]]


def test_sticker_creds_names_the_unit_in_the_dump(monkeypatch, tmp_path):
    import sticker_creds

    dump = tmp_path / "config2_dump.bin"
    rec = _Recorder(stop_after_scp=True)
    monkeypatch.setattr(sticker_creds, "_find_config2_mtd_index", lambda ip, key=None: "mtd5")
    monkeypatch.setattr(sticker_creds, "run_ssh", lambda *a, **k: _ok())
    monkeypatch.setattr(sticker_creds.tempfile, "mkstemp",
                        lambda **kw: (os.open(os.devnull, os.O_RDONLY), str(dump)))
    monkeypatch.setattr(sticker_creds.subprocess, "run", rec)
    with pytest.raises(_Stopped):
        sticker_creds.dump_and_extract_config2(UNIT, key=KEY)
    assert rec.scps == [["scp", *STD, "-i", KEY, f"root@{UNIT}:/tmp/config2_dump.bin", str(dump)]]


# ------------------------------------------------------------------ EdgeOS


def _edgeos_ctx(state, **profile):
    from conwrt.infrastructure import RecoveryContext
    from flash.context import Timeline

    return RecoveryContext(
        profile=SimpleNamespace(**profile),
        image_path="/img/sysupgrade.tar", interface="en0", pcap_path="/tmp/cap.pcap",
        initramfs_path="/img/initramfs.bin", state=state, timeline=Timeline(),
        _say_fn=MagicMock(), ssh_key_path=KEY)


def test_edgeos_stage1_names_the_unit_with_the_password(monkeypatch):
    from conwrt import handlers_edgeos
    from flash.context import State

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/sshpass")
    monkeypatch.setattr(handlers_edgeos.os.path, "isfile", lambda path: True)
    monkeypatch.setattr(handlers_edgeos.os.path, "getsize", lambda path: 1024)
    rec = _Recorder(stop_after_scp=True)
    monkeypatch.setattr(handlers_edgeos.subprocess, "run", rec)
    ctx = _edgeos_ctx(State.EDGEOS_STAGE1, edgeos_ip=UNIT, edgeos_user="ubnt",
                      edgeos_password="ubnt")
    with pytest.raises(_Stopped):
        handlers_edgeos._handle_edgeos_stage1(ctx, queue.Queue())
    assert rec.scps == [["/usr/bin/sshpass", "-p", "ubnt", "scp", "-O",
                         "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                         "-o", "ConnectTimeout=10",
                         "/img/initramfs.bin", f"ubnt@{UNIT}:/tmp/initramfs.bin"]]


def test_edgeos_stage2_names_the_unit(monkeypatch):
    from conwrt import handlers_edgeos
    from flash.context import State

    monkeypatch.setattr(handlers_edgeos.os.path, "isfile", lambda path: True)
    monkeypatch.setattr(handlers_edgeos.os.path, "getsize", lambda path: 1024)
    rec = _Recorder(stop_after_scp=True)
    monkeypatch.setattr(handlers_edgeos.subprocess, "run", rec)
    ctx = _edgeos_ctx(State.EDGEOS_STAGE2_UPLOADING, openwrt_ip=UNIT)
    with pytest.raises(_Stopped):
        handlers_edgeos._handle_edgeos_stage2_uploading(ctx, queue.Queue())
    assert rec.scps == [["scp", *STD, "-i", KEY,
                         "/img/sysupgrade.tar", f"root@{UNIT}:/tmp/sysupgrade.tar"]]


# ------------------------------------------------------------------ Extreme


def _extreme_ctx():
    from conwrt.infrastructure import RecoveryContext
    from flash.context import State

    return RecoveryContext(
        profile=SimpleNamespace(openwrt_ip=UNIT), image_path="/tmp/test.bin",
        interface="en0", pcap_path="/tmp/test.pcap", _say_fn=MagicMock(),
        state=State.DETECTING, ssh_key_path=KEY)


@pytest.mark.parametrize("sshpass", [None, "/usr/bin/sshpass"])
def test_extreme_download_names_the_unit(monkeypatch, sshpass):
    from conwrt import extreme

    monkeypatch.setattr(shutil, "which", lambda name: sshpass)
    rec = _Recorder()
    monkeypatch.setattr(extreme.subprocess, "run", rec)
    assert extreme._extreme_openwrt_scp_from_remote(
        _extreme_ctx(), "/remote/file", "/local/file").returncode == 0
    if sshpass:
        assert rec.scps == [[sshpass, "-p", "", "scp", "-O", "-o", "StrictHostKeyChecking=no",
                             "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10",
                             f"root@{UNIT}:/remote/file", "/local/file"]]
    else:
        assert rec.scps == [["scp", *STD, "-i", KEY, f"root@{UNIT}:/remote/file", "/local/file"]]


@pytest.mark.parametrize("sshpass", [None, "/usr/bin/sshpass"])
def test_extreme_upload_names_the_unit(monkeypatch, sshpass):
    from conwrt import extreme

    monkeypatch.setattr(shutil, "which", lambda name: sshpass)
    rec = _Recorder()
    monkeypatch.setattr(extreme.subprocess, "run", rec)
    assert extreme._extreme_openwrt_scp_to_remote(
        _extreme_ctx(), "/local/file", "/remote/dest").returncode == 0
    if sshpass:
        assert rec.scps == [[sshpass, "-p", "", "scp", "-O", "-o", "StrictHostKeyChecking=no",
                             "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10",
                             "/local/file", f"root@{UNIT}:/remote/dest"]]
    else:
        assert rec.scps == [["scp", *STD, "-i", KEY, "/local/file", f"root@{UNIT}:/remote/dest"]]


def test_extreme_password_download_names_the_unit(monkeypatch):
    from conwrt import extreme_helpers

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/sshpass")
    rec = _Recorder()
    monkeypatch.setattr(extreme_helpers.subprocess, "run", rec)
    extreme_helpers._scp_with_password(UNIT, "admin", "secret", "/tmp/remote", "/tmp/local",
                                       extra_ssh_options=["-o", "IdentitiesOnly=yes"])
    assert rec.scps == [["/usr/bin/sshpass", "-p", "secret", "scp", "-O",
                         "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                         "-o", "ConnectTimeout=10", "-o", "IdentitiesOnly=yes",
                         f"admin@{UNIT}:/tmp/remote", "/tmp/local"]]


# --------------------------------------------------------------- OEM install


def _image(tmp_path: Path, name: str) -> Path:
    path = tmp_path / name
    path.write_bytes(b"\x00" * 1024)
    return path


def test_oem_sysupgrade_names_the_unit_in_the_image_upload(monkeypatch, tmp_path):
    import flash.oem_handlers as oem

    image = _image(tmp_path, "sysupgrade.bin")
    ctx = SimpleNamespace(image_path=str(image), ssh_key_path=KEY)
    rec = _Recorder(stop_after_scp=True)
    monkeypatch.setattr(oem.subprocess, "run", rec)
    with pytest.raises(_Stopped):
        oem.install_sysupgrade(ctx, UNIT)
    assert rec.scps == [["scp", *STD, "-i", KEY, str(image), f"root@{UNIT}:/tmp/sysupgrade.bin"]]


def test_oem_mtd_write_names_the_unit_in_both_uploads(monkeypatch, tmp_path):
    import flash.oem_handlers as oem

    image = _image(tmp_path, "sysupgrade.bin")
    loader = _image(tmp_path, "loader.bin")
    ctx = SimpleNamespace(image_path=str(image), ssh_key_path=KEY)
    rec = _Recorder()
    monkeypatch.setattr(oem.subprocess, "run", rec)
    assert oem.install_mtd_write(ctx, UNIT)
    assert rec.scps == [
        ["scp", *STD, "-i", KEY, str(loader), f"root@{UNIT}:/tmp/loader.bin"],
        ["scp", *STD, "-i", KEY, str(image), f"root@{UNIT}:/tmp/sysupgrade.bin"],
    ]


# ---------------------------------------------------------------- NOR setup


def test_nor_recovery_names_the_unit_in_the_firmware_upload(monkeypatch):
    from conwrt import cmd_nor_recovery as nor
    from profile.target import MIN_SUPPORTED_RELEASE

    def run_ssh(ip, cmd, **kw):
        if "sha256sum" in cmd:
            return subprocess.CompletedProcess([], 0, stdout=f"{'b' * 64}  nor\n", stderr="")
        if "fw_printenv" in cmd:
            name = cmd.split()[1]
            return subprocess.CompletedProcess([], 0, stdout=f"{name}=x\n", stderr="")
        return subprocess.CompletedProcess([], 0, stdout="ok", stderr="")

    rec = _Recorder()

    def fake_run(cmd, **kwargs):
        if cmd[0] == "ssh":
            rec.calls.append(list(cmd))
            stdout = "glinet,gl-ar300m-nand" if "board_name" in cmd[-1] else "SSH_OK"
            return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")
        return rec(cmd, **kwargs)

    NOR_URL = f"https://example.com/releases/{MIN_SUPPORTED_RELEASE}/nor.bin"
    model = {
        "id": "glinet-gl-ar300m-nand", "vendor": "GL.iNet", "description": "GL-AR300M (NAND)",
        "openwrt": {"device": "glinet,gl-ar300m-nand", "default_ip": UNIT},
        "nor_recovery": {
            # The URL names the release of its image, as the real model's does
            # (releases/<x>/): the setup judges that release against the
            # minimum before anything is downloaded, and refuses a URL that
            # names none. Not this test's subject — the scp argv below is.
            "nor_firmware": {"url": NOR_URL, "sha256": "b" * 64,
                             "mtd_partition": "nor_firmware", "description": "nor"},
            "boot_env": {"boot_dev": "on"}, "boot_method": {"recommended": "bootcount"},
            "requires_kmod_mtd_rw": True, "mtd_rw_module_param": "i_want_a_brick=1",
            "post_setup_verification": {},
        },
    }
    monkeypatch.setattr(nor, "load_model", lambda model_id: model)
    monkeypatch.setattr(nor, "_detect_ssh_key_path", lambda: KEY)
    monkeypatch.setattr(nor, "check_ssh", lambda *a, **k: True)
    monkeypatch.setattr(nor, "run_ssh", run_ssh)
    monkeypatch.setattr(nor, "sha256_file", lambda path: "b" * 64)
    monkeypatch.setattr(nor, "poll_until", lambda *a, **k: True)
    monkeypatch.setattr(nor, "say", lambda msg: None)
    monkeypatch.setattr(nor, "log", lambda msg: None)
    monkeypatch.setattr(nor.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(nor.os, "makedirs", lambda *a, **k: None)
    monkeypatch.setattr(nor.urllib.request, "urlretrieve", lambda url, path: None)
    monkeypatch.setattr(nor.subprocess, "run", fake_run)
    args = SimpleNamespace(model_id="glinet-gl-ar300m-nand", ip=UNIT, dry_run=False,
                           i_want_a_brick=True, skip_uboot=True, no_voice=True)
    assert nor.cmd_setup_nor_recovery(args) == 0
    assert rec.scps == [["scp", "-O", "-o", "StrictHostKeyChecking=no",
                         "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes",
                         "-i", KEY, "/tmp/nor-firmware.bin", f"root@{UNIT}:/tmp/nor-firmware.bin"]]


# ------------------------------------------------------------------ eSIM bundle


@pytest.mark.parametrize(
    "address, target",
    [
        (UNIT, f"root@{UNIT}"),
        (V6, f"root@[{V6}]"),
    ],
)
def test_esim_bundle_names_the_unit(monkeypatch, address, target):
    from conwrt import cmd_esim_bundle

    rec = _Recorder(stop_after_scp=True)
    monkeypatch.setattr(cmd_esim_bundle.subprocess, "run", rec)
    with pytest.raises(_Stopped):
        cmd_esim_bundle._scp_and_install(address, "/bundles/lpac-bundle.tar.gz")
    assert rec.scps == [["scp", "-O", "-o", "StrictHostKeyChecking=no",
                         "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10",
                         "/bundles/lpac-bundle.tar.gz", f"{target}:/tmp/lpac-bundle.tar.gz"]]


# -------------------------------------------------------------------- bench


def test_bench_switch_download_names_the_unit(monkeypatch):
    import bench_switch

    rec = _Recorder()
    monkeypatch.setattr(bench_switch.subprocess, "run", rec)
    assert bench_switch.scp_from(UNIT, "/remote/cfg", "/local/cfg") == 0
    assert rec.scps == [["scp", "-O", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
                         "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                         f"root@{UNIT}:/remote/cfg", "/local/cfg"]]


def test_bench_switch_poe_install_names_the_unit(monkeypatch, tmp_path):
    import bench_switch

    (tmp_path / "artifacts").mkdir()
    with tarfile.open(tmp_path / "artifacts" / "overlay-upper.tar.gz", "w:gz") as tar:
        info = tarfile.TarInfo("upper/usr/bin/realtek-poe")
        info.size = 3
        tar.addfile(info, io.BytesIO(b"bin"))
    monkeypatch.setattr(bench_switch, "ssh", lambda host, cmd, **kw: (0, ""))
    rec = _Recorder(stop_after_scp=True)
    monkeypatch.setattr(bench_switch.subprocess, "run", rec)
    with pytest.raises(_Stopped):
        bench_switch.cmd_install_poe(UNIT, tmp_path / "artifacts")
    (scp,) = rec.scps
    assert scp[:-2] == ["scp", "-O", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                        "-o", "UserKnownHostsFile=/dev/null"]
    assert scp[-2].endswith("/upper/usr/bin/realtek-poe")
    assert scp[-1] == f"root@{UNIT}:/usr/bin/realtek-poe"


def test_bench_tollgate_names_the_unit():
    import bench_tollgate

    assert bench_tollgate._dut_scp(SimpleNamespace(dut_ip=UNIT), "/img.fit", "/tmp/img.fit") == [
        "scp", "-O", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "/img.fit", f"root@{UNIT}:/tmp/img.fit"]


def test_lab_registry_names_the_exporter_host_without_a_user(monkeypatch):
    import lab_registry

    rec = _Recorder()
    monkeypatch.setattr(lab_registry, "sh", lambda cmd, timeout=60: (rec.calls.append(list(cmd)), _ok(stdout="labgrid-exporter"))[1])
    monkeypatch.setattr(lab_registry, "cmd_emit_exporter", lambda cfg: "places: {}\n")
    cfg = {"labgrid": {"exporter": {"host": "exporter.example", "config": "~/labgrid.yaml"}}}
    assert lab_registry.cmd_deploy_exporter(cfg) == 0
    (scp,) = rec.scps
    assert scp[:2] == ["scp", "-q"]
    assert scp[-1] == "exporter.example:~/labgrid.yaml.new"
    assert len(scp) == 4 and scp[2].startswith(tempfile.gettempdir())


def test_dut_recover_names_the_rig(monkeypatch, capsys):
    import dut_recover

    rec = _Recorder()

    def fake_ssh(rig, cmd, timeout=60, check=True):
        if "alias-ok" in cmd:
            return "alias-ok"
        if "dut-flash.log" in cmd:
            return "UPLOAD DONE"
        return "200" if "http_code" in cmd else ""

    monkeypatch.setattr(dut_recover, "run", lambda cmd, **kw: (rec(cmd, **kw), "")[1])
    monkeypatch.setattr(dut_recover, "ssh", fake_ssh)
    monkeypatch.setattr(dut_recover.time, "sleep", lambda seconds: None)
    monkeypatch.setattr("sys.argv", ["dut_recover.py", "--model-id", "dlink-covr-x1860-a1",
                                     "--rig", "root@rig.example", "--image", "fake.bin"])
    dut_recover.main()
    assert rec.scps == [["scp", "-O", "-q", "-o", "StrictHostKeyChecking=no",
                         "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10",
                         "fake.bin", "root@rig.example:/tmp/dut-recovery.bin"]]


# ------------------------------------------------------------------- fieldlab


@pytest.mark.parametrize("bind", ["", "10.0.0.9"])
def test_forensics_names_the_unit(monkeypatch, bind):
    from fieldlab import forensics_cmd

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/sshpass")
    rec = _Recorder()
    monkeypatch.setattr(forensics_cmd.subprocess, "run", rec)
    assert forensics_cmd._scp_pass(UNIT, "pw", "/etc/x", "/tmp/y", bind=bind).returncode == 0
    expected = ["/usr/bin/sshpass", "-p", "pw", "scp", "-O", "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null"]
    if bind:
        expected += ["-o", f"BindAddress={bind}"]
    assert rec.scps == [expected + [f"root@{UNIT}:/etc/x", "/tmp/y"]]


# -------------------------------------------------------------------- Pi netboot


def test_pi_eeprom_names_the_unit(monkeypatch, tmp_path):
    import pi_eeprom

    for name in ("recovery.bin", "pieeprom.upd", "pieeprom.sig"):
        (tmp_path / name).write_bytes(b"\x00" * 8)
    monkeypatch.setattr(pi_eeprom, "verify_push_target", lambda router, mac: None)
    rec = _Recorder()
    monkeypatch.setattr(subprocess, "run", rec)
    args = SimpleNamespace(package_dir=str(tmp_path), router=UNIT, tftp_root="/srv/tftp",
                           expect_mac=None)
    assert pi_eeprom.cmd_push(args) == 0
    assert rec.scps == [["scp", "-O", "-o", "BatchMode=yes", str(tmp_path / "recovery.bin"),
                         str(tmp_path / "pieeprom.upd"), str(tmp_path / "pieeprom.sig"),
                         f"root@{UNIT}:/srv/tftp/"]]


def test_pi_netboot_names_the_unit(monkeypatch, tmp_path):
    import pi_netboot

    rec = _Recorder()
    monkeypatch.setattr(subprocess, "run", rec)
    pi_netboot.scp_files_to(UNIT, [Path("/a"), Path("/b")], "/tftp")
    (tmp_path / "b").write_text("b")
    (tmp_path / "a").write_text("a")
    assert pi_netboot.subprocess_scp_tree(tmp_path, UNIT, "/boot").returncode == 0
    assert rec.scps == [
        ["scp", "-O", "-o", "BatchMode=yes", "/a", "/b", f"root@{UNIT}:/tftp/"],
        ["scp", "-O", "-o", "BatchMode=yes", "-r", str(tmp_path / "a"), str(tmp_path / "b"),
         f"root@{UNIT}:/boot/"],
    ]


# ----------------------------------------------------------------- use cases


def test_configurationwizzard_names_the_unit(monkeypatch, tmp_path):
    from use_cases import configurationwizzard as cw

    (tmp_path / "package.json").write_text("{}")
    rec: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        if "scp" in cmd:
            rec.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert cw.deploy_configurationwizzard(UNIT, ssh_key=KEY, source_dir=str(tmp_path))
    remote = f"root@{UNIT}:"
    assert rec == [
        ["scp", "-O", "-i", KEY, "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=/dev/null", "-r",
         os.path.join(str(tmp_path), "dist", "admin") + "/.", remote + "/www/net4sats/"],
        ["scp", "-O", "-i", KEY, "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=/dev/null", "-r",
         os.path.join(str(tmp_path), "dist", "portal") + "/.",
         remote + "/etc/tollgate/net4sats-captive-portal-site/"],
        ["scp", "-O", "-i", KEY, "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=/dev/null", "-r",
         os.path.join(str(tmp_path), "openwrt/rpcd/tollgate"), remote + "/usr/libexec/rpcd/tollgate"],
        ["scp", "-O", "-i", KEY, "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=/dev/null", "-r",
         os.path.join(str(tmp_path), "openwrt/rpcd/tollgate_acl.json"),
         remote + "/usr/share/rpcd/acl.d/tollgate.json"],
        ["scp", "-O", "-i", KEY, "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=/dev/null", "-r",
         os.path.join(str(tmp_path), "openwrt/files/etc/config/uhttpd_net4sats"),
         remote + "/etc/config/uhttpd_net4sats"],
    ]
