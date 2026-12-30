"""#1389 — the VM fixture's image prep is per-session: a mount point of its own,
the unmount in a `finally`, and nothing at a path another session shares.

The conftest module is loaded via spec_from_file_location, as
tests/test_integration_prebake_retry.py does it; every command the fixture
would run is answered by a fake, so nothing here mounts, downloads or boots.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

_spec = importlib.util.spec_from_file_location(
    "intg_conftest_isolation", Path(__file__).parent / "integration" / "conftest.py")
intg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(intg)


class FakeHost:
    """Answers the fixture's commands the way a host would, and remembers them.

    A command whose text contains a word of `fail_on` exits 1. `on_body` runs
    while the image is mounted — the prep's body script is "running"."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.fail_on: tuple[str, ...] = ()
        self.on_body = None
        self.loops = 0

    def run(self, cmd, capture_output=True, text=True, timeout=None, check=False, *_args, **_kw):
        cmd = [str(c) for c in cmd]
        self.calls.append(cmd)
        out = err = ""
        rc = 0
        if cmd[:3] == ["sudo", "losetup", "-fP"]:
            self.loops += 1
            out = f"/dev/loop{self.loops}\n"
        elif cmd[0] == "ssh-keygen":
            key = Path(cmd[cmd.index("-f") + 1])
            key.write_text("fake\n")
            key.with_suffix(".pub").write_text("ssh-ed25519 AAAA fake\n")
        elif cmd[:2] == ["qemu-img", "create"]:
            Path(cmd[-1]).write_bytes(b"overlay")
        elif cmd[0] == "gunzip":
            gz = Path(cmd[-1])
            gz.unlink()
            gz.with_name(gz.name[:-len(".gz")]).write_bytes(b"image")
        refused = [w for w in self.fail_on if w in " ".join(cmd)]
        if refused:
            rc, err = 1, f"fake: {refused[0]} refused\n"
        if "NETCFG" in " ".join(cmd) and self.on_body is not None:
            self.on_body()
        return SimpleNamespace(returncode=rc, stdout=out, stderr=err)

    def of(self, *words: str) -> list[list[str]]:
        """The recorded commands that start with *words*."""
        return [c for c in self.calls if c[:len(words)] == list(words)]

    @property
    def text(self) -> str:
        return "\n".join(" ".join(c) for c in self.calls)


@pytest.fixture()
def host(monkeypatch: pytest.MonkeyPatch) -> FakeHost:
    fake = FakeHost()
    monkeypatch.setattr(intg.subprocess, "run", fake.run)
    return fake


@pytest.fixture()
def paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """The fixture's files live under tmp_path, never in the checkout."""
    for name, rel in {
        "VM_IMAGE": "img/.openwrt.img", "VM_BASE": "img/base.qcow2", "VM_OVERLAY": "img/overlay.qcow2",
        "VM_PIDFILE": "img/vm.pid", "SERIAL_LOG": "img/serial.log", "SSH_KEY": "img/.vm_ssh_key",
        "DIGEST_SIDECAR": "img/.openwrt.img.sha256-x", "ARCHIVE_DIGEST_SIDECAR": "img/.openwrt.img.sha256-archive-x",
    }.items():
        monkeypatch.setattr(intg, name, tmp_path / rel)
    (tmp_path / "img").mkdir()
    (tmp_path / "img" / "base.qcow2").write_bytes(b"base")
    monkeypatch.setattr(intg, "PREBAKE_PACKAGES", [])
    monkeypatch.setattr(intg, "PREBAKE_DIR", tmp_path / "prebake")
    monkeypatch.delenv("CONWRT_EVIDENCE_DIR", raising=False)
    return tmp_path


def _image(tmp_path: Path) -> Path:
    image = tmp_path / "img" / ".openwrt.img"
    image.write_bytes(b"image")
    return image


def _work_dir(tmp_path: Path, name: str = "session") -> Path:
    work_dir = tmp_path / name
    work_dir.mkdir()
    return work_dir


def _stamp(image: Path) -> Path:
    return image.with_name(image.name + f".prepped-{intg.OPENWRT_VERSION}")


def _mount_points(host: FakeHost) -> list[str]:
    """The distinct points the prep tried to mount at, in order."""
    return list(dict.fromkeys(c[3] for c in host.of("sudo", "mount")))


def forget_image_cache() -> None:
    """What another checkout (or a version bump) looks like: the image must be
    prepared again."""
    for stale in (intg.DIGEST_SIDECAR, intg.VM_BASE, _stamp(intg.VM_IMAGE)):
        stale.unlink(missing_ok=True)


def test_the_image_is_mounted_at_a_fresh_directory_under_the_session_dir(
        host: FakeHost, paths: Path, tmp_path: Path) -> None:
    work_dir = _work_dir(tmp_path)

    intg._prepare_image(_image(tmp_path), work_dir)

    (mount,) = _mount_points(host)
    assert Path(mount).parent == work_dir and Path(mount).name.startswith("conwrt-owrt-")
    assert "/mnt/owrt" not in host.text, "no fixed, shared mount point anywhere"
    assert host.of("sudo", "umount", mount), "unmounted after the prep"
    assert host.of("sudo", "losetup", "-d", "/dev/loop1"), "the loop device is detached"
    assert not Path(mount).exists(), "the mount point is removed once it is empty"
    assert _stamp(_image(tmp_path)).exists()


def test_without_a_session_dir_the_mount_point_is_still_fresh_and_under_the_temp_dir(
        host: FakeHost, paths: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "sys").mkdir()
    monkeypatch.setattr(intg.tempfile, "tempdir", str(tmp_path / "sys"))

    intg._prepare_image(_image(tmp_path))

    (mount,) = _mount_points(host)
    assert Path(mount).parent == tmp_path / "sys" and not Path(mount).exists()


def test_two_preps_mount_at_two_points_never_at_the_same_one(host: FakeHost, paths: Path, tmp_path: Path) -> None:
    intg._prepare_image(_image(tmp_path), _work_dir(tmp_path, "a"))
    intg._prepare_image(_image(tmp_path).with_name("other.img"), _work_dir(tmp_path, "b"))

    first, second = _mount_points(host)
    assert first != second
    assert host.of("sudo", "umount", first) and host.of("sudo", "umount", second)
    assert host.of("sudo", "losetup", "-d") == [["sudo", "losetup", "-d", "/dev/loop1"],
                                                ["sudo", "losetup", "-d", "/dev/loop2"]]


def test_a_prep_that_dies_half_way_unmounts_what_it_mounted_and_detaches(
        host: FakeHost, paths: Path, tmp_path: Path, capsys) -> None:
    host.fail_on = ("NETCFG",)
    with pytest.raises(pytest.fail.Exception, match="Image preparation failed: fake: NETCFG refused"):
        intg._prepare_image(_image(tmp_path), _work_dir(tmp_path))

    (mount,) = _mount_points(host)
    assert host.of("sudo", "umount", mount), "the finally unmounts the prep's own mount point"
    assert host.of("sudo", "losetup", "-d", "/dev/loop1"), "and detaches the loop device"
    assert not Path(mount).exists()
    assert not _stamp(_image(tmp_path)).exists(), "not stamped as prepped"
    assert "Warning" not in capsys.readouterr().out, "the cleanup itself had nothing to report"


def test_a_mount_that_fails_detaches_the_loop_and_unmounts_nothing(
        host: FakeHost, paths: Path, tmp_path: Path) -> None:
    host.fail_on = ("sudo mount /dev/loop1p",)

    with pytest.raises(pytest.fail.Exception, match=r"Image preparation failed \(mount /dev/loop1 at "):
        intg._prepare_image(_image(tmp_path), _work_dir(tmp_path))

    assert host.of("sudo", "umount") == [], "nothing was mounted, so nothing is unmounted"
    assert host.of("sudo", "losetup", "-d") == [["sudo", "losetup", "-d", "/dev/loop1"]]
    (mount,) = _mount_points(host)
    assert not Path(mount).exists(), "the mount point is removed again"
    assert not any("NETCFG" in " ".join(c) for c in host.calls), "the image is not written"
    assert not _stamp(_image(tmp_path)).exists()


def test_a_losetup_that_fails_names_the_image_and_mounts_nothing(host: FakeHost, paths: Path, tmp_path: Path) -> None:
    host.fail_on = ("losetup -fP",)
    work_dir = _work_dir(tmp_path)

    with pytest.raises(pytest.fail.Exception, match="Image preparation failed \\(losetup"):
        intg._prepare_image(_image(tmp_path), work_dir)

    assert _mount_points(host) == [] and host.of("sudo", "losetup", "-d") == []
    assert list(work_dir.iterdir()) == [], "the mount point is removed again"


def test_an_unmount_that_fails_fails_the_prep_and_names_what_is_left(
        host: FakeHost, paths: Path, tmp_path: Path) -> None:
    host.fail_on = ("umount",)

    with pytest.raises(pytest.fail.Exception, match=r"Image preparation failed \(cleanup\): .* still mounted"):
        intg._prepare_image(_image(tmp_path), _work_dir(tmp_path))

    assert host.of("sudo", "losetup", "-d") == [["sudo", "losetup", "-d", "/dev/loop1"]], "the detach is still tried"
    assert not _stamp(_image(tmp_path)).exists(), "a prep that could not be unmounted is not stamped"


def test_a_failed_prep_whose_unmount_also_fails_reports_the_prep(
        host: FakeHost, paths: Path, tmp_path: Path, capsys) -> None:
    host.fail_on = ("NETCFG", "umount")

    with pytest.raises(pytest.fail.Exception, match="Image preparation failed: fake: NETCFG refused"):
        intg._prepare_image(_image(tmp_path), _work_dir(tmp_path))

    (mount,) = _mount_points(host)
    out = capsys.readouterr().out
    assert "Warning" in out and "still mounted" in out and mount in out, "the leftover is said, after the failure that caused it"


def boot(host: FakeHost, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, port: int):
    """One `openwrt_vm` session, started the way pytest would start it; the
    generator comes back alive (`.close()` is the teardown)."""
    monkeypatch.setattr(intg, "_vm_layer_supported", lambda: True)
    monkeypatch.setattr(intg, "_available", lambda cmd: True)
    monkeypatch.setattr(intg, "_udp_port_free", lambda port: True)
    monkeypatch.setattr(intg, "_ssh", lambda cmd, timeout=30: SimpleNamespace(returncode=0, stdout="", stderr=""))
    monkeypatch.setattr(intg, "_download_and_verify_archive", lambda: _archive(tmp_path))
    monkeypatch.setattr(intg, "SSH_PORT", port)
    monkeypatch.delenv("CONWRT_SSH_STUB_LOG", raising=False)  # the unit tier's egress stub is on PATH here
    sessions = tmp_path / "sessions"

    def mktemp(label: str) -> Path:
        work_dir = sessions / name / (label + "0")
        work_dir.mkdir(parents=True)
        return work_dir

    gen = intg.openwrt_vm.__wrapped__(SimpleNamespace(mktemp=mktemp))
    next(gen)
    return gen


def _archive(tmp_path: Path) -> Path:
    gz = intg.VM_IMAGE.with_name(intg.VM_IMAGE.name + ".gz")
    gz.write_bytes(b"gz")
    return gz


def test_two_sessions_prepare_at_distinct_mount_points_under_their_own_dirs(
        host: FakeHost, paths: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    a = boot(host, tmp_path, monkeypatch, "a", port=2222)
    mounts_a = _mount_points(host)
    forget_image_cache()
    host.calls.clear()
    b = boot(host, tmp_path, monkeypatch, "b", port=2223)
    mounts_b = _mount_points(host)

    assert len(mounts_a) == len(mounts_b) == 1 and mounts_a != mounts_b
    assert [Path(m).parents[1] for m in mounts_a + mounts_b] == [
        tmp_path / "sessions" / "a", tmp_path / "sessions" / "b"], "each under its own session's directory"
    assert "/mnt/owrt" not in host.text
    a.close()
    b.close()


def test_session_a_teardown_while_b_is_mounted_touches_only_a(
        host: FakeHost, paths: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    a = boot(host, tmp_path, monkeypatch, "a", port=2222)
    forget_image_cache()
    host.calls.clear()
    seen: dict[str, object] = {}

    def a_tears_down_while_b_is_mounted() -> None:
        (mount_b,) = _mount_points(host)
        seen["b mount point"] = mount_b
        recorded = len(host.calls)
        a.close()
        seen["b mount point still there"] = Path(mount_b).is_dir()
        seen["commands of a's teardown"] = [c for c in host.calls[recorded:]]

    host.on_body = a_tears_down_while_b_is_mounted
    b = boot(host, tmp_path, monkeypatch, "b", port=2223)

    mount_b = seen["b mount point"]
    assert seen["b mount point still there"] is True
    assert seen["commands of a's teardown"] == [], "A's teardown issues no mount, unmount or detach at all"
    assert host.of("sudo", "umount", mount_b), "B unmounts its own"
    assert host.of("sudo", "losetup", "-d") == [["sudo", "losetup", "-d", "/dev/loop2"]], "and detaches its own"
    b.close()
