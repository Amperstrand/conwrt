"""#1389 — the VM fixture's image prep is per-session: a mount point of its own,
the unmount in a `finally`, a package directory of its own with downloads
renamed into place, forwards on loopback, and nothing at a path another
session shares.

The conftest module is loaded via spec_from_file_location, as
tests/test_integration_prebake_retry.py does it; every command the fixture
would run is answered by a fake, so nothing here mounts, downloads or boots.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

_spec = importlib.util.spec_from_file_location(
    "intg_conftest_isolation", Path(__file__).parent / "integration" / "conftest.py")
intg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(intg)

import vm_port  # noqa: E402 — scripts/, on sys.path since the conftest was loaded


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
    monkeypatch.delenv("CONWRT_VM_PREBAKE_DIR", raising=False)
    return tmp_path


def _image(tmp_path: Path) -> Path:
    image = tmp_path / "img" / ".openwrt.img"
    image.write_bytes(b"image")
    return image


def _work_dir(tmp_path: Path, name: str = "session") -> Path:
    """A session's scratch directory, its package directory fetched into
    (nothing to fetch: PREBAKE_PACKAGES is empty under `paths`)."""
    work_dir = tmp_path / name
    work_dir.mkdir()
    intg._download_prebake_packages(work_dir)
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
    intg._download_prebake_packages()  # the pinned module directory stands in for a session's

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
    assert list(work_dir.iterdir()) == [work_dir / "prebake"], "the mount point is removed again"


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


FEED = "https://feeds.invalid/base"
APK = "iperf3-1.0-r0.apk"


class FakeCurl:
    """`curl -sfL -o <file> <url>` writes the file in two chunks; raises
    `raise_with` between them when set. Remembers what the directory looked
    like at that moment."""

    def __init__(self) -> None:
        self.targets: list[str] = []
        self.raise_with: BaseException | None = None
        self.mid_write: dict[str, object] = {}

    def install(self, monkeypatch: pytest.MonkeyPatch, final: Path) -> FakeCurl:
        def run(cmd, *_args, **_kw):
            assert cmd[:4] == ["curl", "-sfL", "-o", cmd[3]], cmd
            target = Path(cmd[3])
            self.targets.append(str(target))
            target.write_bytes(b"PK")
            self.mid_write = {
                "final name exists": final.exists(),
                "directory": sorted(p.name for p in final.parent.iterdir()),
            }
            if self.raise_with is not None:
                raise self.raise_with
            target.write_bytes(b"PKG")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(intg.subprocess, "run", run)
        return self


def _fetch(folder: Path) -> str | None:
    return intg._prebake_fetch("iperf3", {FEED: {APK: FEED + "/" + APK}}, [FEED], folder)


def test_a_download_lands_under_a_temp_name_and_is_renamed_whole(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(intg, "PREBAKE_ATTEMPTS", 1)
    folder = tmp_path / "dl"
    folder.mkdir()
    final = folder / APK
    curl = FakeCurl().install(monkeypatch, final)

    assert _fetch(folder) == APK

    (target,) = curl.targets
    assert Path(target).parent == folder and not Path(target).name.endswith(".apk"), "a temp name, same directory"
    assert curl.mid_write == {"final name exists": False, "directory": [Path(target).name]},         "half-way through the download the final name is not on disk"
    assert sorted(p.name for p in folder.iterdir()) == [APK], "the temp name is gone"
    assert final.read_bytes() == b"PKG"


def test_a_download_that_dies_mid_write_leaves_nothing_under_the_final_name(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(intg, "PREBAKE_ATTEMPTS", 1)
    folder = tmp_path / "dl"
    folder.mkdir()
    curl = FakeCurl().install(monkeypatch, folder / APK)
    curl.raise_with = intg.subprocess.TimeoutExpired(cmd="curl", timeout=120)

    with pytest.raises(intg.PrebakeFetchError) as caught:
        _fetch(folder)

    assert (caught.value.name, caught.value.rc, caught.value.size) == (APK, -1, 2)
    assert curl.mid_write["final name exists"] is False
    assert list(folder.iterdir()) == [], "neither the final name nor the temp one is left"


def test_the_prep_dir_is_the_session_s_own(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("CONWRT_VM_PREBAKE_DIR", raising=False)

    assert intg._prebake_dir(tmp_path / "a") == tmp_path / "a" / "prebake"
    assert intg._prebake_dir(tmp_path / "b") == tmp_path / "b" / "prebake"
    assert intg.PREBAKE_DIR is None, "no shared default: /tmp/conwrt-prebake is gone"


def test_conwrt_vm_prebake_dir_wins_and_must_be_absolute(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("CONWRT_VM_PREBAKE_DIR", str(tmp_path / "shared"))
    assert intg._prebake_dir(tmp_path / "a") == tmp_path / "shared", "the variable wins over the session's directory"

    monkeypatch.setenv("CONWRT_VM_PREBAKE_DIR", "conwrt-prebake")
    with pytest.raises(RuntimeError, match="CONWRT_VM_PREBAKE_DIR='conwrt-prebake' must be an absolute path"):
        intg._prebake_dir(tmp_path / "a")

    monkeypatch.setenv("CONWRT_VM_PREBAKE_DIR", "   ")
    assert intg._prebake_dir(tmp_path / "a") == tmp_path / "a" / "prebake", "blank is unset"


def test_with_no_variable_and_no_session_dir_there_is_no_shared_default(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("CONWRT_VM_PREBAKE_DIR", raising=False)
    monkeypatch.setattr(intg, "PREBAKE_DIR", None)

    with pytest.raises(RuntimeError, match="#1389"):
        intg._prebake_dir()
    with pytest.raises(RuntimeError, match="no prebake directory"):
        intg._download_prebake_packages()
    assert list(tmp_path.iterdir()) == []


def test_the_prep_reads_apks_from_the_session_s_prep_dir(host: FakeHost, paths: Path, tmp_path: Path) -> None:
    work_dir = _work_dir(tmp_path)

    intg._prepare_image(_image(tmp_path), work_dir)

    script = next(" ".join(c) for c in host.calls if "NETCFG" in " ".join(c))
    assert f"ls {work_dir / 'prebake'}/$pkg*.apk" in script
    assert "/tmp/conwrt-prebake" not in host.text


def test_a_prep_dir_that_cannot_be_created_refuses_before_anything_is_mounted(
        host: FakeHost, paths: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    blocker = tmp_path / "not-a-dir"
    blocker.write_bytes(b"")
    monkeypatch.setenv("CONWRT_VM_PREBAKE_DIR", str(blocker / "prebake"))
    work_dir = tmp_path / "session"
    work_dir.mkdir()

    with pytest.raises(NotADirectoryError):
        intg._download_prebake_packages(work_dir)
    assert host.calls == [], "no losetup, no mount, no download"

    with pytest.raises(pytest.fail.Exception, match="Image preparation refused: prebake directory"):
        intg._prepare_image(_image(tmp_path), work_dir)
    assert host.of("sudo") == [], "nothing attached or mounted"

    with pytest.raises(NotADirectoryError):
        boot(host, tmp_path, monkeypatch, "c", port=2224)
    assert host.of("sudo") == [] and host.of("qemu-system-x86_64") == [], "the fixture refuses before any of it"


def boot(host: FakeHost, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, port: int,
         listening: set[int] | None = None):
    """One `openwrt_vm` session, started the way pytest would start it; the
    generator comes back alive (`.close()` is the teardown). `listening` is
    what the host has on its ports as far as require_free is told."""
    taken = set() if listening is None else listening
    monkeypatch.setattr(vm_port, "port_bound", lambda p, host="127.0.0.1": p in taken)
    monkeypatch.setattr(intg, "_vm_layer_supported", lambda: True)
    monkeypatch.setattr(intg, "_available", lambda cmd: True)
    monkeypatch.setattr(intg, "_udp_port_free", lambda port: True)
    monkeypatch.setattr(intg, "_ssh", lambda cmd, timeout=30: SimpleNamespace(returncode=0, stdout="", stderr=""))
    monkeypatch.setattr(intg, "_download_and_verify_archive", lambda: _archive(tmp_path))
    monkeypatch.setattr(intg, "SSH_PORT", port)
    monkeypatch.delenv("CONWRT_SSH_STUB_LOG", raising=False)  # the unit tier's egress stub is on PATH here
    sessions = tmp_path / "sessions"

    def mktemp(label: str) -> Path:
        """tmp_path_factory.mktemp: a numbered directory under the session's."""
        mine = sessions / name
        number = len(list(mine.glob(label + "*"))) if mine.exists() else 0
        work_dir = mine / f"{label}{number}"
        work_dir.mkdir(parents=True)
        return work_dir

    gen = intg.openwrt_vm.__wrapped__(SimpleNamespace(mktemp=mktemp))
    next(gen)
    return gen


def forwards(host: FakeHost) -> list[str]:
    """The forwards of the -netdev argument the fixture last gave QEMU."""
    qemu = host.of("qemu-system-x86_64")[-1]
    netdev = next(c for c in qemu if c.startswith("user,id=net0"))
    return [c for c in netdev.split(",") if c.startswith("hostfwd=")]


def test_the_forwards_bind_loopback_by_default(
        host: FakeHost, paths: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CONWRT_VM_HOSTFWD_BIND", raising=False)

    gen = boot(host, tmp_path, monkeypatch, "a", port=2222)

    assert intg.SSH_HOST == intg.HOSTFWD_BIND == "127.0.0.1"
    assert forwards(host) == ["hostfwd=tcp:127.0.0.1:2222-:22", "hostfwd=udp:127.0.0.1:51820-:51820"]
    gen.close()


def test_conwrt_vm_hostfwd_bind_is_an_explicit_opt_in(
        host: FakeHost, paths: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CONWRT_VM_HOSTFWD_BIND", raising=False)
    assert intg.bind_from_env("CONWRT_VM_HOSTFWD_BIND", "127.0.0.1") == "127.0.0.1", "unset is loopback"

    monkeypatch.setenv("CONWRT_VM_HOSTFWD_BIND", " 0.0.0.0 ")
    assert intg.bind_from_env("CONWRT_VM_HOSTFWD_BIND", "127.0.0.1") == "0.0.0.0", "every interface, said explicitly"
    monkeypatch.setattr(intg, "HOSTFWD_BIND", "0.0.0.0")
    gen = boot(host, tmp_path, monkeypatch, "a", port=2222)
    assert forwards(host) == ["hostfwd=tcp:0.0.0.0:2222-:22", "hostfwd=udp:0.0.0.0:51820-:51820"], "the old bind, on request"
    gen.close()

    for bad, why in (("all-interfaces", "is not an IP address"), ("::", "is not an IPv4 address")):
        monkeypatch.setenv("CONWRT_VM_HOSTFWD_BIND", bad)
        with pytest.raises(RuntimeError, match=re.escape(f"CONWRT_VM_HOSTFWD_BIND={bad!r} {why}")):
            intg.bind_from_env("CONWRT_VM_HOSTFWD_BIND", "127.0.0.1")


def test_the_udp_probe_binds_the_forward_s_address_and_no_other(monkeypatch: pytest.MonkeyPatch) -> None:
    bound: list[tuple[str, int]] = []
    busy: set[int] = {51820}

    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def bind(self, address):
            bound.append(address)
            if address[1] in busy:
                raise OSError(98, "Address already in use")

    monkeypatch.setattr(intg.socket, "socket", lambda *_a, **_k: FakeSocket())

    assert intg._udp_port_free(51820) is False
    assert intg._udp_port_free(51821) is True
    monkeypatch.setattr(intg, "HOSTFWD_BIND", "0.0.0.0")
    intg._udp_port_free(51822)
    assert bound == [("127.0.0.1", 51820), ("127.0.0.1", 51821), ("0.0.0.0", 51822)], "the address QEMU binds, and no other"


def test_two_sessions_take_distinct_ports_through_require_free_and_both_bind_loopback(
        host: FakeHost, paths: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    listening: set[int] = set()
    a = boot(host, tmp_path, monkeypatch, "a", port=2222, listening=listening)
    listening.add(2222)
    forget_image_cache()
    host.calls.clear()

    with pytest.raises(RuntimeError, match="(?s)host port 2222 is already in use.*CONWRT_VM_SESSION_PORT"):
        boot(host, tmp_path, monkeypatch, "b", port=2222, listening=listening)
    assert host.of("qemu-system-x86_64") == [], "B starts no VM on A's port"

    b = boot(host, tmp_path, monkeypatch, "b", port=2223, listening=listening)
    assert forwards(host) == ["hostfwd=tcp:127.0.0.1:2223-:22", "hostfwd=udp:127.0.0.1:51820-:51820"]
    a.close()
    b.close()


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
    prebake_a = tmp_path / "sessions" / "a" / "openwrt-vm0" / "prebake"
    prebake_b = tmp_path / "sessions" / "b" / "openwrt-vm0" / "prebake"
    assert prebake_a.is_dir() and prebake_b.is_dir() and prebake_a != prebake_b
    (prebake_b / APK).write_bytes(b"b's package")

    a.close()

    assert sorted(p.name for p in prebake_b.iterdir()) == [APK], "A's teardown leaves B's prep dir and files"
    assert prebake_a.is_dir()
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
