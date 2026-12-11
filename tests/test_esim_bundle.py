"""Tests for conwrt esim-bundle — the no-internet toolchain side-loader (#856).

The bundle driver verifies lpac-openwrt artifacts (sha256 + fingerprints
+ trust store) and side-loads them. Tests build synthetic tarballs with
the REAL bundle shape (non-invasive layout, private libs, GSMA CI store)
— both valid and deliberately-corrupted classes.
"""
from __future__ import annotations

import hashlib
import io
import os
import struct
import subprocess
import sys
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from conwrt import cmd_esim_bundle  # noqa: E402
from conwrt.cmd_esim_bundle import (  # noqa: E402
    REQUIRED_DRIVERS,
    REQUIRED_FINGERPRINTS,
    TRUST_STORE_PATH,
    BundleError,
    verify_artifact,
)


def _elf(needed: list[str] | None = None, *, bits: int = 32, big_endian: bool = False,
         extra: bytes = b"") -> bytes:
    """A minimal but REAL shared object: ELF header, one identity-mapped
    PT_LOAD, one PT_DYNAMIC carrying DT_NEEDED per soname, the string table.

    The same bytes readelf -d and the loader read — NOT the old
    b"\\x7fELF-name" placeholders, which carry no dependency information
    and so could never exercise a closure check.
    """
    needed = needed or []
    en = ">" if big_endian else "<"
    if bits == 32:
        eh, phent, ph, dyn = 52, 32, en + "8I", en + "iI"
    else:
        eh, phent, ph, dyn = 64, 56, en + "2I6Q", en + "qQ"
    strtab_off = eh + 2 * phent
    dyn_off = strtab_off + 256
    strtab = b"\x00" + b"".join(s.encode() + b"\x00" for s in needed)
    dynamic = b"".join(
        struct.pack(dyn, 1, 1 + sum(len(s) + 1 for s in needed[:i]))
        for i, s in enumerate(needed))
    dynamic += struct.pack(dyn, 5, strtab_off)        # DT_STRTAB
    dynamic += struct.pack(dyn, 10, len(strtab))      # DT_STRSZ
    dynamic += struct.pack(dyn, 0, 0)                 # DT_NULL
    total = dyn_off + len(dynamic) + len(extra)
    ident = b"\x7fELF" + bytes([1 if bits == 32 else 2, 2 if big_endian else 1, 1]) + b"\x00" * 9
    # e_type=ET_DYN, e_machine=EM_MIPS, e_version=1, e_phoff, e_ehsize, phnum=2
    ehdr = ident + struct.pack(
        en + ("HH5I6H" if bits == 32 else "HHI3QI6H"),
        3, 8, 1, 0, eh, 0, 0, eh, phent, 2, 0, 0, 0)
    load = struct.pack(ph, 1, 0, 0, 0, total, total, 5, 0x1000)
    dynamic_ph = struct.pack(ph, 2, dyn_off, dyn_off, dyn_off,
                             len(dynamic), len(dynamic), 6, 8)
    assert len(ehdr) == eh and len(load) == len(dynamic_ph) == phent
    return (ehdr + load + dynamic_ph).ljust(strtab_off, b"\x00") + strtab.ljust(
        dyn_off - strtab_off, b"\x00") + dynamic + extra


def _fake_driver(name: str) -> bytes:
    """A driver .so (real ELF, needs only the base libc) carrying the
    fingerprints for its member path."""
    fps = b"".join(fp + b"\x00" for member, v in REQUIRED_FINGERPRINTS.items()
                   if name in member for fp in v)
    return _elf(["libc.so"], extra=name.encode() + b"\x00" + fps)


def _fake_ca_bundle(n: int = 123) -> bytes:
    return (b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n") * n


def build_bundle(tmp_path: Path, *, binary: bytes | None = None,
                 ca_certs: int = 123, drivers: list[str] | None = None,
                 include_ca: bool = True, libs: dict[str, bytes | str | None] | None = None,
                 bin_mode: int = 0o755,
                 extra_files: dict[str, bytes] | None = None) -> Path:
    """Build a synthetic lpac-openwrt-shaped tarball.

    Defaults to a CLOSED bundle: every DT_NEEDED reference resolves to a
    private lib under usr/lib/lpac/lib/ or to a base-image lib. `libs`
    replaces that directory wholesale: name -> bytes (real file), name ->
    str (symlink to that target), name -> None (symlink whose target is NOT
    in the bundle) so tests can reproduce every published defect class.
    """
    default_libs = {
        "libcurl.so.4": _elf(["libssl.so.3", "libnghttp2.so.14"]),
        "libssl.so.3": _elf(["libc.so", "libatomic.so.1"]),
        "libatomic.so.1": _elf(["libc.so"]),
        "libnghttp2.so.14": _elf(["libc.so"]),
    }
    members = libs if libs is not None else default_libs
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        def add(name: str, data: bytes | str | None, mode: int = 0o755):
            info = tarfile.TarInfo(name=name)
            if isinstance(data, str):       # symlink to a target in the bundle
                info.type, info.linkname = tarfile.SYMTYPE, data
            elif data is None:              # dangling symlink
                info.type = tarfile.SYMTYPE
                info.linkname = name.rsplit("/", 1)[-1] + ".missing"
            else:
                info.size = len(data)
            info.mode = mode
            tar.addfile(info, io.BytesIO(data) if isinstance(data, bytes) else None)

        # Real tarballs carry their directory members ("." root, "./usr",
        # "./usr/lib/lpac", …) ahead of the files — so must the fixture: a
        # write-set rule that forgot the "." root passed every synthetic
        # bundle while refusing all nine served assets.
        dirs = [".", "./usr", "./usr/bin", "./usr/lib", "./usr/lib/lpac",
                "./usr/lib/lpac/lib", "./usr/lib/lpac/driver"]
        parent = f"./{TRUST_STORE_PATH}"
        while "/" in parent:
            parent = parent.rsplit("/", 1)[0]
            if parent not in dirs:
                dirs.append(parent)
        for d in dirs:
            di = tarfile.TarInfo(name=d)
            di.type, di.mode = tarfile.DIRTYPE, 0o755
            tar.addfile(di)
        add("./usr/bin/lpac",
            binary or _elf(["libc.so", "libgcc_s.so.1"], extra=b"lpac-2.3.0\x00"),
            mode=bin_mode)
        for d in (drivers or REQUIRED_DRIVERS):
            add(f"./usr/lib/lpac/driver/{d}", _fake_driver(d))
        for name, data in members.items():
            add(f"./usr/lib/lpac/lib/{name}", data)
        if include_ca:
            add(f"./{TRUST_STORE_PATH}", _fake_ca_bundle(ca_certs), mode=0o644)
        for name, data in (extra_files or {}).items():
            add(name, data)

    path = tmp_path / "lpac-25.12.6-mipsel24kc-r1.tar.gz"
    path.write_bytes(buf.getvalue())
    (tmp_path / "lpac-25.12.6-mipsel24kc-r1.tar.gz.sha256").write_text(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path}\n")
    return path


class TestVerifyArtifact:
    def test_valid_bundle(self, tmp_path):
        art = build_bundle(tmp_path)
        m = verify_artifact(art)
        assert m["entries"] >= 6
        assert m["ca_certs"] == 123
        assert m["sha256"] == hashlib.sha256(art.read_bytes()).hexdigest()

    def test_missing_file(self, tmp_path):
        with pytest.raises(BundleError, match="not found"):
            verify_artifact(tmp_path / "nonexistent.tar.gz")

    def test_sha_mismatch(self, tmp_path):
        art = build_bundle(tmp_path)
        # tamper with the sidecar
        sidecar = art.with_suffix(art.suffix + ".sha256")
        sidecar.write_text("0" * 64 + f"  {art}\n")
        with pytest.raises(BundleError, match="sha256 mismatch"):
            verify_artifact(art)

    def test_missing_driver(self, tmp_path):
        art = build_bundle(tmp_path, drivers=["driver_apdu_at_csim.so"])
        with pytest.raises(BundleError, match="driver_http_curl.so"):
            verify_artifact(art)

    def test_missing_fingerprint(self, tmp_path):
        # at_csim driver present but WITHOUT the uppercase-hex fingerprint
        art = build_bundle(tmp_path, binary=b"\x00" * 128)
        # rebuild with a stripped driver
        import io, tarfile as tf
        buf = io.BytesIO()
        with tarfile.open(art, "r:gz") as src:
            with tf.open(fileobj=buf, mode="w:gz") as dst:
                for member in src.getmembers():
                    data = src.extractfile(member).read() if member.isfile() else None
                    if "driver_apdu_at_csim" in member.name and data:
                        data = data.replace(b"LPAC_APDU_AT_HEX", b"XXXXXXXXXXXX")
                    if data is not None:
                        info = tf.TarInfo(name=member.name)
                        info.size = len(data)
                        info.mode = member.mode
                        dst.addfile(info, io.BytesIO(data))
        stripped = tmp_path / "stripped.tar.gz"
        stripped.write_bytes(buf.getvalue())
        with pytest.raises(BundleError, match="LPAC_APDU_AT_HEX"):
            verify_artifact(stripped)

    def test_missing_trust_store(self, tmp_path):
        art = build_bundle(tmp_path, include_ca=False)
        with pytest.raises(BundleError, match="trust store"):
            verify_artifact(art)

    def test_thin_trust_store(self, tmp_path):
        art = build_bundle(tmp_path, ca_certs=5)  # only the GSMA anchors
        with pytest.raises(BundleError, match="only 5 certs"):
            verify_artifact(art)

    def test_needed_lib_missing_from_bundle_refused(self, tmp_path):
        # the r1/r2/r484 class (#933): the bundled libssl NEEDS
        # libatomic.so.1 and the bundle does not carry it — every static
        # fingerprint passes, yet the curl driver cannot load on a clean unit
        libs = {
            "libcurl.so.4": _elf(["libssl.so.3"]),
            "libssl.so.3": _elf(["libc.so", "libatomic.so.1"]),
        }
        art = build_bundle(tmp_path, libs=libs)
        with pytest.raises(BundleError, match=r"needs libatomic\.so\.1"):
            verify_artifact(art)

    def test_dangling_symlink_refused(self, tmp_path):
        # the r483 / 11-02 class: libcurl.so.4 is a symlink whose versioned
        # target was never copied into the bundle
        art = build_bundle(tmp_path, libs={"libcurl.so.4": None})
        with pytest.raises(BundleError, match=r"dangling symlink.*libcurl\.so\.4"):
            verify_artifact(art)

    def test_symlink_chain_satisfies_needed(self, tmp_path):
        # the real layout: soname -> versioned symlink -> real file. A NEED
        # for the soname must be satisfied through the whole chain.
        libs = {
            "libssl.so.30.0.0": _elf(["libc.so"]),
            "libssl.so.30": "libssl.so.30.0.0",
            "libssl.so.3": "/usr/lib/lpac/lib/libssl.so.30",   # absolute form
            "libcurl.so.4": _elf(["libssl.so.3"]),
            "libnghttp2.so.14": _elf(["libc.so"]),
            "libatomic.so.1": _elf(["libc.so"]),
        }
        art = build_bundle(tmp_path, libs=libs)
        m = verify_artifact(art)          # would raise if the chain broke
        assert (m["elfs"], m["lib_refs"]) == (7, 8)   # symlinks are not ELF files

    def test_entry_point_without_exec_bit_refused(self, tmp_path):
        art = build_bundle(tmp_path, bin_mode=0o644)
        with pytest.raises(BundleError, match=r"usr/bin/lpac is not executable"):
            verify_artifact(art)

    def test_bundle_without_any_elf_refused(self, tmp_path):
        # Fingerprints are byte strings: a bundle of text files that merely
        # CONTAINS them passes every static check. A closure gate over zero
        # ELF files has gated nothing, and must not say "verified".
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            def add(name: str, data: bytes):
                info = tarfile.TarInfo(name=name)
                info.size, info.mode = len(data), 0o755
                tar.addfile(info, io.BytesIO(data))
            add("./usr/bin/lpac", b"#!/bin/sh\necho lpac\n")
            for member, fps in REQUIRED_FINGERPRINTS.items():
                add(f"./{member}", b"#!/bin/sh\n" + b"".join(fp + b"\n" for fp in fps))
            add(f"./{TRUST_STORE_PATH}", _fake_ca_bundle())
        art = tmp_path / "text-only.tar.gz"
        art.write_bytes(buf.getvalue())
        with pytest.raises(BundleError, match="no ELF"):
            verify_artifact(art)

    def test_unreadable_elf_refused(self, tmp_path):
        # ELF magic, no parseable header: "could not look" must never read
        # as "no dependencies"
        art = build_bundle(tmp_path, binary=b"\x7fELF\x01\x01\x01" + b"\x00" * 80)
        with pytest.raises(BundleError, match="not a loadable object"):
            verify_artifact(art)

    def test_manifest_names_the_undo_for_every_path_the_bundle_creates(self, tmp_path):
        # r3 installs curl-ossl OUTSIDE the private root /usr/lib/lpac — an
        # undo that names only the root leaves a binary behind on the unit
        art = build_bundle(tmp_path, extra_files={"./usr/bin/curl-ossl": b"curl"})
        assert verify_artifact(art)["undo"] == (
            "rm -rf /usr/lib/lpac && rm -f /usr/bin/curl-ossl /usr/bin/lpac")
        (tmp_path / "plain").mkdir()
        plain = build_bundle(tmp_path / "plain")
        assert verify_artifact(plain)["undo"] == (
            "rm -rf /usr/lib/lpac && rm -f /usr/bin/lpac")

    def test_bundle_writing_outside_its_declared_paths_refused(self, tmp_path):
        # extraction runs as root at / — a member outside the private root
        # and the two known binaries lands on the system, and the undo
        # (derived from these same names) would repeat that path in an rm -f
        for i, bad in enumerate(["./etc/rc.local", "../escape", "/etc/passwd",
                                 "./usr/bin/curl"]):
            d = tmp_path / f"c{i}"
            d.mkdir()
            art = build_bundle(d, extra_files={bad: b"x"})
            with pytest.raises(BundleError, match="outside usr/lib/lpac") as e:
                verify_artifact(art)
            assert bad.strip("./") in str(e.value)


class TestCmdEsimBundle:
    def _args(self, artifact, **kw):
        base = dict(artifact=str(artifact), verify_only=False, push=None)
        base.update(kw)
        return SimpleNamespace(**base)

    def test_verify_only(self, tmp_path, capsys):
        art = build_bundle(tmp_path)
        assert cmd_esim_bundle.cmd_esim_bundle(
            self._args(art, verify_only=True)) == 0
        out = capsys.readouterr().out
        assert "verified:" in out and "123 CA certs" in out

    def test_default_prints_pasteable_commands(self, tmp_path, capsys):
        art = build_bundle(tmp_path)
        assert cmd_esim_bundle.cmd_esim_bundle(self._args(art)) == 0
        out = capsys.readouterr().out
        assert "scp -O" in out
        assert "tar -xzf" in out and "lpac version" in out
        assert "LPAC_APDU=at_csim" in out
        assert "LPAC_APDU_AT_HEX=UPPER" in out
        assert "Gate 0" in out
        assert "esim-http-relay" in out
        # the proof that the bundle LOADS on this unit, not just that it arrived:
        # two tests per driver, the object first (#966: on musl a preload that
        # cannot be loaded is skipped with status 0, so LD_PRELOAD alone proves nothing)
        proof = [ln for ln in out.splitlines() if "LD_PRELOAD=" in ln]
        assert len(proof) == 1 and "/usr/lib/lpac/driver/" in proof[0]
        assert proof[0].index("ldd ") < proof[0].index("LD_PRELOAD=")

    def test_corrupted_artifact_refused(self, tmp_path, capsys):
        art = build_bundle(tmp_path)
        sidecar = art.with_suffix(art.suffix + ".sha256")
        sidecar.write_text("f" * 64 + f"  {art}\n")
        rc = cmd_esim_bundle.cmd_esim_bundle(self._args(art))
        assert rc == 1
        assert "sha256 mismatch" in capsys.readouterr().err

    def test_push_failure(self, tmp_path, monkeypatch, capsys):
        art = build_bundle(tmp_path)
        monkeypatch.setattr(cmd_esim_bundle.subprocess, "run",
                            lambda *a, **k: subprocess.CompletedProcess(
                                [], 1, stdout="", stderr="no route"))
        rc = cmd_esim_bundle.cmd_esim_bundle(self._args(art, push="1.2.3.4"))
        assert rc == 1
        assert "scp failed" in capsys.readouterr().err

    def test_push_success(self, tmp_path, monkeypatch, capsys):
        art = build_bundle(tmp_path)
        calls = []

        def fake_run(argv, **kw):
            calls.append(list(argv))
            if argv[0] == "scp":
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            # the probe's two lines per driver, as the unit prints them
            return subprocess.CompletedProcess(
                argv, 0, stdout="lpac 2.3.0\nBUNDLE-INSTALLED\n"
                + "".join(f"DRIVER-OBJ {d} 0\nDRIVER-RC {d} 0\n"
                          for d in REQUIRED_DRIVERS),
                stderr="")

        monkeypatch.setattr(cmd_esim_bundle.subprocess, "run", fake_run)
        rc = cmd_esim_bundle.cmd_esim_bundle(self._args(art, push="192.168.5.1"))
        assert rc == 0
        assert calls[0][0] == "scp" and calls[0][1] == "-O"
        assert "tar -xzf" in calls[1][-1]
        # the install step proves each driver twice on the unit: a loadable
        # object (ldd), then loaded (the loader itself)
        install = calls[1][-1]
        assert "DRIVER-OBJ" in install and "DRIVER-RC" in install
        assert install.index("ldd ") < install.index("LD_PRELOAD=")
        assert "/usr/lib/lpac/driver/" in install
        out = capsys.readouterr().out
        assert "installed on 192.168.5.1" in out
        assert "driver_http_curl.so loads on this unit" in out
        assert "LPAC_APDU=at_csim" in out

    def test_push_refused_when_curl_driver_does_not_load(self, tmp_path, monkeypatch, capsys):
        # r2 on a clean unit: `lpac version` works, the bundle is installed,
        # and the curl driver still cannot load — the old driver called
        # this success and sent the user on to the HTTP leg
        art = build_bundle(tmp_path)

        def fake_run(argv, **kw):
            if argv[0] == "scp":
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            # shape copied from the real unit output (r2 on a clean NR7101)
            return subprocess.CompletedProcess(
                argv, 0, stdout=(
                    '{"type":"lpa","payload":{"code":0,"message":"success",'
                    '"data":"2.3.0.r489.a78a498712fa"}}\nBUNDLE-INSTALLED\n'
                    "DRIVER-OBJ driver_apdu_at_csim.so 0\nDRIVER-RC driver_apdu_at_csim.so 0\n"
                    "DRIVER-OBJ driver_http_curl.so 127\n"
                    "DRIVER-OBJERR driver_http_curl.so: Error loading shared library "
                    "libatomic.so.1: No such file or directory "
                    "(needed by /usr/lib/lpac/driver/../lib/libssl.so.3)\n"
                    "DRIVER-RC driver_http_curl.so 127\n"
                    "DRIVER-ERR driver_http_curl.so: Error loading shared library "
                    "libatomic.so.1: No such file or directory "
                    "(needed by /usr/lib/lpac/driver/../lib/libssl.so.3)\n"
                    "Error relocating /usr/lib/lpac/driver/../lib/libcrypto.so.3: "
                    "__atomic_fetch_sub_8: symbol not found\n"
                    "Error relocating /usr/lib/lpac/driver/../lib/libcrypto.so.3: "
                    "__atomic_load_8: symbol not found\n"
                    "DRIVER-RC driver_http_curl.so 127\n"),
                stderr="")

        monkeypatch.setattr(cmd_esim_bundle.subprocess, "run", fake_run)
        rc = cmd_esim_bundle.cmd_esim_bundle(self._args(art, push="192.168.5.1"))
        assert rc == 1
        err = capsys.readouterr().err
        assert "driver_http_curl.so does not load" in err
        assert "libatomic.so.1" in err              # the loader's own words
        assert "rm -rf /usr/lib/lpac" in err        # and how to undo it
        assert "unit output (verbatim)" in err      # the whole loader text, not line 1 only
        assert "__atomic_fetch_sub_8" in err
        assert "installed on" not in capsys.readouterr().out

    def test_push_refused_when_no_load_verdict_comes_back(self, tmp_path, monkeypatch, capsys):
        # no verdict is not a pass: a shell that printed nothing proved nothing
        art = build_bundle(tmp_path)

        def fake_run(argv, **kw):
            if argv[0] == "scp":
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="lpac 2.3.0\nBUNDLE-INSTALLED\n",
                                               stderr="")

        monkeypatch.setattr(cmd_esim_bundle.subprocess, "run", fake_run)
        rc = cmd_esim_bundle.cmd_esim_bundle(self._args(art, push="192.168.5.1"))
        assert rc == 1
        assert "no load verdict" in capsys.readouterr().err

    def test_push_refused_when_a_driver_is_not_a_loadable_object(self, tmp_path, monkeypatch, capsys):
        # #966: the driver file is there but is not an ELF shared object (a
        # truncated or empty extraction). On musl the preload of it is skipped
        # with status 0 and no message, so the load test alone calls this a
        # pass. The object test is what refuses it. Both lines below are the
        # ones measured on a unit (musl 1.2.5) for an empty file and for the
        # installed driver cut to its first 64 bytes.
        art = build_bundle(tmp_path)

        def fake_run(argv, **kw):
            if argv[0] == "scp":
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                argv, 0, stdout=(
                    "lpac 2.3.0\nBUNDLE-INSTALLED\n"
                    "DRIVER-OBJ driver_apdu_at_csim.so 0\nDRIVER-RC driver_apdu_at_csim.so 0\n"
                    "DRIVER-OBJ driver_http_curl.so 1\n"
                    "DRIVER-OBJERR driver_http_curl.so: ldd: /usr/lib/lpac/driver/"
                    "driver_http_curl.so: Not a valid dynamic program\n"
                    "DRIVER-RC driver_http_curl.so 0\n"),
                stderr="")

        monkeypatch.setattr(cmd_esim_bundle.subprocess, "run", fake_run)
        rc = cmd_esim_bundle.cmd_esim_bundle(self._args(art, push="192.168.5.1"))
        assert rc == 1
        err = capsys.readouterr().err
        assert "driver_http_curl.so does not load" in err
        assert "Not a valid dynamic program" in err
        assert "installed on" not in capsys.readouterr().out

    def test_one_line_alone_is_not_a_verdict(self):
        # a driver with only one of its two lines is unmeasured, whichever
        # line is missing: the load test's 0 could be a skipped preload
        out = ("DRIVER-OBJ a.so 0\nDRIVER-RC a.so 0\n"
               "DRIVER-OBJ b.so 0\n"          # no load line
               "DRIVER-RC c.so 0\n")          # no object line
        assert set(cmd_esim_bundle._driver_verdicts(out)) == {"a.so"}

    def test_object_test_failure_is_the_verdict_when_the_preload_says_zero(self):
        out = ("DRIVER-OBJ d.so 1\n"
               "DRIVER-OBJERR d.so: ldd: cannot load d.so: No such file or directory\n"
               "DRIVER-RC d.so 0\n")
        assert cmd_esim_bundle._driver_verdicts(out) == {
            "d.so": (1, "ldd: cannot load d.so: No such file or directory")}

    def test_cli_dispatch_end_to_end(self, tmp_path):
        """Full argv path through scripts/conwrt.py — the entry the docs name
        (`conwrt esim-bundle --artifact ...`). Every test above calls the
        module function, so a silently broken registration would stay green.
        """
        entry = str(Path(__file__).resolve().parents[1] / "scripts" / "conwrt.py")
        env = {**os.environ, "PYTHONPATH": str(Path(entry).parent)}

        def run(art: Path) -> subprocess.CompletedProcess:
            return subprocess.run([sys.executable, entry, "esim-bundle",
                                   "--artifact", str(art), "--verify-only"],
                                  capture_output=True, text=True, timeout=60, env=env)

        good = run(build_bundle(tmp_path))
        assert good.returncode == 0, good.stderr[-300:]
        assert "verified:" in good.stdout and "lib refs closed" in good.stdout

        (tmp_path / "bad").mkdir()
        broken = build_bundle(tmp_path / "bad",
                              libs={"libssl.so.3": _elf(["libc.so", "libatomic.so.1"])})
        bad = run(broken)
        assert bad.returncode == 1
        assert "needs libatomic.so.1" in bad.stderr
