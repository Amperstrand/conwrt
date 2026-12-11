#!/usr/bin/env python3
"""conwrt esim-bundle — verify + side-load the eSIM toolchain onto a router (#856).

The no-internet dependency problem: a stock OpenWrt NR7101 has no lpac,
no curl-with-TLS, no GSMA CI trust anchors — and no internet to install
them (the eSIM IS the internet). The lpac-openwrt repo produces
self-contained per-arch tarballs (non-invasive bundle: everything under
/usr/lib/lpac/, private RPATH libs, augmented CA with GSMA RSP2 roots);
this driver closes the UX gap:

  1. VERIFY an artifact:
       a. sha256 + the runtime fingerprints the lpac-openwrt README pins
          (LPAC_APDU_AT_HEX, LPAC_HTTP_SSL_VERIFY, at_csim/http_curl
          drivers present, GSMA CI count in the CA bundle)
       b. DYNAMIC CLOSURE — every ELF's DT_NEEDED entries must resolve to
          a library in the tarball (following symlinks) or to a lib the
          base image provides. Fingerprints cannot see this class: every
          bundle published before converge r3 passed a and cannot load on
          a clean unit (missing libatomic.so.1, dangling soname links).
       c. WRITE SET — extraction runs as root at /, so "non-invasive" is
          enforced, not assumed: every member must sit under
          /usr/lib/lpac/ or be usr/bin/lpac or usr/bin/curl-ossl.
  2. GENERATE the paste-able side-load commands (scp -O + ssh tar -xzf),
     or perform the side-load itself (--push IP) and make the unit prove
     each driver twice: a loadable object (ldd), then loaded (LD_PRELOAD
     into /bin/true). `lpac version` succeeding is not proof: the drivers
     are dlopen'ed, and r2 prints its version on a clean unit with the curl
     driver dead.

A refusal names the defect and never touches the unit; a failed --push
names the loader's error and the undo for every path the bundle created.

Usage:
    conwrt esim-bundle --artifact lpac-25.12.6-mipsel24kc.tar.gz
    conwrt esim-bundle --artifact ... --verify-only
    conwrt esim-bundle --artifact ... --push 192.168.5.1
"""
from __future__ import annotations

import argparse
import hashlib
import os
import posixpath
import re
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

#: Fingerprints every r1+ lpac-openwrt artifact must carry (README §runtime).
#: NOTE: env-var option NAMES live in the DRIVER .so files, not the lpac
#: binary itself — verified against the real 25.12.6 ipq40xx artifact:
#: LPAC_APDU_AT_HEX + timerfd in driver_apdu_at_csim.so;
#: LPAC_HTTP_SSL_VERIFY + LPAC_HTTP_CURL_CAINFO in driver_http_curl.so.
REQUIRED_FINGERPRINTS = {
    "usr/lib/lpac/driver/driver_apdu_at_csim.so": [
        b"LPAC_APDU_AT_HEX",     # uppercase-hex fix (Qualcomm lowercase-CSIM class)
        b"timerfd",              # bounded at_expect deadline (the hang fix)
    ],
    "usr/lib/lpac/driver/driver_http_curl.so": [
        b"LPAC_HTTP_SSL_VERIFY",  # verify-ON default
        b"LPAC_HTTP_CURL_CAINFO", # CAINFO override
    ],
}
REQUIRED_DRIVERS = [
    "driver_apdu_at_csim.so",   # the on-router APDU path
    "driver_http_curl.so",      # the HTTPS leg
]
TRUST_STORE_PATH = "usr/lib/lpac/etc/ssl/certs/ca-certificates-gsma.crt"
#: The bundle's private root. Everything under it is removed by one rm -rf;
#: files the bundle installs OUTSIDE it are listed in the manifest's undo.
BUNDLE_ROOT = "usr/lib/lpac"
# The only files a bundle may install outside its private root: r1-r3 ship
# curl-ossl next to lpac (every release asset to date writes exactly these).
DECLARED_BINARIES = ("usr/bin/lpac", "usr/bin/curl-ossl")
#: Minimum cert count: ~120 WebPKI + 5 GSMA CI anchors. A tiny count means
#: the CA concatenation step was skipped (the TLS-verify class fails later).
MIN_CA_CERTS = 100
#: Libraries every OpenWrt base image provides. A bundle may NEED these
#: without carrying them; anything else must be inside the tarball.
BASE_IMAGE_LIBS = frozenset({"libc.so", "libgcc_s.so.1"})


class BundleError(Exception):
    """Artifact verification failed — never side-load an unverified bundle."""


def _sha256(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _rel(name: str) -> str:
    """tar member name without the './' prefix lpac-openwrt bundles use."""
    return name[2:] if name.startswith("./") else name


def _follow_symlink(members: dict[str, tarfile.TarInfo], name: str) -> str | None:
    """Where the symlink chain starting at `name` ends.

    Returns the bundle-relative path of the regular file it reaches, or
    None when the chain ends at a directory or at a base-image lib. A
    dangling link or a loop raises BundleError. `members` maps
    bundle-relative member names (no './') to their TarInfo.
    """
    seen: set[str] = set()
    for _ in range(16):
        if name in seen:
            raise BundleError(f"symlink loop at {name}")
        seen.add(name)
        target = members[name].linkname
        if target.startswith("/"):
            # The bundle is extracted at /, so an absolute target is a
            # bundle-root path — unless it names a lib the base image has.
            if target.rsplit("/", 1)[-1] in BASE_IMAGE_LIBS:
                return None
            nxt = target.lstrip("/")
        else:
            nxt = posixpath.normpath(posixpath.join(posixpath.dirname(name), target))
        if nxt not in members:
            if any(n.startswith(nxt.rstrip("/") + "/") for n in members):
                return None                      # a directory of the bundle
            raise BundleError(
                f"dangling symlink {name} -> {target}: the target is not in "
                "the bundle")
        name = nxt
        if not members[name].issym():
            return name if members[name].isfile() else None
    raise BundleError(f"symlink chain too long at {name}")


def _elf_needed(blob: bytes, member: str) -> list[str]:
    """DT_NEEDED sonames of an ELF image, read straight from its bytes.

    Pure Python on purpose: the side-loading laptop has no readelf for the
    target architecture. ELF32 and ELF64, both endians. A file that wears
    the ELF magic but cannot be parsed is an error, never an empty list —
    "no dependencies" and "could not look" must not look alike.
    """
    if (len(blob) < 64 or blob[:4] != b"\x7fELF"
            or blob[4] not in (1, 2) or blob[5] not in (1, 2)):
        raise BundleError(f"{_rel(member)} wears the ELF magic but is not a "
                          "readable ELF — refusing")
    is32, en = blob[4] == 1, "<" if blob[5] == 1 else ">"
    try:
        if is32:
            phent, ph, dyn, step = 32, en + "8I", en + "iI", 8
            phoff = struct.unpack_from(en + "I", blob, 28)[0]
            phnum = struct.unpack_from(en + "H", blob, 44)[0]
        else:
            phent, ph, dyn, step = 56, en + "2I6Q", en + "qQ", 16
            phoff = struct.unpack_from(en + "Q", blob, 32)[0]
            phnum = struct.unpack_from(en + "H", blob, 56)[0]
        loads: list[tuple[int, int, int]] = []
        dynamic: tuple[int, int] | None = None
        for i in range(phnum):
            base = phoff + i * phent
            if base + phent > len(blob):
                raise ValueError("program header table truncated")
            f = struct.unpack_from(ph, blob, base)
            if is32:
                p_type, p_offset, p_vaddr, p_filesz = f[0], f[1], f[2], f[4]
            else:
                p_type, p_offset, p_vaddr, p_filesz = f[0], f[2], f[3], f[5]
            if p_type == 1:      # PT_LOAD
                loads.append((p_vaddr, p_offset, p_filesz))
            elif p_type == 2:    # PT_DYNAMIC
                dynamic = (p_offset, p_filesz)
        if not loads:
            raise ValueError("no PT_LOAD segment")   # nothing a loader can map
        if dynamic is None:      # statically linked: nothing to resolve
            return []

        def file_offset(vaddr: int) -> int:
            for v0, off0, size in loads:
                if v0 <= vaddr < v0 + size:
                    return off0 + vaddr - v0
            raise ValueError(f"vaddr {vaddr:#x} is outside every PT_LOAD")

        start, size = dynamic
        strtab = strsz = None
        wanted: list[int] = []
        for pos in range(start, start + size, step):
            tag, val = struct.unpack_from(dyn, blob, pos)
            if tag == 0:          # DT_NULL
                break
            if tag == 1:          # DT_NEEDED
                wanted.append(val)
            elif tag == 5:        # DT_STRTAB
                strtab = file_offset(val)
            elif tag == 10:       # DT_STRSZ
                strsz = val
        if not wanted:
            return []
        if strtab is None or strsz is None:
            raise ValueError("DT_NEEDED without DT_STRTAB/DT_STRSZ")
        end = strtab + strsz
        if end > len(blob):
            raise ValueError("string table truncated")
        names = []
        for off in wanted:
            stop = blob.find(b"\x00", strtab + off, end)
            if stop < 0:
                raise ValueError("unterminated DT_NEEDED string")
            names.append(blob[strtab + off:stop].decode("ascii"))
        return names
    except (struct.error, IndexError, ValueError, UnicodeDecodeError) as e:
        raise BundleError(f"{_rel(member)}: cannot read its ELF dynamic "
                          f"section ({e}) — not a loadable object") from e


def verify_artifact(path: str | Path) -> dict:
    """Verify an lpac-openwrt bundle tarball. Returns the manifest dict.

    Raises BundleError on any failure (the caller refuses to proceed —
    the AGENTS.md artifact-verification discipline: never side-load
    an unverified artifact onto a device).
    """
    path = Path(path)
    if not path.is_file():
        raise BundleError(f"artifact not found: {path}")

    # 1. sha256 sidecar (same directory, .sha256 suffix)
    sidecar = path.with_suffix(path.suffix + ".sha256")
    if sidecar.is_file():
        want = sidecar.read_text().split()[0]
        got = _sha256(path)
        if want != got:
            raise BundleError(
                f"sha256 mismatch: expected {want[:16]}…, got {got[:16]}… — "
                "corrupted or wrong artifact; refusing to proceed")

    # 2. tarball structure + fingerprints
    with tarfile.open(path, "r:gz") as tar:
        names = tar.getnames()
        for required in ["./usr/bin/lpac"] + [
                f"./usr/lib/lpac/driver/{d}" for d in REQUIRED_DRIVERS]:
            if required not in names:
                raise BundleError(
                    f"missing {required} — not an lpac-openwrt r1+ bundle "
                    f"(found {len(names)} entries)")

        for member, fingerprints in REQUIRED_FINGERPRINTS.items():
            fp_path = f"./{member}"
            if fp_path not in names:
                raise BundleError(f"missing {member} — not a complete bundle")
            blob = tar.extractfile(fp_path).read()
            for fp in fingerprints:
                if fp not in blob:
                    raise BundleError(
                        f"fingerprint {fp.decode()} missing in {member} — "
                        "wrong artifact class (pre-r1 or foreign build)")

        ca_path = f"./{TRUST_STORE_PATH}"
        if ca_path not in names:
            raise BundleError(
                f"trust store {TRUST_STORE_PATH} missing — the GSMA CI "
                "concatenation step was skipped; TLS verify will fail")
        ca = tar.extractfile(ca_path).read()
        ca_count = ca.count(b"BEGIN CERT")
        if ca_count < MIN_CA_CERTS:
            raise BundleError(
                f"trust store has only {ca_count} certs (< {MIN_CA_CERTS}) — "
                "the WebPKI base CA was not concatenated")

        # 3. closure: "self-contained" is a claim until every dynamic
        #    reference resolves. The r1/r2/r484 class (#933) passes every
        #    check above — right fingerprints, full trust store — while its
        #    bundled libssl NEEDS a libatomic.so.1 the tarball does not
        #    carry, and the curl driver dies with "Error relocating" on a
        #    clean unit. Presence by soname anywhere in the bundle (same
        #    rule as the build-side gate in lpac-openwrt). Symlinks count
        #    as providers only when their chain ends at a bundle file — a
        #    dangling soname link (the r483 / 11-02 class) is refused.
        stripped = {_rel(m.name): m for m in tar.getmembers()}
        #    Non-invasive is a property of the write set, not a promise in
        #    a README: extraction runs as root at /. Every member must live
        #    under the private root or be one of the two known binaries (or
        #    a parent directory of a declared path). The undo below is
        #    derived from these same names, so a traversing member would
        #    otherwise come back as an `rm -f`.
        for n, m in stripped.items():
            if n.rstrip("/") == BUNDLE_ROOT or n.startswith(BUNDLE_ROOT + "/"):
                continue
            if n in DECLARED_BINARIES:
                continue
            if m.isdir() and (
                    n in ("", ".", "./")      # the archive's own root
                    or any(p.startswith(n.rstrip("/") + "/")
                           for p in (BUNDLE_ROOT + "/",) + DECLARED_BINARIES)):
                continue
            raise BundleError(
                f"installs {n or './'} outside {BUNDLE_ROOT} and usr/bin — "
                "not a non-invasive bundle; refusing")
        providers = {n.rsplit("/", 1)[-1] for n, m in stripped.items() if m.isfile()}
        for n, m in stripped.items():
            if m.issym() and _follow_symlink(stripped, n):
                providers.add(n.rsplit("/", 1)[-1])
        #    The entry point first: a bundle with nothing executable to
        #    install has nothing to gate.
        entry = stripped.get("usr/bin/lpac")
        if entry is not None and entry.issym():
            final = _follow_symlink(stripped, "usr/bin/lpac")
            entry = stripped[final] if final else None
        if entry is None or not entry.mode & 0o111:
            raise BundleError("usr/bin/lpac is not executable — nothing to install")
        elfs = lib_refs = 0
        for member in tar.getmembers():
            if not member.isfile():
                continue
            blob = tar.extractfile(member).read()
            if blob[:4] != b"\x7fELF":
                continue
            elfs += 1
            for soname in _elf_needed(blob, member.name):
                lib_refs += 1
                if soname not in providers and soname not in BASE_IMAGE_LIBS:
                    raise BundleError(
                        f"{_rel(member.name)} needs {soname} — not in the "
                        "bundle and not a base-image lib: it will not load "
                        "on a clean unit")
        if elfs == 0:
            raise BundleError(
                "no ELF files in the bundle — the closure check gated "
                "nothing; not a loadable lpac build")

    # The undo removes every file the tarball creates. Derived from the
    # artifact, never assumed: r3 installs usr/bin/curl-ossl next to
    # usr/bin/lpac, and an undo that named only the private root and lpac
    # would leave a binary behind on the unit.
    outside = sorted("/" + n for n, m in stripped.items()
                     if (m.isfile() or m.issym())
                     and not n.startswith(BUNDLE_ROOT + "/"))
    undo = f"rm -rf /{BUNDLE_ROOT}"
    if outside:
        undo += " && rm -f " + " ".join(outside)

    return {
        "path": str(path),
        "sha256": _sha256(path),
        "entries": len(names),
        "ca_certs": ca_count,
        "elfs": elfs,
        "lib_refs": lib_refs,
        "undo": undo,
        "size": path.stat().st_size,
    }


_SSH_OPTS = ["-o", "StrictHostKeyChecking=no",
             "-o", "UserKnownHostsFile=/dev/null",
             "-o", "ConnectTimeout=10"]

#: Run on the unit right after extraction. Static closure says every lib is
#: in the tarball; this says each driver is a loadable object on this image
#: (DRIVER-OBJ, via ldd) and that it loads (DRIVER-RC: preloading it into
#: /bin/true makes the dynamic linker relocate it and do nothing else).
#: Both lines are needed. On musl a preload that cannot be loaded -- missing,
#: or not an ELF shared object -- is skipped in silence with status 0, so the
#: preload alone passes a driver that is not one. ldd refuses it (exit 1) and
#: names a missing dependency (exit 127). The preload adds the step ldd does
#: not do, relocation: r2 on a clean NR7101 exited 127 with "Error relocating
#: driver_http_curl.so: libatomic.so.1: symbol ..." (#966).
DRIVER_PROBE = (
    "for d in /usr/lib/lpac/driver/*.so; do n=$(basename \"$d\"); "
    "oerr=$(ldd \"$d\" 2>&1); l=$?; echo \"DRIVER-OBJ $n $l\"; "
    "[ \"$l\" -ne 0 ] && "
    "echo \"DRIVER-OBJERR $n: $(printf '%s\\n' \"$oerr\" | head -1)\"; "
    "err=$(LD_PRELOAD=\"$d\" /bin/true 2>&1); echo \"DRIVER-RC $n $?\"; "
    "[ -n \"$err\" ] && echo \"DRIVER-ERR $n: $err\"; done; true")


def _driver_verdicts(out: str) -> dict[str, tuple[int, str]]:
    """Per-driver (exit code, loader message) parsed from the probe output.

    A driver is measured only when both of its lines came back, the object
    test and the load test. The load test's 0 is not a pass on its own: on
    musl it is also what a preload that was skipped reports (#966), so a
    failed object test is the verdict whenever the preload said 0.
    """
    obj = {m[1]: int(m[2])
           for m in re.finditer(r"^DRIVER-OBJ (\S+) (\d+)$", out, re.M)}
    verdicts = {m[1]: (int(m[2]) if int(m[2]) != 0 else obj[m[1]], "")
                for m in re.finditer(r"^DRIVER-RC (\S+) (\d+)$", out, re.M)
                if m[1] in obj}
    for tag in ("DRIVER-OBJERR", "DRIVER-ERR"):
        for m in re.finditer(rf"^{tag} (\S+): (.*)$", out, re.M):
            if m[1] in verdicts and not verdicts[m[1]][1]:
                verdicts[m[1]] = (verdicts[m[1]][0], m[2])
    return verdicts


def _scp_and_install(image_ip: str, artifact: str,
                     timeout: int = 120) -> tuple[int, str]:
    """scp -O the artifact and extract it on the router.

    Bench-standard SSH options: the router's host key is regenerated
    on every initramfs boot, so strict host-key verification always
    fails on a freshly flashed unit (observed live: the first push
    of the r1+ bundle died to 'Host key verification failed').

    IPv6 targets (with or without a %zone) need the bracketed scp form:
    scp treats bare-v6 colons as its host:path separator ('Could not
    resolve hostname fe80' — observed live pushing to the v6 door)."""
    scp_target = (f"root@[{image_ip}]" if ":" in image_ip
                  else f"root@{image_ip}")
    remote_name = os.path.basename(artifact)
    scp = subprocess.run(
        ["scp", "-O", *_SSH_OPTS, artifact,
         f"{scp_target}:/tmp/{remote_name}"],
        capture_output=True, text=True, timeout=timeout, check=False)
    if scp.returncode != 0:
        return scp.returncode, f"scp failed: {scp.stderr.strip()[:200]}"
    install = subprocess.run(
        ["ssh", *_SSH_OPTS, f"root@{image_ip}",
         f"tar -xzf /tmp/{remote_name} -C / && rm /tmp/{remote_name} && "
         f"lpac version && echo BUNDLE-INSTALLED; {DRIVER_PROBE}"],
        capture_output=True, text=True, timeout=timeout, check=False)
    out = (install.stdout + install.stderr).strip()
    return install.returncode, out


def cmd_esim_bundle(args: argparse.Namespace) -> int:
    try:
        manifest = verify_artifact(args.artifact)
    except BundleError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1

    print(f"verified: {manifest['sha256'][:16]}… "
          f"({manifest['entries']} entries, {manifest['ca_certs']} CA certs, "
          f"{manifest['elfs']} ELF files / {manifest['lib_refs']} lib refs "
          f"closed, {manifest['size'] // 1024} KiB)")

    if args.verify_only:
        return 0

    if args.push:
        rc, out = _scp_and_install(args.push, str(args.artifact))
        if rc != 0 or "BUNDLE-INSTALLED" not in out:
            print(f"FAIL: side-load incomplete: {out[-300:]}", file=sys.stderr)
            return 1
        # Static closure passed, so a driver that does not load here means
        # THIS image lacks something the bundle expects. `lpac version`
        # succeeding proves nothing about the drivers: they are dlopen'ed.
        # One of a driver's two lines is "no verdict", never a pass (#966).
        verdicts = _driver_verdicts(out)
        dead = {d: v for d, v in verdicts.items() if v[0] != 0}
        no_verdict = [d for d in REQUIRED_DRIVERS if d not in verdicts]
        if no_verdict or any(d in dead for d in REQUIRED_DRIVERS):
            print("FAIL: the bundle is installed on the unit but will not "
                  "work on it:", file=sys.stderr)
            for d in REQUIRED_DRIVERS:
                if d in no_verdict:
                    print(f"  {d}: no load verdict came back from the unit — "
                          "an unproven driver is not a loaded one", file=sys.stderr)
                elif d in dead:
                    print(f"  {d} does not load (exit {dead[d][0]})"
                          + (f": {dead[d][1]}" if dead[d][1] else ""),
                          file=sys.stderr)
            print(f"  undo: ssh root@{args.push} '{manifest['undo']}'",
                  file=sys.stderr)
            # The first loader line names the missing lib; the lines after it
            # name the symbols — keep both, verbatim.
            print("  unit output (verbatim):", file=sys.stderr)
            for line in out.splitlines()[-12:]:
                print(f"    {line}", file=sys.stderr)
            return 1
        print(f"installed on {args.push}: {out.splitlines()[0] if out else ''}")
        for d in REQUIRED_DRIVERS:
            print(f"  {d} loads on this unit (exit 0)")
        for d, (code, err) in sorted(dead.items()):
            print(f"  note: {d} does not load (exit {code}"
                  + (f": {err}" if err else "") + ") — not needed for provisioning")
        print(f"  undo: ssh root@{args.push} '{manifest['undo']}'")
        print("\nKnown-good env (next steps):")
        print(f"  export LPAC_APDU=at_csim")
        print(f"  export LPAC_APDU_AT_DEVICE=<re-detected-tty>")
        print(f"  export LPAC_APDU_AT_HEX=UPPER")
        print(f"  lpac chip info   # Gate 0: card state")
        return 0

    # Default: print the paste-able commands
    art = str(Path(args.artifact).resolve())
    print(f"\n# side-load (paste these):")
    print(f"scp -O -o StrictHostKeyChecking=no "
          f"-o UserKnownHostsFile=/dev/null {art} root@<router-ip>:/tmp/")
    print(f"ssh root@<router-ip> 'tar -xzf /tmp/{os.path.basename(art)} -C / "
          f"&& rm /tmp/{os.path.basename(art)} && lpac version'")
    print("\n# proof it LOADS on this unit: two tests per driver, the object (ldd) then its")
    print("# dependencies (LD_PRELOAD). Each must print 0 and nothing else. The ldd half is")
    print("# not optional: on musl a preload that cannot be loaded is skipped with status 0 (#966).")
    print("ssh root@<router-ip> 'for d in /usr/lib/lpac/driver/*.so; do "
          "ldd \"$d\" >/dev/null 2>&1 && LD_PRELOAD=\"$d\" /bin/true 2>&1; "
          "echo \"$d $?\"; done'")
    print(f"# undo: ssh root@<router-ip> '{manifest['undo']}'")
    print(f"\n# then the known-good env + Gate 0:")
    print(f"ssh root@<router-ip> 'export LPAC_APDU=at_csim "
          f"LPAC_APDU_AT_DEVICE=/dev/ttyUSB2 LPAC_APDU_AT_HEX=UPPER; "
          f"lpac chip info'")
    print(f"\n# HTTP leg (no router internet): tools/esim-http-relay/ in conwrt-bench")
    return 0


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "esim-bundle",
        help="verify + side-load the eSIM toolchain onto a no-internet router (#856)")
    p.add_argument("--artifact", required=True,
                   help="path to the lpac-openwrt bundle tarball")
    p.add_argument("--verify-only", action="store_true",
                   help="verify the artifact, print the manifest, exit")
    p.add_argument("--push", default=None, metavar="IP",
                   help="side-load onto the router at IP (scp -O + tar -xzf)")
    p.set_defaults(func=cmd_esim_bundle)
