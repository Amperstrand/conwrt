"""tests/integration/test_provision_vm.py — provision.v1 e2e on a real OpenWrt VM.

The P0/P1 lifecycle against a REAL OpenWrt userspace (real uci, real
procd, real busybox): provisiond adopted into the VM, a backend
artifact + its init delivered through a sealed envelope (fleet-signed,
content-addressed), converged autonomously, proved by the profile-check
oracle — then an eventual-delivery epoch and the REAL tmbg backend
(the PRTA use case: the TollGate Go backend deployed as an artifact and
answering on :2121).
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path

import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import conftest  # noqa: E402
from vm_port import port_from_env, require_free  # noqa: E402

SSH_HOST, SSH_KEY, SSH_PORT, _ssh = (
    conftest.SSH_HOST, conftest.SSH_KEY, conftest.SSH_PORT, conftest._ssh
)
TARGET_DIR = Path(os.environ.get("CARGO_TARGET_DIR", str(REPO_ROOT / "target")))
CONWRT = TARGET_DIR / "release" / "conwrt"
AGENT = TARGET_DIR / "x86_64-unknown-linux-musl" / "release" / "conwrt-provision-agent"

# The provisioning serve's host port. Claimed, not assumed: on a shared
# build host a fixed port is somebody else's listener, so it comes from the
# environment like the VM fixture's own port and fails naming the holder.
SERVE_HOST = "127.0.0.1"
SERVE_PORT = port_from_env("CONWRT_VM_PROVISION_PORT", 18080)

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def provision_kit(tmp_path_factory):
    """TEST fleet keys + the store + the serving host process."""
    if not CONWRT.exists():
        pytest.skip("release CLI not built — `cargo build --release -p conwrt-cli --bin conwrt`")
    kit = tmp_path_factory.mktemp("provision-kit")
    (kit / "models").mkdir()
    import shutil

    shutil.copy(
        REPO_ROOT / "models" / "virtual-x86-64.json",
        kit / "models" / "virtual-x86-64.json",
    )
    r = subprocess.run(
        [str(CONWRT), "provision", "keygen", "--out", str(kit / "fleet-seed")],
        capture_output=True, text=True, timeout=60,
    )
    assert r.returncode == 0, r.stderr
    (kit / "fleet.pub").write_text(
        [l for l in r.stdout.splitlines() if "fleet pub" in l][0].split()[-1] + "\n"
    )
    (kit / "fleet-salt").write_text("vm-e2e-fleet-salt\n")
    return kit


def _mac12() -> str:
    r = _ssh("cat /sys/class/net/eth0/address", timeout=20)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip().replace(":", "")


def _device_key(mac12: str, salt_path: Path) -> str:
    """The HKDF walk (golden-matched with conwrt's device_key)."""
    import hashlib
    import hmac

    salt = Path(salt_path).read_text().strip().encode()
    prk = hmac.new(mac12.encode(), salt, hashlib.sha256).digest()
    info = b"conwrt-provision-v1:envelope"
    okm, t, i = b"", b"", 1
    while len(okm) < 32:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:32].hex()


@pytest.fixture(scope="module")
def adopted_vm(openwrt_vm, provision_kit):
    """provisiond installed and running in the VM, pointing at our serve."""
    if not AGENT.exists():
        pytest.skip("musl agent not built — `cargo build --release -p conwrt-provision-agent --target x86_64-unknown-linux-musl`")

    mac12 = _mac12()
    # The serve listens on loopback only: the guest reaches the host as
    # 10.0.2.2, and on a shared build host every other address is somebody's.
    require_free(
        SERVE_PORT, SERVE_HOST, "CONWRT_VM_PROVISION_PORT",
        "provisioning serve (provision VM e2e)",
    )
    serve_port = SERVE_PORT
    serve = subprocess.Popen(
        [str(CONWRT), "provision", "serve",
         "--dir", str(provision_kit / "store"),
         "--bind", f"{SERVE_HOST}:{serve_port}"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        time.sleep(1)
        if serve.poll() is not None:
            out, _ = serve.communicate()
            pytest.fail(f"the serve died on startup (rc {serve.returncode}):\n{out}")

        # adopt: agent + init + keys (files through the fixture's ssh)
        (provision_kit / "device.key").write_text(_device_key(mac12, provision_kit / "fleet-salt") + "\n")
        init = f"""#!/bin/sh /etc/rc.common
START=99
USE_PROCD=1
start_service() {{
    procd_open_instance
    procd_set_param command /usr/bin/conwrt-provision-agent \\
        --server 10.0.2.2:{serve_port} --device-mac {mac12} \\
        --device-key /etc/conwrt/device.key \\
        --fleet-pubkey /etc/conwrt/fleet.pub \\
        --state /etc/conwrt/provision.json \\
        --interval 5
    procd_set_param respawn
    procd_set_param respawn_threshold 3600
    procd_set_param respawn_timeout 3
    procd_set_param respawn_retry 0
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}}
"""
        _ssh("mkdir -p /etc/conwrt /usr/bin")
        for src, dest in (
            (AGENT, "/usr/bin/conwrt-provision-agent"),
            (provision_kit / "device.key", "/etc/conwrt/device.key"),
            (provision_kit / "fleet.pub", "/etc/conwrt/fleet.pub"),
        ):
            r = subprocess.run(
                ["scp", "-q", "-O", "-P", str(SSH_PORT),
                 "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                 "-o", "IdentitiesOnly=yes", "-i", str(SSH_KEY),
                 str(src), f"root@{SSH_HOST}:{dest}"],
                capture_output=True, text=True, timeout=120,
            )
            assert r.returncode == 0, r.stderr
        # the init ships as a heredoc through ssh's stdin (safe: no quotes)
        r = subprocess.run(
            ["ssh", "-p", str(SSH_PORT),
             "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
             "-i", str(SSH_KEY), f"root@{SSH_HOST}",
             "cat > /etc/init.d/provisiond && chmod +x /etc/init.d/provisiond "
             "/usr/bin/conwrt-provision-agent && chmod 600 /etc/conwrt/device.key && "
             "/etc/init.d/provisiond enable && /etc/init.d/provisiond start"],
            input=init, capture_output=True, text=True, timeout=120,
        )
        assert r.returncode == 0, r.stderr
        time.sleep(7)
        r = _ssh("logread | grep -c conwrt-provision-agent", timeout=30)
        assert r.returncode == 0 and r.stdout.strip() != "0", (
            f"provisiond is not polling in the VM (logread count: {r.stdout!r})"
        )

        yield {"mac12": mac12, "serve": serve, "port": serve_port}
    finally:
        serve.terminate()
        serve.wait(timeout=10)


def _seal(kit: Path, mac12: str, profile: Path, artifacts: list[str], epoch: str = "auto") -> int:
    cmd = [
        str(CONWRT), "provision", "envelope",
        "--profile", str(profile),
        "--model-id", "virtual-x86-64",
        "--mac", mac12,
        "--epoch", epoch,
        "--fleet-salt-file", str(kit / "fleet-salt"),
        "--signing-key-file", str(kit / "fleet-seed"),
        "--out", str(kit / "store"),
        "--dir", str(kit / "models"),
    ]
    for spec in artifacts:
        cmd += ["--artifact", spec]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    # the epoch is read off the CLI's own "sealed epoch N" line, never
    # off whichever token of its output happens to be digits first
    sealed = re.search(r"\bsealed epoch (\d+) ", r.stdout)
    assert sealed, f"no 'sealed epoch N' in the CLI's output:\n{r.stdout}"
    return int(sealed.group(1))


def _wait_ack(kit: Path, mac12: str, epoch: int, timeout: int = 90) -> dict:
    ack_path = kit / "store" / "acks" / f"{mac12}.json"
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            ack = json.loads(ack_path.read_text())
            if ack.get("epoch") == epoch:
                return ack
        except (OSError, json.JSONDecodeError):
            pass
        time.sleep(2)
    pytest.fail(f"no ack for epoch {epoch} within {timeout}s")


def _oracle(kit: Path, profile: Path) -> None:
    # the VM regenerates host keys every session (fresh overlay): keep
    # the learned key in the session's own store, never the shared one
    r = subprocess.run(
        [str(CONWRT), "profile", "check",
         "--profile", str(profile),
         "--model-id", "virtual-x86-64",
         "--ip", SSH_HOST, "--port", str(SSH_PORT),
         "--key", str(SSH_KEY), "--learn-host-key",
         "--dir", str(kit / "models")],
        capture_output=True, text=True, timeout=120,
        env={**os.environ, "CONWRT_KNOWN_HOSTS": str(kit / "known_hosts")},
    )
    assert r.returncode == 0, f"the oracle is not green:\n{r.stdout}\n{r.stderr}"


PROFILE = """
schema_version = "profile.v1"
id = "vm-backend"
description = "the VM e2e: a stub backend service delivered as artifacts"

[[services]]
name = "stub-backend"
enabled = true
running = true

[uci."dhcp.lan"]
ignore = "1"
"""


def test_backend_artifacts_delivered_converged_and_proved(openwrt_vm, provision_kit, adopted_vm, tmp_path):
    mac12 = adopted_vm["mac12"]
    # the stub backend: a real procd service that stays running
    backend = tmp_path / "stub-backend"
    backend.write_text("#!/bin/sh\nwhile true; do sleep 5; done\n")
    init = tmp_path / "stub-backend.init"
    init.write_text(
        "#!/bin/sh /etc/rc.common\nSTART=95\nUSE_PROCD=1\n"
        "start_service() {\n"
        "    procd_open_instance\n"
        "    procd_set_param command /usr/bin/stub-backend\n"
        "    procd_set_param respawn\n"
        "    procd_close_instance\n"
        "}\n"
    )
    import hashlib

    def sha(p: Path) -> str:
        return hashlib.sha256(p.read_bytes()).hexdigest()

    for f in (backend, init):
        r = subprocess.run(
            [str(CONWRT), "provision", "artifact", "--file", str(f),
             "--out", str(provision_kit / "store")],
            capture_output=True, text=True, timeout=60,
        )
        assert r.returncode == 0, r.stderr

    profile = tmp_path / "vm-backend.toml"
    profile.write_text(PROFILE)
    epoch = _seal(
        provision_kit, mac12, profile,
        [f"{sha(backend)}:stub-backend:/usr/bin:755",
         f"{sha(init)}:stub-backend:/etc/init.d:755"],
    )
    ack = _wait_ack(provision_kit, mac12, epoch)
    assert ack["applied"]
    assert all(c["pass"] for c in ack["checks"]), ack["checks"]
    assert ack["deadman_cancelled"]

    # the service is REALLY running in the VM (procd respawned it)
    r = _ssh("pgrep -x stub-backend", timeout=20)
    assert r.returncode == 0, "the stub backend is not running"

    # the independent oracle
    _oracle(provision_kit, profile)

    # eventual delivery: epoch 2 stops the service (the state changed
    # host-side; the device converges on its next poll)
    changed = tmp_path / "vm-backend-2.toml"
    changed.write_text(PROFILE.replace("running = true", "running = false"))
    epoch2 = _seal(provision_kit, mac12, changed, artifacts=[])
    _wait_ack(provision_kit, mac12, epoch2)
    _oracle(provision_kit, changed)
    r = _ssh("pgrep -x stub-backend", timeout=20)
    assert r.returncode != 0, "the backend should have stopped"


# An environment variable names the ipk, so the test runs wherever the
# backend is built and no one checkout's path is the only way in.
TMBG_IPK = Path(os.environ.get(
    "CONWRT_TEST_TMBG_IPK",
    str(Path.home() / "src" / "tollgate-module-basic-go" / "packaging" / "tollgate-wrt_v0.6.0-rc6_x86_64.ipk"),
))
TMBG_PROFILE = """
schema_version = "profile.v1"
id = "tollgate-backend-vm"
description = "the REAL tmbg backend, provision-delivered"

packages = ["curl", "jq"]

[[services]]
name = "tollgate-wrt"
enabled = true
running = true

[uci."dhcp.lan"]
ignore = "1"
"""


@pytest.mark.skipif(
    not TMBG_IPK.exists(),
    reason="no tmbg x86_64 ipk at CONWRT_TEST_TMBG_IPK (or the default path)",
)
def test_the_real_tmbg_backend_rides_the_envelope(openwrt_vm, provision_kit, adopted_vm, tmp_path):
    """The PRTA use case, live: the Go backend + its init + its lib,
    extracted from the real CI ipk and delivered as fleet-signed
    artifacts; the service answers on :2121."""
    import gzip
    import io
    import tarfile
    import tempfile

    mac12 = adopted_vm["mac12"]
    with tempfile.TemporaryDirectory() as x:
        # an .ipk is an ar archive: debian-binary + control + data.tar.gz
        raw = TMBG_IPK.read_bytes()
        data = None
        if raw.startswith(b"!<arch>\n"):
            # a proper ipk: an ar archive holding debian-binary,
            # control.tar.gz, data.tar.gz
            offset = 8
            while offset + 60 <= len(raw):
                header = raw[offset:offset + 60]
                name = header[:16].decode().strip()
                size = int(header[48:58].decode().strip())
                if name.startswith("data.tar"):
                    data = raw[offset + 60:offset + 60 + size]
                    break
                offset += 60 + size + (size % 2)
            assert data is not None, "the ipk has no data member"
        elif raw[:2] == b"\x1f\x8b":
            # the lane-local build shape: a gzip of a tar that HOLDS the
            # members (no ar wrapper)
            outer = gzip.decompress(raw)
            with tarfile.open(fileobj=io.BytesIO(outer)) as t:
                data = t.extractfile(
                    next(m for m in t.getmembers()
                         if m.name.lstrip("./").startswith("data.tar"))
                ).read()
        else:
            pytest.fail(f"unknown ipk shape: {raw[:8]!r}")
        (Path(x) / "data.tar.gz").write_bytes(data)
        with tarfile.open(Path(x) / "data.tar.gz") as tar:
            members = {m.name.lstrip("./"): m for m in tar.getmembers()}
            binary = tar.extractfile(members["usr/bin/tollgate-wrt"]).read()
            init = tar.extractfile(members["etc/init.d/tollgate-wrt"]).read()

    # the backend self-generates /etc/tollgate/config.json at first
    # start (the factory-config behavior the bench dossier recorded),
    # but expects the DIRECTORY to exist (the ipk's installer creates
    # it) — a marker artifact's `mkdir -p` provides it, and records the
    # provision adoption inside the backend's own config dir
    def put(name: str, data: bytes, dest: str, mode: str) -> str:
        f = tmp_path / name
        f.write_bytes(data)
        r = subprocess.run(
            [str(CONWRT), "provision", "artifact", "--file", str(f),
             "--out", str(provision_kit / "store")],
            capture_output=True, text=True, timeout=120,
        )
        assert r.returncode == 0, r.stderr
        import hashlib

        sha = hashlib.sha256(data).hexdigest()
        on_device = "tollgate-wrt" if name.endswith(".init") else name
        return f"{sha}:{on_device}:{dest}:{mode}"

    specs = [
        put("tollgate-wrt", binary, "/usr/bin", "755"),
        put("tollgate-wrt.init", init, "/etc/init.d", "755"),
        put("provision-marker", b"provisioned\n", "/etc/tollgate", "644"),
    ]
    profile = tmp_path / "tollgate-backend.toml"
    profile.write_text(TMBG_PROFILE)
    epoch = _seal(provision_kit, mac12, profile, specs)
    ack = _wait_ack(provision_kit, mac12, epoch, timeout=180)
    failed = [c["description"] for c in ack["checks"] if not c["pass"]]
    assert ack["applied"] and not failed, f"failed checks: {failed}"
    _oracle(provision_kit, profile)

    # the backend is REALLY answering on :2121 (from inside the DUT —
    # the same probe the api tier's health gate uses). The listener
    # binds a few seconds after procd reports running (the legacy
    # deploy slept 12s for the same reason): a bounded retry.
    deadline = time.time() + 45
    answered = ""
    while time.time() < deadline:
        r = _ssh("wget -q -O- -T 10 http://127.0.0.1:2121/ 2>/dev/null | head -c 40", timeout=30)
        if r.returncode == 0 and r.stdout.strip():
            answered = r.stdout.strip()
            break
        time.sleep(4)
    assert answered, "the backend did not answer on :2121 within 45s"
