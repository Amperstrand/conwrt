"""Shared pytest configuration.

Disables the soft-deprecation delay for every test run so migrated Python
commands stay fast under test; the notice itself still prints (and its
behavior is covered by tests/test_rust_migration.py).
"""

from __future__ import annotations

import os

os.environ.setdefault("CONWRT_RUST_MIGRATION_DELAY", "0")

# ---------------------------------------------------------------------------
# Network-egress guard for the hardware-safe tier (conwrt #563 root cause:
# 2026-10-25). Some configure-dispatch tests leave run_ssh-calling helpers
# unmocked, so a REAL `ssh root@192.168.1.1` executes. On a bench host
# where something answers 192.168.1.1:22 the call fails in ~0s and nobody
# notices; on CI runners the private-IP SYN is blackholed and every escaped
# call burns ConnectTimeout (measured: 51 tests = 640s vs 0.33s, ~2000x).
# Fix: unless a test tier explicitly wants the real network
# (CONWRT_REAL_NETWORK=1, set by the live/bench tiers), EVERY ssh/scp
# exec resolves to a stub that logs the invocation and fails instantly —
# escaped network egress becomes deterministic and visible instead of a
# probabilistic CI hang.
# ---------------------------------------------------------------------------

import importlib
import re
import shutil
import stat
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

# ---------------------------------------------------------------------------
# A session's notes are written by the terminal reporter. A `print()` from a
# session fixture's teardown is captured and never shown: the ssh stub's
# "intercepted N escaped network call(s)" line appeared only under `-s`, and
# it pointed at a log the stub deleted two lines later (both measured
# 2026-12-24) — so a run never said what had tried to leave.
# ---------------------------------------------------------------------------

_session_notes: list[str] = []

# What the ssh stub intercepted, one line per call, each naming its test.
# Next to the integration run logs: ignored by git, one file per checkout
# (a session empties it when it starts), still there when the note at the
# end of the run points at it.
SSH_STUB_CALLS = Path(__file__).resolve().parent.parent / "test-results" / "ssh-stub-calls.log"


def pytest_terminal_summary(terminalreporter, exitstatus):
    for note in _session_notes:
        terminalreporter.write_line(note)


@pytest.fixture(scope="session", autouse=True)
def _ssh_egress_stub():
    if os.environ.get("CONWRT_REAL_NETWORK") == "1":
        yield
        return
    stub_dir = Path(tempfile.mkdtemp(prefix="conwrt-ssh-stub-"))
    log_path = SSH_STUB_CALLS
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text("")
    for tool in ("ssh", "scp", "sftp"):
        stub = stub_dir / tool
        stub.write_text(
            "#!/bin/sh\n"
            f'printf "%s\\t{tool}\\t%s\\n" "${{PYTEST_CURRENT_TEST:-<no test>}}" "$*" >> "{log_path}"\n'
            'echo "conwrt-test-stub: network egress blocked '
            f'({tool})" >&2\n'
            "exit 255\n"
        )
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    os.environ["CONWRT_SSH_STUB_LOG"] = str(log_path)
    old_path = os.environ["PATH"]
    os.environ["PATH"] = f"{stub_dir}:{old_path}"
    try:
        yield
    finally:
        os.environ["PATH"] = old_path
        shutil.rmtree(stub_dir, ignore_errors=True)
        if log_path.exists():
            calls = log_path.read_text().splitlines()
            tests = sorted({line.split("\t", 1)[0].split(" (")[0] for line in calls})
            if calls:
                _session_notes.append(
                    f"[conwrt] ssh stub intercepted {len(calls)} escaped network call(s) from "
                    f"{len(tests)} test(s); {log_path.parent.name}/{log_path.name} names each call:")
                _session_notes.extend(f"[conwrt]   {nodeid}" for nodeid in tests)


@pytest.fixture(scope="session", autouse=True)
def _no_probe_retry_wait():
    """Same tier, same reason: the blank-password audit
    (conwrt.device_credentials) retries a failing probe with a real pause
    between tries, because a dropbear restart right before the audit is
    routine. Against the egress stub every dial fails at once, so the retries
    are only a wait (measured 2026-12-09: 8 s per unmocked configure test).
    Tiers that dial for real keep the production pacing.
    """
    if os.environ.get("CONWRT_REAL_NETWORK") == "1":
        yield
        return
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    from conwrt import device_credentials

    saved = device_credentials._PROBE_RETRY_DELAY
    device_credentials._PROBE_RETRY_DELAY = 0.0
    try:
        yield
    finally:
        device_credentials._PROBE_RETRY_DELAY = saved


@pytest.fixture(scope="session", autouse=True)
def _config_inline_key_under_tmp():
    """Same tier, same switch: `load_config` materialises an inline SSH key
    into a file under the checkout's `data/` (conwrt #1406) — right for a
    real run, and under a test hit from a dozen modules that load configs
    with inline keys. (The leak guard below sees the first of them create
    the file; the rest overwrite it in place, which a watch on entries
    cannot see — so this one is redirected for the whole tier.) The
    production default is untouched: this lasts the session.
    """
    if os.environ.get("CONWRT_REAL_NETWORK") == "1":
        yield
        return
    scripts = _CHECKOUT / "scripts"
    if str(scripts) not in sys.path:
        sys.path.insert(0, str(scripts))
    module = sys.modules.get("config")
    if module is None:
        import importlib

        module = importlib.import_module("config")
    held = Path(getattr(module, "__file__", "") or "").resolve()
    if held != (scripts / "config.py").resolve() or not hasattr(module, "_DATA_DIR"):
        pytest.exit(f"conftest: `config` is {held}, not scripts/config.py — cannot redirect its inline-key file", returncode=2)
    own = Path(tempfile.mkdtemp(prefix="conwrt-inline-key-"))
    saved = module._DATA_DIR
    module._DATA_DIR = own
    try:
        yield
    finally:
        module._DATA_DIR = saved
        shutil.rmtree(own, ignore_errors=True)


# ---------------------------------------------------------------------------
# "The latest OpenWrt of track N" is a network answer. `conwrt flow` resolves
# a track ("24", "25") by asking downloads.openwrt.org, and so did twelve
# unit-tier tests in three files (counted 2026-12-24). Three of them compare
# the render with the committed wizard bundle — a byte-compare against the
# network, green or red by upstream's release clock and not by the diff. On
# 2026-12-20, in a rollout window where the release listing said 25.12.7 and
# ASU's latest.json still said 25.12.6, that turned master red on its own,
# and every PR red with it (#1258).
#
# Same tier, same switch as the ssh stub above: unless a tier wants the real
# network, the resolver is frozen to the versions the committed bundle was
# baked with. #589 froze it inside the bundle freshness check alone.
# ---------------------------------------------------------------------------

WIZARD_BUNDLE = Path(__file__).resolve().parent.parent / "docs" / "wizard-bundle.json"
_VERSION_IN_HEADER = re.compile(r"^# OpenWrt (\d+\.\d+(?:\.\d+)*) · ", re.MULTILINE)
_wizard_bundle_state: tuple[tuple[int, int], tuple[set[int], dict[int, str]]] | None = None


class TrackPin:
    """A frozen resolver: the latest of track N is what the bundle was baked
    with. `asked` lists the tracks the code under test has looked up; a pin
    that is given a `seen` set also notes there which tests asked.
    """

    def __init__(self, tracks: set[int], recorded: dict[int, str], seen: set[str] | None = None):
        self.tracks = tracks
        self.recorded = recorded
        self.seen = seen
        self.asked: list[int] = []

    def __call__(self, major: int) -> str:
        self.asked.append(major)
        if self.seen is not None:
            self.seen.add(os.environ.get("PYTEST_CURRENT_TEST", "").split(" (")[0])
        return self.recorded.get(major, "")


def _wizard_bundle_tracks() -> tuple[set[int], dict[int, str]]:
    """The bundle's tracks and the version each was baked with, read once
    per state of the file. A track's version is read from the renders filed
    under that track's own key, never from the first header met anywhere:
    the bundle also lists "24.10", and the renders under that key carry
    "24.10" itself.
    """
    global _wizard_bundle_state
    st = WIZARD_BUNDLE.stat()
    stamp = (st.st_mtime_ns, st.st_size)
    if _wizard_bundle_state is not None and _wizard_bundle_state[0] == stamp:
        return _wizard_bundle_state[1]
    import json

    bundle = json.loads(WIZARD_BUNDLE.read_text())
    tracks = {int(v) for v in bundle["versions"] if v.isdigit()}
    recorded: dict[int, str] = {}
    for flows in bundle["rendered"].values():
        for versions in flows.values():
            for version, rend in versions.items():
                found = _VERSION_IN_HEADER.search(rend["shell"]) if version.isdigit() else None
                if found:
                    recorded[int(version)] = found.group(1)
    _wizard_bundle_state = (stamp, (tracks, recorded))
    return tracks, recorded


def _track_resolver():
    scripts = str(WIZARD_BUNDLE.parent.parent / "scripts")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    return importlib.import_module("profile.target")


@pytest.fixture(scope="session", autouse=True)
def _frozen_release_tracks():
    seen: set[str] = set()
    if os.environ.get("CONWRT_REAL_NETWORK") == "1":
        yield seen
        return
    tracks, recorded = _wizard_bundle_tracks()
    target = _track_resolver()
    live = target.latest_openwrt_version
    target.latest_openwrt_version = TrackPin(tracks, recorded, seen)
    try:
        yield seen
    finally:
        target.latest_openwrt_version = live
        if seen:
            _session_notes.append(
                f"[conwrt] the frozen track resolver answered {len(seen)} test(s) that render an OpenWrt track:")
            _session_notes.extend(f"[conwrt]   {nodeid}" for nodeid in sorted(seen))


@pytest.fixture
def frozen_wizard_versions(request, monkeypatch) -> Iterator[TrackPin]:
    """A pin of the test's own over the session's: the same frozen versions,
    with `asked` counting from this test. For a test that compares renders
    with the bundle — in any tier — and it ends with
    `assert pin.tracks <= set(pin.asked)`: a render path that stops
    consulting the resolver leaves the freeze unused, nothing is pinned any
    more, and the network is back in the test without a sign.

    To show the freeze holding, a test asks first for a resolver of its own
    that has moved, then for this one: same-scope fixtures are set up in
    argument order, so the freeze goes on top.
    """
    seen = request.getfixturevalue("_frozen_release_tracks")
    tracks, recorded = _wizard_bundle_tracks()
    missing = sorted(tracks - recorded.keys())
    if missing:
        pytest.fail(
            f"{WIZARD_BUNDLE.name} records no version for track "
            f"{', '.join(map(str, missing))}: no render under it carries a "
            "`# OpenWrt <version> ·` header"
        )
    pin = TrackPin(tracks, recorded)
    monkeypatch.setattr(_track_resolver(), "latest_openwrt_version", pin)
    yield pin
    if pin.asked:
        seen.add(request.node.nodeid)


# ---------------------------------------------------------------------------
# The unit tier leaves nothing in the checkout (conwrt #1406). One `make ci`
# in a fresh lane, 2026-12-24, left four kinds of file under the checkout's
# own directories: `data/.inline-ssh-key.pub` (config.py materialises an
# inline key there when a config is loaded), `data/bench/<place>/…` (the
# bench_probe and bench_adopt CLIs' evidence root), `runs/<stamp>-fieldlab/`
# (fieldlab's run records) and `scripts/data/backups/<serial>/…` (partition
# dumps). Those scripts resolve their output from the repository root, and
# the tests that drive them never redirected it. Two costs: a lane's `data/`
# is where real, gitignored, operator-private material lives (device
# credentials, inventory cache, probe evidence), so test stubs landing there
# make "is this real?" a question at every stop; and `scripts/dev-session.sh
# stop` refuses to remove a lane whose `data/` holds anything but
# `.gitkeep`, so every lane that ran the tests had to hand-inspect and
# hand-delete before it could retire.
#
# The production defaults are right for a real run — the isolation belongs
# to the tests. This guard makes a leak fail the test that caused it, by
# name, with the path. It watches entries, not contents: a file that is
# overwritten in place is not seen. And it does not blame a test under an
# xdist worker — a parallel worker's leak would land on whichever test
# happened to run next — only the session-end backstop.
#
# Same tier, same switch as the ssh stub above: a tier that wants the real
# network (the live and bench tiers) may write its evidence where it
# always has.
# ---------------------------------------------------------------------------

_CHECKOUT = Path(__file__).resolve().parent.parent
_LOCAL_ROOTS = ("data", "runs", "scripts/data")


def _under(root: Path) -> Iterator[str]:
    """Every directory and file under `root`, relative to it."""
    for dirpath, dirnames, filenames in os.walk(root):
        here = Path(dirpath).relative_to(root)
        if str(here) != ".":
            yield str(here)
        for name in dirnames:
            yield str(here / name) if str(here) != "." else name
        for name in filenames:
            yield str(here / name) if str(here) != "." else name


class _CheckoutWatch:
    """What a checkout held when the session started, and what has been
    added under its local-data roots since. Paths are relative to the
    checkout (`base`, the repository by default)."""

    def __init__(self, base: Path = _CHECKOUT) -> None:
        self.base = base
        self.known: set[str] = set()
        self._refresh()

    def _now(self) -> set[str]:
        """Every root that exists, and everything under it."""
        now: set[str] = set()
        for name in _LOCAL_ROOTS:
            if (self.base / name).exists():
                now.add(name)
                now.update(self._under_root(name))
        return now

    def _refresh(self) -> None:
        self.known = self._now()
        self.stamps: dict[str, int] = {}
        for rel in self.known:
            path = self.base / rel
            if path.is_dir():
                self.stamps[rel] = path.stat().st_mtime_ns

    def _under_root(self, name: str) -> set[str]:
        if not (self.base / name).exists():
            return set()
        return {f"{name}/{entry}" for entry in _under(self.base / name)}

    def _touched(self) -> bool:
        """Has anything been added or removed under a root since the last
        look? A directory's mtime changes when an entry in it is created or
        removed, so a handful of stats answer it; a root that appears or
        disappears counts too."""
        for rel, stamp in self.stamps.items():
            path = self.base / rel
            try:
                if path.stat().st_mtime_ns != stamp:
                    return True
            except OSError:
                return True
        return any(
            (self.base / name).exists() != (name in self.known) for name in _LOCAL_ROOTS
        )

    def left_behind(self) -> list[str]:
        """Paths added under the roots since the last call that found any —
        each reported once."""
        if not self._touched():
            return []
        new = sorted(self._now() - self.known)
        if new:
            self._refresh()
        return new


_checkout_watch = _CheckoutWatch()


def _watches_the_checkout() -> bool:
    return os.environ.get("CONWRT_REAL_NETWORK") != "1" and not os.environ.get(
        "PYTEST_XDIST_WORKER"
    )


_LEFT_BEHIND = (
    "left behind in the checkout (conwrt #1406): {paths} — a test's output belongs under "
    "tmp_path, not under the repository"
)


def _nothing_left_behind_or_fail() -> None:
    """The per-test verdict, for the test that just finished."""
    left = _checkout_watch.left_behind()
    if left:
        pytest.fail(_LEFT_BEHIND.format(paths=", ".join(left)), pytrace=False)


def _note_what_the_session_left(session) -> None:
    """The backstop: what no single test was blamed for — left by a session
    fixture, between tests, or by a parallel worker (which the per-test
    check does not blame). It makes the run fail, and says what and how
    much."""
    left = _checkout_watch.left_behind()
    if not left:
        return
    _session_notes.append(
        f"[conwrt] the session left {len(left)} path(s) in the checkout "
        "(conwrt #1406; no single test was blamed — a session fixture, or a parallel worker):"
    )
    _session_notes.extend(f"[conwrt]   {path}" for path in left)
    session.exitstatus = pytest.ExitCode.TESTS_FAILED


@pytest.fixture(autouse=True)
def _leaves_nothing_in_the_checkout():
    """After the test and its own fixtures are finished, nothing new may be
    under the checkout's local-data roots. Autouse fixtures are torn down
    last, so what is still there is a leftover, not a cleanup in progress."""
    if not _watches_the_checkout():
        yield
        return
    yield
    _nothing_left_behind_or_fail()


@pytest.hookimpl(trylast=True)
def pytest_sessionfinish(session, exitstatus):
    """Last, so session fixtures have been torn down first: a path they
    clean up is not a leftover."""
    if os.environ.get("CONWRT_REAL_NETWORK") == "1" or os.environ.get("PYTEST_XDIST_WORKER"):
        return
    _note_what_the_session_left(session)
