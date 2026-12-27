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
#
# What a test may do with a dial (#1394). One that means a helper to answer
# mocks it. A test file where no dial may leave says so, with
# `usefixtures("no_dial_leaves")`: each of its tests fails at teardown if
# the stub saw one — green on a dial nobody mocked is the "passes on the
# wrong path" shape of #1097 (30 tests and 104 calls a run, counted
# 2026-12-24; one of them had said that ssh accepts a bracketed address,
# which it does not). A test that MEANS its dial to fail says so with
# `stubbed_dials`, and asserts the stub saw it.
#
# What the stub saw is the run's to judge too (pytest_sessionfinish, and
# once more at process exit for what came after it): a test the assertion
# could not fail (xfail), a dial that names no test at all, and a dial
# written under the name of a test that is not in the run, fail the run.
# Under pytest-xdist a worker hands its verdict to the controller in a file
# (`_pass_the_verdict_along`): the worker's exit status is not the run's.
# ---------------------------------------------------------------------------

import atexit
import importlib
import json
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

import host_guard

# ---------------------------------------------------------------------------
# The host these tests run on is not theirs to change (tests/host_guard.py).
# The account that runs the tier may have passwordless root; a test that
# leaves one call site unmocked does not fail — it runs `sudo -n ip addr add
# … dev eth0` on the workstation. From before collection to the end of the
# run, every process the code under test starts is asked whether it would
# change the host, the host's programs are shims on PATH for whatever starts
# past that guard, and a test that MEANS a host command says so
# (`@pytest.mark.host_command(reason="…")`, or a tier marker — integration,
# bench, live — whose runs are on rigs and VMs). A refusal fails the test
# that reached it, by name, with the command; the record of what was asked
# is in the run's summary. Imported at the top on purpose: a guard that
# cannot be imported takes every test with it — the failure that closes.
# ---------------------------------------------------------------------------

pytest_plugins = ["pytester"]


def pytest_addoption(parser):
    host_guard.addoption(parser)


@pytest.hookimpl(trylast=True)
def pytest_configure(config):
    """Last of the configure hooks: the guard's log lives under pytest's temp
    dir, which the tmpdir plugin's own pytest_configure has made by then."""
    host_guard.register(config)


@pytest.fixture(scope="module")
def passwordless_sudo():
    """For the integration modules that build a throwaway netns with sudo: the
    probe runs HERE — when a test of the module is about to run — never at
    import. At import it ran for every run, `--collect-only` and
    `-m "not integration"` included, before any test could say it meant it;
    the unit tier's host guard refuses that now (tests/test_host_guard.py
    fails a module that brings it back). The tests that take this fixture
    carry the `integration` marker, which opts them in: the real PATH, the
    real sudo. A module-scoped skip repeats for each test of the module.
    """
    needs = ["Linux"] if not sys.platform.startswith("linux") else []
    needs += [tool for tool in ("bash", "ip") if not shutil.which(tool)]
    if needs or subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0:
        pytest.skip("needs Linux, iproute2, and passwordless sudo (isolated netns): "
                    + (", ".join(needs) + " missing" if needs else "sudo -n true failed"))
# ---------------------------------------------------------------------------
# A session's notes are written by the terminal reporter. A `print()` from a
# session fixture's teardown is captured and never shown: the ssh stub's
# "intercepted N escaped network call(s)" line appeared only under `-s`, and
# it pointed at a log the stub deleted two lines later (both measured
# 2026-12-24) — so a run never said what had tried to leave.
# ---------------------------------------------------------------------------

_session_notes: list[str] = []

# What the ssh stub intercepted, one line per call, each naming its test.
# Next to the integration run logs, ignored by git, still there when the
# note at the end of the run points at it. One call log per test session:
# two sessions in one checkout — two terminals, two workers — must not
# empty or read each other's. CONWRT_SSH_STUB_LOG_DIR names another
# directory: a run started from a test (the guard's own selftest) keeps its
# logs out of the checkout's, and removes them itself.
SSH_STUB_CALLS_DIR = Path(os.environ.get("CONWRT_SSH_STUB_LOG_DIR")
                          or Path(__file__).resolve().parent.parent / "test-results")
_STUB_LOG_KEEP = 24 * 60 * 60
_stub_log: Path | None = None
# the lines of the stub log the verdict at session end has judged: what is
# written after them came late, and is judged at process exit
_judged_lines = 0
_DIALS_LEFT: dict[str, list[str]] = {}
# every test of the run, by id — a stub-log line under another name is no test's
_collected: set[str] = set()

# What pytest appends to a test's id while it runs it: `…::test_x[a (b)] (call)`.
_PHASE = re.compile(r" \((?:call|setup|teardown)\)$")


def _test_of(tag: str) -> str:
    """The test a stub-log line names. Only the trailing phase comes off: a
    test id can hold " (" of its own, and two such ids are two tests."""
    return _PHASE.sub("", tag)

# The clients of this machine, read at import — before the stub below is on
# PATH — and never the stub, wherever this runs: a run started from a test
# (the guard's own selftest) begins with its parent's stub already on PATH,
# where `shutil.which` answers with it. A test that is about what the REAL
# client parses takes them from here.
_STUB_DIR_PREFIX = "conwrt-ssh-stub-"


def _which_real(tool: str) -> str | None:
    """Where this machine's own *tool* is: the first on PATH outside a stub's
    directory, or None."""
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        if not directory or Path(directory).name.startswith(_STUB_DIR_PREFIX):
            continue
        found = shutil.which(tool, path=directory)
        if found:
            return found
    return None


_REAL_CLIENTS = {tool: _which_real(tool) for tool in ("ssh", "scp", "sftp")}


def pytest_terminal_summary(terminalreporter, exitstatus):
    for note in _session_notes:
        terminalreporter.write_line(note)


def pytest_collection_finish(session) -> None:
    """What a stub-log line may name: every test of the run, by id."""
    _collected.update(item.nodeid for item in session.items)


def _tests_the_run_failed(session) -> set[str]:
    """The tests pytest reported failed, or in error at setup or teardown —
    by id. The guard did fail those, and owes no note that says it could not."""
    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    if reporter is None:
        return set()
    return {report.nodeid for kind in ("failed", "error") for report in reporter.stats.get(kind, ())}


def _judge_what_the_stub_saw(session) -> None:
    """The stub's account of the run, and the run's verdict on it. The
    teardown assertion of `no_dial_leaves` fails its test — except where
    pytest is told not to fail it (xfail): there the record is what the run
    is failed on. So is a dial that names no test: a child started without
    PYTEST_CURRENT_TEST, which no assertion could ever have seen. And a dial
    under the name of a test that is not in the run: a child started with
    PYTEST_CURRENT_TEST changed hides a dial from the only test that could
    have failed on it. A dial that comes after this is judged at process
    exit (`_judge_what_came_late`)."""
    global _judged_lines
    first_note = len(_session_notes)
    if _stub_log is not None:
        try:
            calls = _stub_log.read_text().splitlines()
        except OSError:
            calls = []
        else:
            _judged_lines = len(calls)
        tags = [_test_of(line.split("\t", 1)[0]) for line in calls]
        named = sorted({tag for tag in tags if tag != "<no test>"})
        alien = [tag for tag in named if _collected and tag not in _collected]
        tests = [tag for tag in named if tag not in alien]
        loose = [line for line, tag in zip(calls, tags, strict=True) if tag == "<no test>"]
        left = sorted(nodeid for nodeid in _DIALS_LEFT if nodeid not in _tests_the_run_failed(session))
        if tests or alien:
            _session_notes.append(
                f"[conwrt] ssh stub intercepted {len(calls)} escaped network call(s) from "
                f"{len(tests)} test(s); {_stub_log.parent.name}/{_stub_log.name} names each call:")
            _session_notes.extend(f"[conwrt]   {nodeid}" for nodeid in tests)
        if loose:
            _session_notes.append(
                f"[conwrt] {len(loose)} of them name no test — a child was started without "
                "PYTEST_CURRENT_TEST, and the guard cannot attribute them:")
            _session_notes.extend(f"[conwrt]   {line.split(chr(9), 1)[-1][:160]}" for line in loose[:10])
        if alien:
            _session_notes.append(
                f"[conwrt] {len(alien)} of them name a test that is not in this run — a child was "
                "started with PYTEST_CURRENT_TEST changed, and no assertion could have seen them:")
            _session_notes.extend(f"[conwrt]   {nodeid}" for nodeid in alien[:10])
        if left:
            _session_notes.append(
                f"[conwrt] a dial left {len(left)} test(s) that the guard could not fail (xfail?):")
            _session_notes.extend(f"[conwrt]   {nodeid}" for nodeid in left)
        if loose or alien or left:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
    _take_the_workers_verdicts(session)
    _pass_the_verdict_along(session, _session_notes[first_note:])


def _take_the_workers_verdicts(session) -> None:
    """On the controller under pytest-xdist: what the workers passed along
    (`_pass_the_verdict_along`). Their notes are the run's to print, and a
    worker that failed its part fails the run. The files are this run's
    only, by its id, and are consumed here; ones no controller took are
    swept with the call logs."""
    # the run's id is the node manager's, which the session plugin holds
    dist = session.config.pluginmanager.get_plugin("dsession")
    run = getattr(getattr(dist, "nodemanager", None), "testrunuid", None)
    if not run:
        return
    for relayed in sorted(SSH_STUB_CALLS_DIR.glob(f"ssh-stub-relay.{run}.*")):
        try:
            notes = relayed.read_text(encoding="utf-8").splitlines()
            relayed.unlink()
        except OSError:
            continue
        _session_notes.extend(notes)
        if relayed.name.endswith(".fail"):
            session.exitstatus = pytest.ExitCode.TESTS_FAILED


def _pass_the_verdict_along(session, notes: list[str]) -> None:
    """On a worker under pytest-xdist: the controller's to know, in a file
    named for the run and this worker — a worker's exit status is not the
    run's, and its summary is not what the run prints. Where the file
    cannot be written, on stderr instead, where what a worker prints is
    forwarded."""
    worker = os.environ.get("PYTEST_XDIST_WORKER")
    if not worker or not notes:
        return
    failed = session.exitstatus == pytest.ExitCode.TESTS_FAILED
    relayed = SSH_STUB_CALLS_DIR / (
        f"ssh-stub-relay.{os.environ.get('PYTEST_XDIST_TESTRUNUID', 'unknown')}.{worker}."
        f"{'fail' if failed else 'note'}")
    try:
        SSH_STUB_CALLS_DIR.mkdir(parents=True, exist_ok=True)
        relayed.write_text("\n".join(notes) + "\n", encoding="utf-8")
    except OSError:
        print("\n".join(notes), file=sys.stderr)


def _new_stub_log() -> Path:
    """This session's call log, empty. A file per session would collect in
    test-results/ for as long as the checkout: a day old is swept."""
    SSH_STUB_CALLS_DIR.mkdir(parents=True, exist_ok=True)
    for old in [*SSH_STUB_CALLS_DIR.glob("ssh-stub-calls.*.log"),
                *SSH_STUB_CALLS_DIR.glob("ssh-stub-relay.*"),
                SSH_STUB_CALLS_DIR / "ssh-stub-calls.log"]:
        try:
            if time.time() - old.stat().st_mtime > _STUB_LOG_KEEP:
                old.unlink()
        except OSError:
            pass
    handle, name = tempfile.mkstemp(prefix=f"ssh-stub-calls.{os.getpid()}.", suffix=".log",
                                    dir=SSH_STUB_CALLS_DIR)
    os.close(handle)
    return Path(name)


def _retire_stub(stub_dir: Path, old_path: str) -> None:
    """At process end — after the threads a test left behind are joined:
    until then the stub is what a late dial reaches, not the network."""
    os.environ["PATH"] = old_path
    shutil.rmtree(stub_dir, ignore_errors=True)


def _judge_what_came_late() -> None:
    """At process end, after the stub is retired — so after the threads a
    test left behind were joined, and whatever they still dialled reached
    the stub and was written down: a line the verdict at session end did
    not count. Nothing of pytest's is running to fail a test by then, and
    the status it printed stands: os._exit is the one way to make the
    process say 1. It is said on stderr first, and the streams are flushed."""
    if _stub_log is None:
        return
    try:
        late = _stub_log.read_text().splitlines()[_judged_lines:]
    except OSError:
        return
    if not late:
        return
    print(f"[conwrt] {len(late)} dial(s) reached the ssh stub after the run was judged — from a "
          "thread or a child a test left behind — and the status printed above did not count them:",
          file=sys.stderr)
    for line in late[:10]:
        print(f"[conwrt]   {line[:200]}", file=sys.stderr)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):
            pass
    os._exit(1)


@pytest.fixture(scope="session", autouse=True)
def _ssh_egress_stub():
    global _stub_log
    if os.environ.get("CONWRT_REAL_NETWORK") == "1":
        yield
        return
    stub_dir = Path(tempfile.mkdtemp(prefix="conwrt-ssh-stub-"))
    log_path = _new_stub_log()
    # dbclient too (dropbear's client): the host guard asks a loopback
    # destination as this host, and a dbclient to the unit was the one client
    # neither asked nor stubbed (review 2).
    for tool in ("ssh", "scp", "sftp", "dbclient"):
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
    _stub_log = log_path
    # atexit runs what was registered last, first: the late dials are judged
    # once the stub is retired — after the threads a test left behind were
    # joined, and whatever they still dialled was written to the log
    atexit.register(_judge_what_came_late)
    atexit.register(_retire_stub, stub_dir, old_path)
    yield


@pytest.fixture
def stubbed_dials() -> Callable[[], list[str] | None]:
    """What the stub intercepted from THIS test so far: the command lines.

    None where there is no stub (the real-network tier). For a test that
    means its dial to fail (#1394): it says so, and asserts that the stub saw
    the dial — not merely that something, somewhere, failed.
    """
    def read() -> list[str] | None:
        log = os.environ.get("CONWRT_SSH_STUB_LOG")
        if not log:
            return None
        test = _test_of(os.environ.get("PYTEST_CURRENT_TEST", ""))
        with open(log, encoding="utf-8", errors="replace") as handle:
            return [line.split("\t", 2)[2] for line in handle.read().splitlines()
                    if _test_of(line.split("\t", 1)[0]) == test]
    return read


@pytest.fixture
def no_dial_leaves(stubbed_dials):
    """For a test file whose tests must dial nothing (`usefixtures` at module
    level): each of its tests fails at teardown if the stub saw a dial from
    it. Green on a dial nobody mocked is the "passes on the wrong path" shape
    (#1394, #1097); where a dial is MEANT to fail, a test says so with
    `stubbed_dials` instead. The dial is recorded as well as raised: for a
    test pytest is not to fail (xfail) the assertion is swallowed, and the
    record is what the run is failed on (pytest_sessionfinish). A dial from
    an earlier test's leftover thread is named under the test running at
    the time — look to the spawner, not to the test named.
    """
    yield
    dials = stubbed_dials()
    if dials:
        _DIALS_LEFT[_test_of(os.environ.get("PYTEST_CURRENT_TEST", ""))] = dials
    assert not dials, f"a dial left this test — mock what it meant to control: {dials}"


@pytest.fixture
def real_client() -> Callable[[str], Path]:
    """`real_client("ssh")`: that binary of this machine — not the tier's stub.

    For a test that is about what the REAL client parses. A dial it makes is
    neither intercepted nor counted: it goes wherever the test sends it, so
    that is the loopback and nowhere else.
    """
    def find(tool: str) -> Path:
        found = _REAL_CLIENTS.get(tool)
        if not found:
            pytest.skip(f"no {tool} binary on this machine")
        return Path(found)
    return find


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
# network, downloads.openwrt.org's release listing is frozen to the releases
# the committed bundle was baked with. The rule that turns a listing into a
# version stays real — only the source is replaced — so a bake, a render and
# the ASU fallback all run the code that ships. #589 froze the resolver
# inside the bundle freshness check alone.
#
# Same for each release's image listing (profiles.json, read for the `#
# firmware:` line of a render, #1413): unreadable in this tier, it is
# answered as it is offline — the file the committed bundle recorded for
# the model in that release — and a release the bundle does not record
# renders the old rule's URL, marked unchecked.
# ---------------------------------------------------------------------------

WIZARD_BUNDLE = Path(__file__).resolve().parent.parent / "docs" / "wizard-bundle.json"


def _track_resolver():
    scripts = str(WIZARD_BUNDLE.parent.parent / "scripts")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    return importlib.import_module("profile.target")


def _here() -> str:
    return _test_of(os.environ.get("PYTEST_CURRENT_TEST", ""))


class TrackPin:
    """A frozen resolver over the frozen listing: the latest of a track is
    the newest release the bundle records under it. `tracks` is what the
    bundle offers, `recorded` the release each resolves to, and `asked`
    lists the tracks the code under test has looked up.
    """

    def __init__(self, releases: list[str], tracks: list[str]):
        rule = _track_resolver().newest_release
        self.tracks = set(tracks)
        self.releases = releases
        self.recorded = {track: rule(releases, track) for track in tracks}
        self.asked: list[str] = []

    def __call__(self, track) -> str:
        self.asked.append(str(track))
        return _track_resolver().newest_release(self.releases, str(track))


class FrozenImages:
    """The release's image listing, unreadable — "could not be read" for
    every (release, target) — with `asked` holding what the code under test
    looked up. A test that bakes ends with every target accounted for
    (tests/test_generate_site.py): a bake that stopped asking would publish
    the bundle's own record of itself, and nothing offline could tell."""

    def __init__(self) -> None:
        self.asked: set[tuple[str, str]] = set()

    def __call__(self, release, target_dir):
        self.asked.add((str(release), str(target_dir)))
        return None


@pytest.fixture(scope="session", autouse=True)
def _frozen_release_tracks():
    seen: set[str] = set()
    if os.environ.get("CONWRT_REAL_NETWORK") == "1":
        yield seen
        return
    target = _track_resolver()
    releases = target.bundle_releases(WIZARD_BUNDLE)
    live_listing, live_resolver = target.openwrt_releases, target.latest_openwrt_version
    live_images = target.release_images

    def frozen_listing() -> list[str]:
        seen.add(_here())
        return releases

    # Resolved without the real resolver's cache: a test that replaces the
    # listing (the lookup-failure test) must not be answered from it.
    def frozen_resolver(track) -> str:
        return target.newest_release(target.openwrt_releases(), str(track))

    # "The listing could not be read": no curl from the unit tier, and the
    # answer is the committed bundle's (profile.target.bundle_images).
    frozen_images = FrozenImages()

    target.openwrt_releases = frozen_listing
    target.latest_openwrt_version = frozen_resolver
    target.release_images = frozen_images
    try:
        yield seen
    finally:
        target.openwrt_releases = live_listing
        target.latest_openwrt_version = live_resolver
        target.release_images = live_images
        if seen:
            _session_notes.append(
                f"[conwrt] the frozen release listing answered {len(seen)} test(s) that resolve an OpenWrt track:")
            _session_notes.extend(f"[conwrt]   {nodeid}" for nodeid in sorted(seen))


@pytest.fixture(scope="session")
def frozen_release_images(_frozen_release_tracks) -> FrozenImages:
    """The tier's unreadable image listing (see FrozenImages). None to ask
    in the real-network tier: there the listing is read."""
    if os.environ.get("CONWRT_REAL_NETWORK") == "1":
        pytest.skip("this tier wants the real network")
    frozen = _track_resolver().release_images
    assert isinstance(frozen, FrozenImages)
    return frozen


@pytest.fixture
def frozen_wizard_versions(request, monkeypatch) -> Iterator[TrackPin]:
    """A pin of the test's own over the session's: the same frozen releases,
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
    target = _track_resolver()
    tracks = list(json.loads(WIZARD_BUNDLE.read_text())["versions"])
    pin = TrackPin(target.bundle_releases(WIZARD_BUNDLE), tracks)
    missing = [track for track in tracks if not pin.recorded[track]]
    if missing:
        pytest.fail(
            f"{WIZARD_BUNDLE.name} records no release for track "
            f"{', '.join(missing)}: no render under it carries a "
            "`# OpenWrt <N.M.K> ·` header"
        )
    monkeypatch.setattr(target, "latest_openwrt_version", pin)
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
    clean up is not a leftover — and what the ssh stub saw is the whole
    run's by then — on a worker too, which hands its verdict to the
    controller (`_pass_the_verdict_along`)."""
    _judge_what_the_stub_saw(session)
    if os.environ.get("CONWRT_REAL_NETWORK") == "1" or os.environ.get("PYTEST_XDIST_WORKER"):
        return
    _note_what_the_session_left(session)


# ---------------------------------------------------------------------------
# Which ucode interpreter the on-device-ucode tests run on (ADR-0017):
# tests/ucode_interpreter.py says which one, and makes an interpreter that does
# not run a failure rather than a skip. The fixture lives here, not as an import
# in each test module: a test takes it as a parameter of the same name, and an
# imported name reused as a parameter is F811 to ruff. Imported here, not at the
# top: a conftest that fails to import takes every test with it.
# ---------------------------------------------------------------------------


@pytest.fixture
def ucode_env(monkeypatch: pytest.MonkeyPatch) -> tuple[Path, str]:
    """The interpreter under test as (binary, LD_LIBRARY_PATH), with its libraries in
    the environment child processes inherit. There is no module path to set: ucode reads
    none from the environment (tests/ucode_interpreter.py)."""
    from ucode_interpreter import resolve

    chosen = resolve()
    if chosen is None:
        pytest.skip("no usable ucode interpreter: set UCODE=..., or run scripts/ucode-toolchain.sh build")
    _, lib = chosen
    if lib:
        monkeypatch.setenv("LD_LIBRARY_PATH", lib)
    else:
        # not an empty value: in a search list an empty entry can mean the current directory
        monkeypatch.delenv("LD_LIBRARY_PATH", raising=False)
    return chosen


# ---------------------------------------------------------------------------
# The minimum supported OpenWrt release (owner ruling 2026-12-25).
# ---------------------------------------------------------------------------

@pytest.fixture
def allow_unsupported_openwrt(monkeypatch):
    """Opt-in for a test that renders or requests an OpenWrt version BELOW the
    minimum supported release (25.12.7) only for the test's sake.

    The minimum is refused by default on every path
    (docs/version-pins-ssot.md, "Policy floors"; the rule itself is
    tests/test_version_pins_minimum.py). The tests that take this fixture keep
    their 24.10.x / 25.12.6 fixtures because what they assert — a flow's
    shape, an ASU request's cache key, a registry profile name — does not
    depend on the release being supported. The override is the product's one
    way past the floor, and it says a WARNING on stderr. Three rules:

    - per test (``@pytest.mark.usefixtures("allow_unsupported_openwrt")`` on
      the function or the class it is about), never a module-wide ``pytestmark``:
      a module mark turns the floor off for every test added to the file;
    - only for a test that is ABOUT the old line (what a 24.10 flow rendered,
      what the resolver does with a track no record names); a fixture that
      merely stands for "a version" names ``MIN_SUPPORTED_RELEASE`` instead —
      a model the wizard bakes, the QEMU oracle, a render's ``version=``;
    - never in a test that is ABOUT the floor: those pass ``environ={}`` or
      delete the variable, so a developer's shell cannot answer for them.
    """
    monkeypatch.setenv("CONWRT_ALLOW_UNSUPPORTED_OPENWRT", "1")
