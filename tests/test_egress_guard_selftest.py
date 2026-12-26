"""The egress guard, run for real (conwrt #1394; review rounds 5 and 6).

The guard is tests/conftest.py: ssh/scp/sftp on PATH are a stub that logs
each dial, and `no_dial_leaves` asserts at teardown that none came from the
test. Whether that is obeyed shows only in a run that dials — so each case
here starts one, in a process of its own, on a file written inside tests/
(the guard belongs to this directory) and removed afterwards. One run per
case: each is red for its own reason, and the reason is named in the output.

A run's file is in a directory named for this process, under a dot: a run
that collects tests/ does not collect it, and two selftests in one checkout
— two terminals, two workers under pytest-xdist — neither collects nor
removes the other's. Each run's stub logs go to a directory of the test's
own, not to the checkout's test-results/.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("CONWRT_REAL_NETWORK") == "1",
    reason="this tier has no stub — the dials these runs mean to fail would go out for real")

TESTS = Path(__file__).resolve().parent
# An address for examples (RFC 5737). It is never reached: the stub answers.
EXAMPLE = "203.0.113.1"

MARKED = "import pytest\n\npytestmark = pytest.mark.usefixtures('no_dial_leaves')\n"
COULD_NOT_FAIL = "[conwrt] a dial left 1 test(s) that the guard could not fail (xfail?):"
# where a run started here puts its file: this process's own directory, and
# under a dot — pytest's norecursedirs keeps a run of tests/ out of it
SCRATCH = TESTS / f".egress-selftest-{os.getpid()}"

CASES = [
    ("a test that dials and is not to be failed",
     MARKED + "import subprocess\n\nimport pytest\n\n\n"
              "@pytest.mark.xfail(reason='and it is not the run\\'s to pass')\n"
              "def test_dials():\n"
              f"    subprocess.run(['ssh', '{EXAMPLE}', 'true'], capture_output=True)\n"
              "    assert False, 'fails on its own too'\n",
     ["xfailed in",
      COULD_NOT_FAIL,
      "::test_dials"],
     []),
    ("a test that dials, and is failed for it",
     MARKED + "import subprocess\n\n\ndef test_dials():\n"
              f"    subprocess.run(['ssh', '{EXAMPLE}', 'true'], capture_output=True)\n",
     ["1 passed, 1 error",
      "ERROR at teardown of test_dials",
      "a dial left this test — mock what it meant to control"],
     [COULD_NOT_FAIL]),
    ("a child started without the test's name",
     "import os\nimport subprocess\n\n\ndef test_dials_by_proxy():\n"
     "    subprocess.run(['sh', '-c', 'ssh " + EXAMPLE + " true'],\n"
     "                   env={'PATH': os.environ['PATH']}, capture_output=True)\n",
     ["1 passed",
      "[conwrt] 1 of them name no test",
      f"ssh\t{EXAMPLE} true"],
     []),
    ("a child started under the name of a test that is not in the run",
     "import os\nimport subprocess\n\n\ndef test_dials_under_a_name():\n"
     f"    env = dict(os.environ, PYTEST_CURRENT_TEST='tests/test_zz_egress_scratch_other.py::test_never_ran (call)')\n"
     f"    subprocess.run(['sh', '-c', 'ssh {EXAMPLE} true'], env=env, capture_output=True)\n",
     ["1 passed",
      "[conwrt] 1 of them name a test that is not in this run",
      "[conwrt]   tests/test_zz_egress_scratch_other.py::test_never_ran"],
     []),
]


def _env_for_a_run(logs: Path) -> dict[str, str]:
    """What a run started here is told: nothing of the one starting it — not
    the test that test runs under, not a worker's place under pytest-xdist —
    and where to put its stub logs."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTEST_XDIST_")}
    env.pop("PYTEST_CURRENT_TEST", None)
    env.update(PYTHONDONTWRITEBYTECODE="1", CONWRT_SSH_STUB_LOG_DIR=str(logs))
    return env


def _run_alone(body: str, logs: Path, *options: str) -> subprocess.CompletedProcess[str]:
    """A pytest run of its own — of this directory, so under its guard — of
    a file holding *body*, written for the run and removed after it, in a
    directory of this run's own. Its stub logs go to *logs*."""
    SCRATCH.mkdir(exist_ok=True)
    path = SCRATCH / f"test_zz_egress_scratch_{os.getpid()}.py"
    path.write_text(body)
    env = _env_for_a_run(logs)
    try:
        return subprocess.run(
            [sys.executable, "-m", "pytest", str(path), "-q", "--no-header",
             "-p", "no:cacheprovider", *options],
            cwd=TESTS.parent, capture_output=True, text=True, timeout=300, env=env,
        )
    finally:
        shutil.rmtree(SCRATCH, ignore_errors=True)


def _nothing_of_it_is_left_here(logs: Path) -> None:
    """The run's dial is in none of this checkout's call logs — its own is
    where the test sent it; its file is gone. Read by what a log holds, not
    by what appeared: another session (a second worker under pytest-xdist)
    starts its own log in test-results/ while this test runs."""
    checkout_logs = sorted((TESTS.parent / "test-results").glob("ssh-stub-calls*"))
    for path in checkout_logs:
        assert EXAMPLE not in path.read_text(), f"the run's dial is in the checkout's log {path.name}"
    assert not SCRATCH.exists(), f"a scratch directory is left in tests/: {SCRATCH}"
    assert list(logs.glob("ssh-stub-calls.*.log")), "the run's log is not where this test sent it"


@pytest.mark.parametrize("case, body, out_has, out_not", CASES, ids=[case for case, *_ in CASES])
def test_the_run_fails_for_what_no_assertion_could_fail(case, body, out_has, out_not, tmp_path):
    """The teardown assertion is swallowed for an xfail test, and never sees
    a dial that names no test, nor one under a name that is no test's. The
    run is failed on all three — and on a test it failed itself it is not
    said that it could not. The run started here dials into a log of its
    own: this session's says nothing of it."""
    proc = _run_alone(body, tmp_path)
    assert proc.returncode == 1, f"the run passed:\n{proc.stdout}\n{proc.stderr}"
    for text in out_has:
        assert text in proc.stdout, (text, proc.stdout)
    for text in out_not:
        assert text not in proc.stdout, (text, proc.stdout)
    _nothing_of_it_is_left_here(tmp_path)


def test_a_dial_after_the_run_was_judged_fails_the_process(tmp_path):
    """The verdict is written at session end. A thread a test left behind is
    joined only when the interpreter goes, and dials after that: it reaches
    the stub — retired later still — and is judged then. The run prints
    `1 passed`; the process says 1, and says why on stderr."""
    body = ("import subprocess\nimport threading\nimport time\n\n\n"
            "def test_leaves_a_thread():\n"
            "    def later():\n"
            "        time.sleep(2.0)\n"
            f"        subprocess.run(['ssh', '{EXAMPLE}', 'true'], capture_output=True)\n"
            "    threading.Thread(target=later).start()\n")
    proc = _run_alone(body, tmp_path)
    assert "1 passed" in proc.stdout, proc.stdout
    assert proc.returncode == 1, f"the process said {proc.returncode}:\n{proc.stdout}\n{proc.stderr}"
    assert "[conwrt] 1 dial(s) reached the ssh stub after the run was judged" in proc.stderr, proc.stderr
    assert f"ssh\t{EXAMPLE} true" in proc.stderr, proc.stderr
    _nothing_of_it_is_left_here(tmp_path)


def test_under_xdist_the_workers_verdicts_reach_the_controller(tmp_path):
    """pytest-xdist runs the tests in workers of their own, and what a
    worker decides there stays there: a worker's exit status is not the
    run's (measured, pytest-xdist 3.9: a worker that failed its part left
    the controller at 0), and its summary is not what the run prints. Each
    worker hands its notes and its verdict to the controller, which prints
    them with its own and fails the run. Skipped where xdist is not
    installed (CI): the run recorded in the PR was by hand."""
    pytest.importorskip("xdist", reason="pytest-xdist is not installed in this environment")
    body = "import subprocess\n\nimport pytest\n\n\n" + "".join(
        "@pytest.mark.xfail(reason='not the run\\'s to pass')\n"
        "@pytest.mark.usefixtures('no_dial_leaves')\n"
        f"def test_dials_{n}():\n"
        f"    subprocess.run(['ssh', '{EXAMPLE}', 'true'], capture_output=True)\n\n"
        for n in range(6))
    proc = _run_alone(body, tmp_path, "-n", "2")
    assert "6 xfailed" in proc.stdout, proc.stdout
    assert proc.returncode == 1, f"the run said {proc.returncode}:\n{proc.stdout}\n{proc.stderr}"
    assert "[conwrt] a dial left" in proc.stdout, proc.stdout
    for n in range(6):
        assert f"::test_dials_{n}\n" in proc.stdout, (n, proc.stdout)
    assert not list(tmp_path.glob("ssh-stub-relay.*")), "the controller left the workers' verdicts on disk"
    _nothing_of_it_is_left_here(tmp_path)


def test_a_run_that_collects_the_directory_does_not_collect_a_selftests_file(tmp_path, request):
    """The scratch file is under a dot, and pytest's norecursedirs keeps a run
    of tests/ out of there — as long as the project's configuration keeps
    `.*` in it, which this asserts. Collected, the file would fail the run
    that collected it: its tests dial on purpose. The run below takes no
    configuration of this project's: given one (`-c`), pytest walks all of
    /tmp for a path under it — minutes, measured."""
    assert ".*" in request.config.getini("norecursedirs")
    assert SCRATCH.parent == TESTS and SCRATCH.name.startswith("."), SCRATCH
    (tmp_path / "tests" / ".egress-selftest-1").mkdir(parents=True)
    (tmp_path / "tests" / ".egress-selftest-1" / "test_zz_egress_scratch_1.py").write_text("def test_x():\n    pass\n")
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", "tests"],
        capture_output=True, text=True, timeout=60, cwd=tmp_path,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    assert "test_x" not in proc.stdout, proc.stdout
    assert "no tests collected" in proc.stdout, proc.stdout


@pytest.fixture(scope="module")
def guard(request) -> Any:
    """tests/conftest.py — as the registered plugin, not `import conftest`
    (tests/test_checkout_leak_guard.py says why)."""
    wanted = Path(__file__).with_name("conftest.py").resolve()
    for plugin in request.config.pluginmanager.get_plugins():
        plugin_file = getattr(plugin, "__file__", None)
        if plugin_file and Path(plugin_file).resolve() == wanted:
            return cast(Any, plugin)
    pytest.fail(f"{wanted} is not a registered plugin")


def test_only_the_phase_comes_off_a_test_id(guard):
    """A test id can hold " (" of its own: two such ids are two tests, and
    each reads only its own dials."""
    test_of = guard._test_of
    assert test_of("tests/test_x.py::test_y[pa (ram)] (call)") == "tests/test_x.py::test_y[pa (ram)]"
    assert test_of("tests/test_x.py::test_y[pa (ram)] (teardown)") == "tests/test_x.py::test_y[pa (ram)]"
    assert test_of("<no test>") == "<no test>"
    assert test_of("tests/test_x.py::test_y (call)") == "tests/test_x.py::test_y"


class _Id:
    def __init__(self, nodeid: str) -> None:
        self.nodeid = nodeid


def _session_at_its_end(guard, monkeypatch, tmp_path, *, calls: list[str], collected: set[str],
                        failed: set[str] | None = None, errored: set[str] | None = None,
                        left: dict[str, list[str]] | None = None) -> Any:
    """A session as the judge reads it at its end: a stub log of *calls*,
    the run's tests, the tests pytest reported failed or in error, and the
    dials `no_dial_leaves` recorded."""
    log = tmp_path / "ssh-stub-calls.0.log"
    log.write_text("".join(f"{call}\n" for call in calls), encoding="utf-8")
    monkeypatch.setattr(guard, "_stub_log", log)
    # this run may itself be in a worker's: the verdict judged here is this
    # test's, and is not passed along as that worker's
    monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
    monkeypatch.delenv("PYTEST_XDIST_TESTRUNUID", raising=False)
    monkeypatch.setattr(guard, "SSH_STUB_CALLS_DIR", tmp_path)
    monkeypatch.setattr(guard, "_collected", collected)
    monkeypatch.setattr(guard, "_DIALS_LEFT", left or {})
    monkeypatch.setattr(guard, "_session_notes", [])
    reporter = SimpleNamespace(stats={"failed": [_Id(nodeid) for nodeid in failed or ()],
                                      "error": [_Id(nodeid) for nodeid in errored or ()]})
    manager = SimpleNamespace(get_plugin=lambda name: {"terminalreporter": reporter}.get(name))
    return SimpleNamespace(config=SimpleNamespace(pluginmanager=manager), exitstatus=pytest.ExitCode.OK)


def test_a_dial_under_the_name_of_a_test_not_in_the_run_fails_the_run(guard, monkeypatch, tmp_path):
    """The name on a stub-log line is what the child says it is. One that is
    no test of this run is no test's dial to any assertion: the run's to fail."""
    the_dial = "\tssh\t203.0.113.1 true"
    session = _session_at_its_end(
        guard, monkeypatch, tmp_path, calls=[f"tests/test_a.py::test_never_ran (call){the_dial}"],
        collected={"tests/test_a.py::test_ran"})
    guard._judge_what_the_stub_saw(session)
    assert session.exitstatus == pytest.ExitCode.TESTS_FAILED
    assert guard._session_notes == [
        "[conwrt] ssh stub intercepted 1 escaped network call(s) from 0 test(s); "
        f"{tmp_path.name}/ssh-stub-calls.0.log names each call:",
        "[conwrt] 1 of them name a test that is not in this run — a child was started with "
        "PYTEST_CURRENT_TEST changed, and no assertion could have seen them:",
        "[conwrt]   tests/test_a.py::test_never_ran"]
    # …and under a test that is in the run, the same line is that test's dial
    session = _session_at_its_end(
        guard, monkeypatch, tmp_path, calls=[f"tests/test_a.py::test_ran (call){the_dial}"],
        collected={"tests/test_a.py::test_ran"})
    guard._judge_what_the_stub_saw(session)
    assert session.exitstatus == pytest.ExitCode.OK
    assert guard._session_notes == [
        "[conwrt] ssh stub intercepted 1 escaped network call(s) from 1 test(s); "
        f"{tmp_path.name}/ssh-stub-calls.0.log names each call:",
        "[conwrt]   tests/test_a.py::test_ran"]


def test_the_run_is_not_told_it_could_not_fail_a_test_it_failed(guard, monkeypatch, tmp_path):
    """`no_dial_leaves` records a test's dial before it asserts on it. Where
    that assertion failed the test — at teardown, or in an error there — the
    test is not one the guard could not fail: the note said so of every red
    `no_dial_leaves` test, and named red tests as the run's reason."""
    test = "tests/test_a.py::test_dials"

    def judged(**reports: set[str]) -> tuple[Any, list[str]]:
        session = _session_at_its_end(
            guard, monkeypatch, tmp_path, calls=[f"{test} (call)\tssh\t203.0.113.1 true"],
            collected={test}, left={test: ["ssh\t203.0.113.1 true"]}, **reports)
        guard._judge_what_the_stub_saw(session)
        return session, list(guard._session_notes)

    for reports in ({"failed": {test}}, {"errored": {test}}):
        session, notes = judged(**reports)
        assert session.exitstatus == pytest.ExitCode.OK, reports
        assert notes == [
            "[conwrt] ssh stub intercepted 1 escaped network call(s) from 1 test(s); "
            f"{tmp_path.name}/ssh-stub-calls.0.log names each call:",
            f"[conwrt]   {test}"], reports
    # …and where pytest was told not to fail it, the record is what fails the run
    session, notes = judged()
    assert session.exitstatus == pytest.ExitCode.TESTS_FAILED
    assert COULD_NOT_FAIL in notes and f"[conwrt]   {test}" in notes


def test_a_run_started_here_is_told_nothing_of_this_one(tmp_path, monkeypatch):
    """The run's environment is this run's, less what would place it inside
    this one: the test it was started from (its id would name any dial of
    its own), a worker's place under pytest-xdist (it would pass its verdict
    along as that worker's). Its stub logs go where the test says."""
    monkeypatch.setenv("PYTEST_XDIST_WORKER", "gw0")
    monkeypatch.setenv("PYTEST_XDIST_TESTRUNUID", "the-starter-s-run")
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "tests/test_a.py::test_starter (call)")
    env = _env_for_a_run(tmp_path)
    assert not {key for key in env if key.startswith("PYTEST_XDIST_")}
    assert "PYTEST_CURRENT_TEST" not in env
    assert env["CONWRT_SSH_STUB_LOG_DIR"] == str(tmp_path)
    assert env["PATH"] == os.environ["PATH"], "the run is not under this run's stub otherwise"


def test_a_day_old_log_or_verdict_is_swept(guard, tmp_path, monkeypatch):
    """A call log per session would collect for as long as the checkout: one
    a day old is swept when the next session starts — and so is a verdict a
    controller never took."""
    monkeypatch.setattr(guard, "SSH_STUB_CALLS_DIR", tmp_path)
    old = time.time() - guard._STUB_LOG_KEEP - 60
    for name in ("ssh-stub-calls.1.abcd.log", "ssh-stub-calls.log", "ssh-stub-relay.a-run.gw0.fail"):
        (tmp_path / name).write_text("")
        os.utime(tmp_path / name, (old, old))
    fresh = tmp_path / "ssh-stub-calls.2.efgh.log"
    fresh.write_text("")
    log = guard._new_stub_log()
    assert {path.name for path in tmp_path.iterdir()} == {
        "ssh-stub-calls.2.efgh.log", log.name}, "something else was swept, or nothing was"
    assert log.parent == tmp_path


def test_the_real_client_is_never_the_stub(guard, tmp_path, monkeypatch):
    """A run started from a test — the runs of this file — has its parent's
    stub first on PATH. The client read from PATH must still be the
    machine's own."""
    stub = tmp_path / "conwrt-ssh-stub-0"
    stub.mkdir()
    real = guard._REAL_CLIENTS["ssh"]
    assert real and "conwrt-ssh-stub-" not in real, real
    monkeypatch.setenv("PATH", f"{stub}{os.pathsep}{os.environ['PATH']}")
    assert guard._which_real("ssh") == real
    assert guard._which_real("no-such-client-xyz") is None
