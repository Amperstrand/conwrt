"""The egress guard, run for real (conwrt #1394; review round 5).

The guard is tests/conftest.py: ssh/scp/sftp on PATH are a stub that logs
each dial, and `no_dial_leaves` asserts at teardown that none came from the
test. Whether that is obeyed shows only in a run that dials — so each case
here starts one, in a process of its own, on a file written inside tests/
(the guard belongs to this directory) and removed afterwards. One run per
case: each is red for its own reason, and the reason is named in the output.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any, cast

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("CONWRT_REAL_NETWORK") == "1",
    reason="this tier has no stub — the dials these runs mean to fail would go out for real")

TESTS = Path(__file__).resolve().parent
# An address for examples (RFC 5737). It is never reached: the stub answers.
EXAMPLE = "203.0.113.1"

MARKED = "import pytest\n\npytestmark = pytest.mark.usefixtures('no_dial_leaves')\n"

CASES = [
    ("a test that dials and is not to be failed",
     MARKED + "import subprocess\n\nimport pytest\n\n\n"
              "@pytest.mark.xfail(reason='and it is not the run\\'s to pass')\n"
              "def test_dials():\n"
              f"    subprocess.run(['ssh', '{EXAMPLE}', 'true'], capture_output=True)\n"
              "    assert False, 'fails on its own too'\n",
     ["xfailed in",
      "[conwrt] a dial left 1 test(s) that the guard could not fail (xfail?):",
      "::test_dials"]),
    ("a child started without the test's name",
     "import os\nimport subprocess\n\n\ndef test_dials_by_proxy():\n"
     "    subprocess.run(['sh', '-c', 'ssh " + EXAMPLE + " true'],\n"
     "                   env={'PATH': os.environ['PATH']}, capture_output=True)\n",
     ["1 passed",
      "[conwrt] 1 of them name no test",
      f"ssh\t{EXAMPLE} true"]),
]


def _run_alone(body: str) -> subprocess.CompletedProcess[str]:
    """A pytest run of its own — of this directory, so under its guard — of
    a file holding *body*, written for the run and removed after it."""
    path = TESTS / f"test_zz_egress_scratch_{os.getpid()}.py"
    path.write_text(body)
    try:
        return subprocess.run(
            [sys.executable, "-m", "pytest", str(path), "-q", "--no-header", "-p", "no:cacheprovider"],
            cwd=TESTS.parent, capture_output=True, text=True, timeout=300,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
    finally:
        path.unlink(missing_ok=True)


@pytest.mark.parametrize("case, body, expected", CASES, ids=[case for case, _, _ in CASES])
def test_the_run_fails_for_what_no_assertion_could_fail(case, body, expected):
    """The teardown assertion is swallowed for an xfail test, and never sees
    a dial that names no test. The run is failed on both. The run started
    here dials into a log of its own: this session's says nothing of it."""
    proc = _run_alone(body)
    assert proc.returncode == 1, f"the run passed:\n{proc.stdout}\n{proc.stderr}"
    for text in expected:
        assert text in proc.stdout, (text, proc.stdout)
    own_log = Path(os.environ["CONWRT_SSH_STUB_LOG"]).read_text()
    assert EXAMPLE not in own_log, "the other session's dial is in this session's log"
    assert not list(TESTS.glob("test_zz_egress_scratch_*.py")), "a scratch file was left in tests/"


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
