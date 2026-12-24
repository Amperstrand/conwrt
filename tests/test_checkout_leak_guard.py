"""The checkout-leak guard's must-flag table (conwrt #1406).

A guard is only as good as the inputs it is written down to catch. These
are the leftovers one `make ci` left in a fresh lane on 2026-12-24, by
name, each of which the guard must flag; and what it must stay silent
about. The real guard is exercised — the watch, the per-test verdict and
the session backstop — against a stand-in checkout, never this one.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

# Not `import conftest`: run alone, that name is this directory's conftest;
# collected with the rest of `tests/`, it is whichever conftest pytest
# imported first (measured 2026-12-24: every test here failed with "module
# 'conftest' has no attribute '_CheckoutWatch'"). The fixture below puts
# the real one — the registered plugin whose file is tests/conftest.py —
# in this global before any test runs.
conftest = None


@pytest.fixture(scope="module", autouse=True)
def _the_conftest_of_this_directory(request):
    global conftest
    wanted = Path(__file__).with_name("conftest.py").resolve()
    for plugin in request.config.pluginmanager.get_plugins():
        plugin_file = getattr(plugin, "__file__", None)
        if plugin_file and Path(plugin_file).resolve() == wanted:
            conftest = plugin
            return
    raise AssertionError(f"{wanted} is not a registered plugin")

# The four leftovers of that run, as paths under a checkout, and what the
# guard must report for each: the file, and every directory that had to be
# created on the way to it.
THE_LEFTOVERS_OF_2026_12_24 = [
    (
        "data/.inline-ssh-key.pub",
        ["data/.inline-ssh-key.pub"],
        "config.py materialises an inline key when a config is loaded",
    ),
    (
        "data/bench/ap-lan5/20261224-145332-probe.txt",
        [
            "data/bench",
            "data/bench/ap-lan5",
            "data/bench/ap-lan5/20261224-145332-probe.txt",
        ],
        "the bench_probe CLI's evidence root",
    ),
    (
        "runs/20261224-145453-fieldlab/manifest.json",
        [
            "runs",
            "runs/20261224-145453-fieldlab",
            "runs/20261224-145453-fieldlab/manifest.json",
        ],
        "fieldlab's run records",
    ),
    (
        "scripts/data/backups/S123/mtd0_Board.bin",
        [
            "scripts/data",
            "scripts/data/backups",
            "scripts/data/backups/S123",
            "scripts/data/backups/S123/mtd0_Board.bin",
        ],
        "partition dumps",
    ),
]


def a_clean_lane(tmp_path: Path) -> Path:
    """What a fresh lane holds under the roots: `data/` with its .gitkeep,
    and no `runs/` or `scripts/data/`."""
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / ".gitkeep").write_text("")
    return tmp_path


def fixture_marker(fixture):
    """pytest's record of a fixture's definition, wherever this pytest
    keeps it (it has moved between versions)."""
    for path in (
        "_fixture_function_marker",
        "__pytest_wrapped__._fixture_function_marker",
        "_pytestfixturefunction",
    ):
        found = fixture
        for part in path.split("."):
            if not hasattr(found, part):
                break
            found = getattr(found, part)
        else:
            return found
    raise AssertionError(f"no fixture marker on {fixture!r}")


def write(base: Path, rel: str) -> None:
    path = base / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("stub\n")


def watch_over(monkeypatch: pytest.MonkeyPatch, base: Path):
    """Point the real guard's watch at the stand-in checkout for this test.
    It is put back before the guard's own check on this test runs."""
    watch = conftest._CheckoutWatch(base)
    monkeypatch.setattr(conftest, "_checkout_watch", watch)
    return watch


# ---- must flag ---------------------------------------------------------


@pytest.mark.parametrize(
    ("left", "expected", "what_wrote_it"),
    THE_LEFTOVERS_OF_2026_12_24,
    ids=[left.split("/")[0] + ":" + left.rsplit("/", 1)[-1][:20] for left, _, _ in THE_LEFTOVERS_OF_2026_12_24],
)
def test_must_flag_each_leftover_that_make_ci_left(tmp_path, left, expected, what_wrote_it):
    watch = conftest._CheckoutWatch(a_clean_lane(tmp_path))
    write(tmp_path, left)
    assert watch.left_behind() == expected, f"{left} — {what_wrote_it}"
    # named once: a later test is not blamed for it too
    assert watch.left_behind() == [], left


def test_must_flag_a_leaking_test_with_the_path_in_its_failure(tmp_path, monkeypatch):
    watch_over(monkeypatch, a_clean_lane(tmp_path))
    write(tmp_path, "data/.inline-ssh-key.pub")
    with pytest.raises(pytest.fail.Exception) as caught:
        conftest._nothing_left_behind_or_fail()
    message = str(caught.value)
    assert "left behind in the checkout" in message
    assert "data/.inline-ssh-key.pub" in message
    assert "tmp_path" in message, "it says where the output belongs"


def test_must_flag_an_empty_directory_that_was_left(tmp_path):
    """bench_adopt created `data/bench/ap-lan9/<stamp>/` and wrote nothing."""
    watch = conftest._CheckoutWatch(a_clean_lane(tmp_path))
    (tmp_path / "data/bench/ap-lan9/20261224-145331").mkdir(parents=True)
    assert "data/bench/ap-lan9/20261224-145331" in watch.left_behind()


def test_must_flag_a_root_that_was_not_there_at_the_start(tmp_path):
    watch = conftest._CheckoutWatch(a_clean_lane(tmp_path))
    assert watch.left_behind() == []
    (tmp_path / "runs").mkdir()
    assert watch.left_behind() == ["runs"]


def test_must_flag_a_file_added_under_a_directory_added_earlier(tmp_path):
    """A directory the session already reported is still watched."""
    watch = conftest._CheckoutWatch(a_clean_lane(tmp_path))
    (tmp_path / "data/bench").mkdir()
    assert watch.left_behind() == ["data/bench"]
    write(tmp_path, "data/bench/ap-lan5/1-probe.txt")
    assert watch.left_behind() == ["data/bench/ap-lan5", "data/bench/ap-lan5/1-probe.txt"]


def test_the_backstop_must_fail_the_run_and_name_what_was_left(tmp_path, monkeypatch):
    watch_over(monkeypatch, a_clean_lane(tmp_path))
    write(tmp_path, "runs/20261224-145453-fieldlab/manifest.json")
    monkeypatch.setattr(conftest, "_session_notes", [])

    class Session:
        exitstatus = 0

    session = Session()
    conftest._note_what_the_session_left(session)
    assert session.exitstatus == pytest.ExitCode.TESTS_FAILED
    assert any(
        "the session left 3 path(s) in the checkout" in note for note in conftest._session_notes
    ), conftest._session_notes
    assert "[conwrt]   runs/20261224-145453-fieldlab/manifest.json" in conftest._session_notes


# ---- must stay silent --------------------------------------------------


def test_what_was_there_when_the_session_started_is_not_a_leftover(tmp_path):
    watch = conftest._CheckoutWatch(a_clean_lane(tmp_path))
    assert watch.known == {"data", "data/.gitkeep"}
    assert watch.left_behind() == []
    assert watch.left_behind() == []


def test_what_a_test_creates_and_takes_away_again_is_not_a_leftover(tmp_path):
    """The whole of it, directories included: a file removed but its
    directories left behind is the empty-directory leftover above."""
    watch = conftest._CheckoutWatch(a_clean_lane(tmp_path))
    write(tmp_path, "data/bench/ap-lan5/transient.txt")
    shutil.rmtree(tmp_path / "data/bench")
    assert watch.left_behind() == []


def test_writes_outside_the_roots_are_not_its_business(tmp_path):
    """test-results/ is where the tier keeps its own records on purpose
    (the ssh stub's call log); models/ and docs/ are the repository."""
    watch = conftest._CheckoutWatch(a_clean_lane(tmp_path))
    write(tmp_path, "test-results/ssh-stub-calls.log")
    write(tmp_path, "models/x.json")
    write(tmp_path, "docs/x.md")
    assert watch.left_behind() == []


def test_nothing_left_is_no_failure(tmp_path, monkeypatch):
    watch_over(monkeypatch, a_clean_lane(tmp_path))
    conftest._nothing_left_behind_or_fail()  # must not raise

    class Session:
        exitstatus = 0

    session = Session()
    conftest._note_what_the_session_left(session)
    assert session.exitstatus == 0


# ---- the tiers it applies to -------------------------------------------


def test_the_tier_that_writes_real_evidence_is_not_blamed(monkeypatch):
    monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
    monkeypatch.setenv("CONWRT_REAL_NETWORK", "1")
    assert not conftest._watches_the_checkout(), "the live and bench tiers"
    monkeypatch.delenv("CONWRT_REAL_NETWORK")
    assert conftest._watches_the_checkout(), "the unit tier"


def test_a_parallel_worker_does_not_blame_its_tests(monkeypatch):
    """Another worker's leak would land on whichever test ran next."""
    monkeypatch.delenv("CONWRT_REAL_NETWORK", raising=False)
    monkeypatch.setenv("PYTEST_XDIST_WORKER", "gw0")
    assert not conftest._watches_the_checkout()
    monkeypatch.delenv("PYTEST_XDIST_WORKER")
    assert conftest._watches_the_checkout()


def test_the_guard_is_on_for_this_session():
    """The table above is worth nothing if the guard is not wired: the
    per-test check is an autouse fixture and its watch is over this
    checkout."""
    assert os.environ.get("CONWRT_REAL_NETWORK") != "1"
    marker = fixture_marker(conftest._leaves_nothing_in_the_checkout)
    assert marker.autouse is True
    assert marker.scope == "function"
    assert conftest._checkout_watch.base == conftest._CHECKOUT
    assert conftest._LOCAL_ROOTS == ("data", "runs", "scripts/data")
