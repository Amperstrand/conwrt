"""The fast tier leaves nothing behind in the system temp dir (ops #671, finding 1).

Found 2026-12-30: ``tests/test_zte_blankdl.py`` made its rehearsal images with
``tempfile.mkstemp(suffix=".root_uImage")`` and its daemon log directories with
``tempfile.mkdtemp(prefix="blankdl-run-")`` — both in the system temp dir, and
nothing ever removed them: eight files (two of them 37 MB and 32 MB) and six
directories per full run of the tier. On a small VM ``/tmp`` is tmpfs, so every
run spent about 72 MB of RAM for good; six of them (about 400 MB) made pyright
run out of memory in a 2.4 GB VM, and one bench host carried 152 of them.

The rule pinned here: a test writes its scratch under pytest's ``tmp_path``
(which pytest keeps for three sessions and sweeps), never through the bare
``tempfile`` constructors into the system temp dir. The helpers are asked to
work while ``tempfile.mkstemp`` and ``tempfile.mkdtemp`` refuse — a helper that
goes back to the system temp dir fails here, by name.
"""
import hashlib
import tempfile
from pathlib import Path

import pytest

import test_zte_blankdl as blankdl


@pytest.fixture
def system_temp_dir_refuses(monkeypatch):
    """The bare tempfile constructors refuse: a helper writes under tmp_path or fails."""
    def _refusal(name):
        def _refuse(*args, **kwargs):
            raise AssertionError(
                f"tempfile.{name}() called: a test writes its scratch under tmp_path, "
                "never the system temp dir (ops #671 finding 1 — on a small VM /tmp is "
                "tmpfs, and nothing removed these)")
        return _refuse
    monkeypatch.setattr(tempfile, "mkstemp", _refusal("mkstemp"))
    monkeypatch.setattr(tempfile, "mkdtemp", _refusal("mkdtemp"))


def test_blankdl_image_helper_writes_under_tmp_path(tmp_path, system_temp_dir_refuses):
    """``make_image`` writes the rehearsal image under the test's tmp_path."""
    path, sha = blankdl.make_image(tmp_path, 4096)

    path = Path(path)
    assert path.parent == tmp_path, f"image written outside tmp_path: {path}"
    assert path.name.endswith(".root_uImage")
    assert path.stat().st_size == 4096
    assert hashlib.sha256(path.read_bytes()).hexdigest() == sha


def test_blankdl_daemon_logs_under_the_dir_it_is_given(tmp_path, system_temp_dir_refuses):
    """``Daemon`` passes the logdir it is handed; it makes no directory of its own."""
    image, sha = blankdl.make_image(tmp_path, 1024)
    d = blankdl.Daemon(image, sha, blankdl.free_port(), tmp_path)
    try:
        args = d.proc.args
        assert isinstance(args, list), args  # the Daemon builds its command as a list
        assert Path(d.logdir) == tmp_path, f"daemon log dir is not the one given: {d.logdir}"
        assert args[args.index("--log-dir") + 1] == str(tmp_path)
        assert args[args.index("--image") + 1] == f"{image}#sha256:{sha}"
    finally:
        d.stop()
