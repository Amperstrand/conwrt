"""Real fork/process sandbox regressions; no UCI or hardware calls."""
import importlib.util
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import pytest

from test_route_owner_transaction import Backend, run

SCRIPT = Path(__file__).parents[1] / 'tools/nadanada/route-owner-transaction.py'

@pytest.fixture
def mod():
    spec = importlib.util.spec_from_file_location('lifetime_transaction', SCRIPT)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def wait_for(predicate, seconds=4):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(.01)
    assert predicate(), 'bounded wait expired'


def sandbox(mod, root):
    config = root / 'config'
    config.mkdir()
    for name in mod.CONFIGS:
        (config / name).write_bytes(b'original')
    class Sandbox(mod.LocalBackend):
        def command(self, args):
            return ''  # UCI is intentionally absent from this sandbox.
        def reload(self):
            with (root / 'restores').open('a') as f:
                f.write('reload\n')
            time.sleep(.15)
    b = Sandbox(config_dir=config)
    backup = root / 'backup'
    mod.backup_configs(b, backup)
    return b, backup, config


@pytest.mark.parametrize('cancel', ['death', 'timeout', 'success'])
def test_mutation_descendants_cannot_write_after_restoration(mod, tmp_path, cancel):
    b, backup, config = sandbox(mod, tmp_path)
    ready = tmp_path / 'ready'
    late = tmp_path / 'late'
    # The grandchild ignores TERM and attempts a delayed write after rollback.
    code = ("import os,time,signal; from pathlib import Path; "
            "signal.signal(signal.SIGTERM,signal.SIG_IGN); "
            f"Path({str(ready)!r}).touch(); "
            "pid=os.fork(); "
            + ("os._exit(0) if pid else None; " if cancel == 'success' else "")
            + "time.sleep(.8); "
            f"Path({str(late)!r}).write_text('orphan'); "
            f"Path({str(config / 'network')!r}).write_text('late'); time.sleep(.1)")
    caller = os.fork()
    if caller == 0:
        try:
            b.arm(backup, .3 if cancel == 'timeout' else 3)
            b.run([sys.executable, '-c', code])
        except BaseException:
            pass
        finally:
            os._exit(0)
    try:
        wait_for(ready.exists)
        if cancel == 'death':
            os.kill(caller, signal.SIGKILL)
        os.waitpid(caller, 0)
        wait_for((backup / 'watchdog-result.txt').exists)
        time.sleep(1)
        assert not late.exists(), 'orphan mutation survived recovery'
        assert (config / 'network').read_bytes() == b'original'
        assert (tmp_path / 'restores').read_text().splitlines() == ['reload']
    finally:
        try:
            os.kill(caller, signal.SIGKILL)
            os.waitpid(caller, 0)
        except (ProcessLookupError, ChildProcessError):
            pass


def test_single_owner_lock_covers_restore_and_concurrent_invocations(mod, tmp_path):
    b, backup, config = sandbox(mod, tmp_path)
    b.arm(backup, .1)
    wait_for((tmp_path / 'restores').exists)
    competitor = mod.LocalBackend(config_dir=config)
    with pytest.raises(mod.TransactionError, match='lock|busy'):
        competitor.arm(backup, 1)
    wait_for((backup / 'watchdog-result.txt').exists)
    assert (tmp_path / 'restores').read_text().splitlines() == ['reload']


def test_deadline_and_explicit_recovery_do_not_compete(mod, tmp_path):
    b, backup, _ = sandbox(mod, tmp_path)
    b.arm(backup, .1)
    wait_for((tmp_path / 'restores').exists)
    # Recovery requested while deadline rollback is in progress must join it.
    b.recover()
    assert (tmp_path / 'restores').read_text().splitlines() == ['reload']
    assert 'both configs restored' in (backup / 'watchdog-result.txt').read_text()


def test_command_timeout_terminates_process_before_return(mod, tmp_path):
    b, backup, _ = sandbox(mod, tmp_path)
    mod.COMMAND_TIMEOUT = .1
    b.arm(backup, 2)
    late = tmp_path / 'late'
    with pytest.raises((mod.TransactionError, subprocess.TimeoutExpired, TimeoutError)):
        b.run([sys.executable, '-c', f'import time; from pathlib import Path; time.sleep(.4); Path({str(late)!r}).touch()'])
    b.recover()
    time.sleep(.5)
    assert not late.exists()


def test_runtime_converges_after_transient_samples(mod, tmp_path):
    b = Backend()
    samples = iter([['not ready'], ['still pending'], []])
    assert run(mod, b, tmp_path, proof=lambda _: next(samples))['status'] == 'applied'


def test_nonconvergence_is_bounded_and_restored(mod, tmp_path):
    b = Backend()
    count = []
    start = time.monotonic()
    with pytest.raises(mod.TransactionError, match='evidence|convergence'):
        run(mod, b, tmp_path, deadline=1, proof=lambda _: count.append(1) or ['no owner'])
    assert 2 <= len(count) <= 100
    assert time.monotonic() - start < 2
    assert b.snapshot() == b.saved
