"""Offline transaction tests: never invoke the host UCI/ubus."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import pytest

SCRIPT = Path(__file__).parents[1] / 'tools/nadanada/route-owner-transaction.py'

@pytest.fixture
def mod():
    assert SCRIPT.exists(), 'bounded route-owner transaction is missing'
    spec = importlib.util.spec_from_file_location('route_transaction', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

class Backend:
    def __init__(self):
        self.network = {'wwan0': {'.type': 'interface', 'proto': 'wwand', 'device': 'wwand0', 'defaultroute': '0'}, 'cellgw': {'.type': 'interface', 'proto': 'dhcp', 'device': 'wwand0'}, 'lan': {'.type': 'interface', 'proto': 'static', 'device': 'br-lan'}}
        self.firewall = {'cfg999': {'.type': 'zone', 'name': 'wan', 'network': ['wan', 'cellgw', 'wwan0']}, 'local': {'.type': 'zone', 'name': 'lan', 'network': ['lan']}}
        self.saved = self.snapshot()
        self.pending = ''
        self.fail = None
        self.log = []
    def snapshot(self):
        return copy.deepcopy((self.network, self.firewall))
    def changes(self):
        return self.pending
    def read_config(self, name):
        return json.dumps(getattr(self, name), sort_keys=True).encode()
    def restore_config(self, name, data):
        self.log.append(('restore', name))
        setattr(self, name, json.loads(data))
    def command(self, args):
        self.log.append(tuple(args))
        if self.fail == tuple(args):
            raise RuntimeError('injected failure')
        op, key, *rest = args
        if op in ('commit', 'revert'):
            return
        path, _, value = key.partition('=')
        config, section, *option = path.split('.')
        state = getattr(self, config)
        if op == 'delete':
            del state[section]
        elif op == 'set':
            state[section][option[0]] = value
        elif op == 'del_list':
            state[section][option[0]].remove(value)
    def reload(self):
        self.log.append(('reload',))
        if self.fail == 'reload':
            raise RuntimeError('reload failed')
    def status(self):
        return {'interface': []}
    def arm(self, backup, seconds):
        self.log.append(('arm', seconds))
        return lambda: self.log.append(('disarm',))

def run(mod, backend, tmp_path, **kw):
    return mod.transact(backend, tmp_path / 'backup', proof=kw.pop('proof', lambda status: []), **kw)

def test_success_preserves_unrelated_named_zone_and_idempotent(mod, tmp_path):
    b = Backend()
    original = b.snapshot()
    result = run(mod, b, tmp_path)
    assert result['status'] == 'applied'
    assert b.network['lan'] == original[0]['lan']
    assert b.firewall['local'] == original[1]['local']
    assert b.firewall['cfg999']['network'] == ['wan', 'wwan0']
    assert b.log.index(('arm', 180)) < b.log.index(('delete', 'network.cellgw'))
    before = len(b.log)
    assert mod.transact(b, tmp_path / 'second', proof=lambda s: [])['status'] == 'unchanged'
    assert len(b.log) == before

def test_backups_private_and_hash_checked(mod, tmp_path):
    b = Backend()
    run(mod, b, tmp_path)
    backup = tmp_path / 'backup'
    for name in ('network', 'firewall', 'manifest.json'):
        assert (backup / name).stat().st_mode & 0o777 == 0o600
    mod.verify_backup(backup)
    (backup / 'network').write_bytes(b'tampered')
    with pytest.raises(ValueError, match='hash'):
        mod.verify_backup(backup)

@pytest.mark.parametrize('pending', ['network.lan.ipaddr=changed', 'wireless.radio0.disabled=1', 'firewall.x=zone'])
def test_refuses_any_pending_edits(mod, tmp_path, pending):
    b = Backend()
    b.pending = pending
    with pytest.raises(ValueError, match='pending'):
        run(mod, b, tmp_path)
    assert b.log == []
    assert not (tmp_path / 'backup').exists()

@pytest.mark.parametrize('failure', [('commit', 'network'), ('commit', 'firewall'), 'reload', ('set', 'network.wwan0.defaultroute=1')])
def test_partial_failure_restores_both_configs(mod, tmp_path, failure):
    b = Backend()
    b.fail = failure
    with pytest.raises(mod.TransactionError):
        run(mod, b, tmp_path)
    assert b.snapshot() == b.saved
    assert ('restore', 'network') in b.log and ('restore', 'firewall') in b.log

def test_evidence_failure_rolls_back(mod, tmp_path):
    b = Backend()
    with pytest.raises(mod.TransactionError, match='evidence'):
        run(mod, b, tmp_path, proof=lambda s: ['no owner'])
    assert b.snapshot() == b.saved

@pytest.mark.parametrize('seconds', [0, -1, 601])
def test_invalid_deadlines_refused(mod, tmp_path, seconds):
    b = Backend()
    with pytest.raises(ValueError, match='deadline'):
        run(mod, b, tmp_path, deadline=seconds)
    assert b.log == []

def test_rechecks_snapshot_before_mutation(mod, tmp_path):
    b = Backend()
    old = b.arm
    def arm(*args):
        disarm = old(*args)
        b.network['lan']['changed'] = 'operator'
        return disarm
    b.arm = arm
    with pytest.raises(ValueError, match='changed'):
        run(mod, b, tmp_path)
    assert not any(x[0] in ('delete', 'set', 'commit', 'restore') for x in b.log)

def test_local_apply_remains_blocked_until_guardian_races_are_fixed(mod, tmp_path):
    with pytest.raises(mod.TransactionError, match="guardian"):
        mod.transact(mod.LocalBackend(config_dir=tmp_path), tmp_path / "backup")
    assert list(tmp_path.iterdir()) == []


def test_cli_default_refuses_without_executing(mod):
    completed = subprocess.run(['python3', str(SCRIPT), '--route-owner-apply'], capture_output=True, text=True)
    assert completed.returncode != 0
    assert 'ack' in completed.stderr.lower() or 'required' in completed.stderr.lower()

def test_local_commands_have_timeout_and_no_shell(mod, tmp_path):
    calls = []
    def runner(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, stdout='', stderr='')
    b = mod.LocalBackend(runner=runner, config_dir=tmp_path)
    b.command(['commit', 'network'])
    assert calls[0][0] == ['uci', 'commit', 'network']
    assert calls[0][1]['timeout'] <= 10
    assert not calls[0][1].get('shell', False)


def test_readback_mismatch_rolls_back_before_commit(mod, tmp_path):
    b = Backend()
    original_command = b.command
    def corrupt(args):
        original_command(args)
        if args[0] == 'set':
            b.network['wwan0']['defaultroute'] = '0'
    b.command = corrupt
    with pytest.raises(mod.TransactionError, match='readback'):
        run(mod, b, tmp_path)
    assert b.snapshot() == b.saved
    assert not any(x[0] == 'commit' for x in b.log)


def test_watchdog_fork_cancellation_does_not_restore(mod, tmp_path):
    def runner(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, stdout='', stderr='')
    b = mod.LocalBackend(runner=runner, config_dir=tmp_path)
    cancel = b.arm(tmp_path, 5)
    cancel()
    assert not (tmp_path / 'watchdog-result.txt').exists()


def test_detached_watchdog_expiry_restores_real_sandbox_files(mod, tmp_path):
    import time
    mod.COMMAND_TIMEOUT = 0.02
    config = tmp_path / 'config'
    config.mkdir()
    for name in ('network', 'firewall'):
        (config / name).write_bytes(('original ' + name).encode())
    def runner(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, stdout='', stderr='')
    b = mod.LocalBackend(runner=runner, config_dir=config)
    backup = tmp_path / 'backup'
    mod.backup_configs(b, backup)
    # Only the subprocess boundary is substituted: the real fork, socket,
    # deadline, backup verification and atomic file restoration run here.
    b.arm(backup, 0.05)
    for name in ('network', 'firewall'):
        (config / name).write_bytes(b'changed')
    end = time.monotonic() + 2
    while not (backup / 'watchdog-result.txt').exists() and time.monotonic() < end:
        time.sleep(0.01)
    assert 'both configs restored' in (backup / 'watchdog-result.txt').read_text()
    for name in ('network', 'firewall'):
        assert (config / name).read_bytes() == ('original ' + name).encode()
