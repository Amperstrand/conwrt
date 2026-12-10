#!/usr/bin/env python3
"""Opt-in LOCAL NR7101 transaction; offline-tested, NOT deployment-qualified.

No SSH, paid provisioning, reboot, modem operation or firmware write. Requires
Python on the target. Detached watchdog survives caller/SSH loss, not power loss.
Operator must exclude every other UCI writer for the entire transaction window.
"""
from __future__ import annotations

import argparse
import copy
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import time

CONFIGS = ('network', 'firewall')
COMMAND_TIMEOUT = 10
MAX_OPERATIONS = 16


class TransactionError(RuntimeError):
    """Apply failed; message explicitly reports rollback failures."""


def load_sibling(filename):
    spec = importlib.util.spec_from_file_location(filename.replace('-', '_'), Path(__file__).with_name(filename))
    if spec is None or spec.loader is None:
        raise ImportError(f'cannot load sibling {filename}')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def private_write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def verify_backup(directory):
    directory = Path(directory)
    manifest = json.loads((directory / 'manifest.json').read_text())
    result = {}
    for name in CONFIGS:
        path = directory / name
        if path.is_symlink() or path.stat().st_mode & 0o777 != 0o600:
            raise ValueError('backup must be private regular files')
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != manifest[name]:
            raise ValueError(f'backup hash mismatch: {name}')
        result[name] = data
    return result


def backup_configs(backend, directory):
    directory = Path(directory)
    directory.mkdir(mode=0o700)  # Existing paths are refused, never reused.
    manifest = {}
    for name in CONFIGS:
        data = backend.read_config(name)
        private_write(directory / name, data)
        manifest[name] = hashlib.sha256(data).hexdigest()
    private_write(directory / 'manifest.json', json.dumps(manifest).encode())
    return verify_backup(directory)


def rollback(backend, directory):
    """Attempt BOTH restores even if one fails; never claim partial recovery."""
    data = verify_backup(directory)
    errors = []
    for name in CONFIGS:
        try:
            backend.command(['revert', name])
        except Exception as exc:
            errors.append(f'revert {name}: {exc}')
        try:
            backend.restore_config(name, data[name])
            if backend.read_config(name) != data[name]:
                raise ValueError('restoration readback mismatch')
        except Exception as exc:
            errors.append(f'restore {name}: {exc}')
    try:
        backend.reload()
    except Exception as exc:
        errors.append(f'rollback reload: {exc}')
    if errors:
        raise TransactionError('; '.join(errors))


def runtime_proof(status):
    return load_sibling('route-ownership-check.py').netifd_owner(status, intended_iface='wwan0', device='wwand0')


def transact(backend, backup_dir, *, proof=None, deadline=180):
    # Cold review found orphan-command and dual-rollback races. Keep the
    # prototype exercisable with test doubles, never executable on a target.
    if isinstance(backend, LocalBackend):
        raise TransactionError('live apply blocked: guardian command lifetime and rollback ownership unproven')
    if not 1 <= deadline <= 600:
        raise ValueError('deadline must be 1..600 seconds')
    proof = proof or runtime_proof
    if backend.changes():
        raise ValueError('pending UCI edits; refusing all configs')
    planner = load_sibling('plan-nr7101-route-owner.py')
    before = backend.snapshot()
    network, firewall = before
    zone, members = planner.wan_zone(firewall)
    plan = planner.plan(network, members)
    if plan['clean']:
        problems = proof(backend.status())
        if problems:
            raise ValueError('runtime evidence failed: ' + '; '.join(problems))
        return {'status': 'unchanged', 'deployment_qualified': False}
    commands = [shlex.split(line)[1:] for line in planner.render_commands(plan, zone)]
    if len(commands) > MAX_OPERATIONS:
        raise ValueError('operation budget exceeded')
    expected_network, expected_firewall = copy.deepcopy(before)
    for name in plan['delete']:
        del expected_network[name]
    for section, option, value in plan['set']:
        expected_network[section][option] = value
    if plan['zone_remove']:
        expected_firewall[zone]['network'] = [n for n in members if n not in plan['zone_remove']]
    original = backup_configs(backend, backup_dir)
    disarm = backend.arm(Path(backup_dir), deadline)
    # Before mutation a refusal must NOT overwrite newly arrived operator edits.
    try:
        if backend.changes() or backend.snapshot() != before or any(
                backend.read_config(n) != original[n] for n in CONFIGS):
            raise ValueError('configuration changed before mutation')
    except BaseException:
        disarm()
        raise
    try:
        for command in commands:
            if command[0] == 'commit' and backend.snapshot() != (expected_network, expected_firewall):
                raise ValueError('staged configuration readback mismatch')
            backend.command(command)
        if backend.changes() or backend.snapshot() != (expected_network, expected_firewall):
            raise ValueError('committed configuration readback mismatch')
        backend.reload()
        problems = proof(backend.status())
        if problems:
            raise ValueError('runtime evidence failed: ' + '; '.join(problems))
        disarm()
    except BaseException as exc:
        try:
            # The watchdog still owns recovery if the caller dies here.
            if hasattr(backend, 'expires'):
                backend.expires = None
            rollback(backend, backup_dir)
        except Exception as rollback_exc:
            raise TransactionError(f'apply failed: {exc}; ROLLBACK FAILED: {rollback_exc}; watchdog remains armed') from exc
        disarm()
        raise TransactionError(f'apply failed: {exc}; both configs restored') from exc
    return {'status': 'applied', 'backup': str(backup_dir), 'deployment_qualified': False}


class LocalBackend:
    """Argv-only UCI/ubus boundary. All subprocesses have finite timeouts."""
    def __init__(self, *, runner=None, config_dir=Path('/etc/config')):
        self.runner = runner or subprocess.run
        self.config_dir = Path(config_dir)
        self.expires = None

    def run(self, argv):
        if self.expires is not None and time.monotonic() >= self.expires:
            raise TimeoutError('transaction deadline expired')
        result = self.runner(argv, stdin=subprocess.DEVNULL, capture_output=True,
                             text=True, timeout=COMMAND_TIMEOUT, check=True)
        return result.stdout

    def command(self, args):
        return self.run(['uci', *args])

    def changes(self):
        return self.command(['changes']).strip()

    def snapshot(self):
        values = []
        for name in CONFIGS:
            response = json.loads(self.run(['ubus', 'call', 'uci', 'get', json.dumps({'config': name})]))
            sections = response['values']
            # ubus metadata may reorder indices after deleting a section.
            values.append({key: {k: v for k, v in opts.items() if not k.startswith('.') or k == '.type'}
                           for key, opts in sections.items()})
        return tuple(values)

    def read_config(self, name):
        path = self.config_dir / name
        if path.is_symlink() or not path.is_file():
            raise ValueError('config must be a regular non-symlink file')
        return path.read_bytes()

    def restore_config(self, name, data):
        target = self.config_dir / name
        temporary = target.with_name('.' + name + '.route-owner-restore-' + str(os.getpid()))
        private_write(temporary, data)
        os.replace(temporary, target)
        fd = os.open(self.config_dir, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def reload(self):
        self.run(['ubus', 'call', 'network', 'reload'])
        self.run(['/etc/init.d/firewall', 'reload'])

    def status(self):
        return json.loads(self.run(['ubus', 'call', 'network.interface', 'dump']))

    def arm(self, backup, seconds):
        """Fork a detached guardian, ACK readiness before the first mutation.

        Deadline recovery waits one command timeout so an in-flight child UCI
        cannot commit *after* restoration. EOF also triggers recovery. This is
        not reboot/power-loss protection; backups must be on persistent storage.
        """
        parent, child = socket.socketpair()
        self.expires = time.monotonic() + seconds
        pid = os.fork()
        if pid == 0:
            parent.close()
            try:
                os.setsid()
                for fd in (0, 1, 2):
                    null = os.open(os.devnull, os.O_RDWR)
                    os.dup2(null, fd)
                    if null > 2:
                        os.close(null)
                child.settimeout(seconds)
                child.sendall(b'R')
                cancelled = False
                try:
                    cancelled = child.recv(1) == b'C' and time.monotonic() < self.expires
                except (TimeoutError, OSError):
                    pass
                if cancelled:
                    child.sendall(b'C')
                else:
                    time.sleep(COMMAND_TIMEOUT)
                    self.expires = None
                    try:
                        rollback(self, backup)
                        outcome = 'both configs restored; runtime recovery unproven'
                    except Exception as exc:
                        outcome = f'ROLLBACK FAILED: {exc}'
                    private_write(backup / 'watchdog-result.txt', outcome.encode())
            finally:
                os._exit(0)
        child.close()
        parent.settimeout(COMMAND_TIMEOUT)
        if parent.recv(1) != b'R':
            raise TransactionError('watchdog readiness failed')

        def disarm():
            parent.sendall(b'C')
            if parent.recv(1) != b'C':
                raise TransactionError('watchdog did not confirm cancellation')
            parent.close()
            os.waitpid(pid, 0)
            self.expires = None
        return disarm


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--route-owner-apply', action='store_true', required=True)
    ap.add_argument('--backend', choices=['local'], required=True)
    ap.add_argument('--backup-dir', type=Path, required=True)
    ap.add_argument('--deadline', type=int, default=180)
    for flag in ('ack-unqualified-live-apply', 'ack-two-management-paths', 'ack-exclusive-uci', 'ack-recovery-ready'):
        ap.add_argument('--' + flag, action='store_true', required=True)
    args = ap.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise ValueError('local apply requires root on the target')
        board = Path('/tmp/sysinfo/board_name').read_text().strip()
        if board != 'zyxel,nr7101':
            raise ValueError('target board is not zyxel,nr7101')
        # Advisory lock prevents this tool competing with itself, NOT other UCI writers.
        with open('/var/lock/nr7101-route-owner.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = transact(LocalBackend(), args.backup_dir, deadline=args.deadline)
        print(json.dumps(result))
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f'REFUSED/FAILED: {exc}', file=sys.stderr)
        return 4


if __name__ == '__main__':
    sys.exit(main())
