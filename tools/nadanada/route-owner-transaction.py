#!/usr/bin/env python3
"""Opt-in LOCAL NR7101 transaction; offline-tested, NOT deployment-qualified.

No SSH, paid provisioning, reboot, modem operation or firmware write. Requires
Python on the target. Detached owner survives caller/SSH loss, not power loss.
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
import signal
import select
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
    # Offline ownership regressions pass, but process-group escape, owner death
    # and target UCI semantics are unqualified. Never enable live apply here.
    if isinstance(backend, LocalBackend):
        raise TransactionError('live apply blocked: guardian command lifetime and rollback ownership unproven')
    if not 1 <= deadline <= 600:
        raise ValueError('deadline must be 1..600 seconds')
    proof = proof or runtime_proof
    expires = time.monotonic() + deadline
    if backend.changes():
        raise ValueError('pending UCI edits; refusing all configs')
    planner = load_sibling('plan-nr7101-route-owner.py')
    before = backend.snapshot()
    network, firewall = before
    zone, members = planner.wan_zone(firewall)
    plan = planner.plan(network, members)
    if plan['clean']:
        converge(backend, proof, expires)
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
        converge(backend, proof, expires)
        disarm()
    except BaseException as exc:
        try:
            if hasattr(backend, 'recover'):
                backend.recover()
            else:
                rollback(backend, backup_dir)
        except Exception as rollback_exc:
            raise TransactionError(f'apply failed: {exc}; ROLLBACK FAILED: {rollback_exc}; recovery unconfirmed') from exc
        if not hasattr(backend, 'recover'):
            disarm()
        raise TransactionError(f'apply failed: {exc}; both configs restored') from exc
    return {'status': 'applied', 'backup': str(backup_dir), 'deployment_qualified': False}


def group_alive(pgid):
    for path in Path('/proc').glob('[0-9]*/stat'):
        try:
            fields = path.read_text().rsplit(')', 1)[1].split()
            if int(fields[2]) == pgid and fields[0] not in ('Z', 'X'):
                return True
        except FileNotFoundError:
            continue
    return False


def converge(backend, proof, expires):
    """Poll asynchronous netifd evidence within the transaction's total budget."""
    end = min(expires, time.monotonic() + COMMAND_TIMEOUT)
    while True:
        problems = proof(backend.status())
        if time.monotonic() >= end:
            raise ValueError('runtime evidence convergence deadline expired')
        if not problems:
            return
        time.sleep(min(0.05, max(0, end - time.monotonic())))


class LocalBackend:
    """Argv-only UCI/ubus boundary. All subprocesses have finite timeouts."""
    def __init__(self, *, runner=None, config_dir=Path('/etc/config')):
        self.runner = runner or subprocess.run
        self.config_dir = Path(config_dir)
        self.expires = None
        self.owner: socket.socket | None = None
        self.owning = False
        self.recovery_response = None

    def run(self, argv):
        if self.owning and self.runner is subprocess.run:
            return self._owned_command(argv, None, time.monotonic() + COMMAND_TIMEOUT)
        if self.owner is not None:
            return self.request({"op": "run", "argv": argv})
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

    def request(self, message):
        assert self.owner is not None
        self.owner.sendall(json.dumps(message).encode())
        response = json.loads(self.owner.recv(1024 * 1024))
        if 'error' in response:
            raise TransactionError(response['error'])
        if 'restored' in response:
            self.recovery_response = response
        if 'stdout' not in response:
            raise TransactionError('owner recovered instead of accepting request')
        return response['stdout']

    def recover(self):
        # EOF requests recovery without unread data causing a socket reset.
        assert self.owner is not None
        try:
            self.owner.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        try:
            response = self.recovery_response or json.loads(self.owner.recv(1024 * 1024))
            if response.get('restored') is not True:
                raise TransactionError(response.get('error', 'recovery not confirmed'))
        finally:
            self.owner.close()
            self.owner = None
            os.waitpid(self.owner_pid, 0)

    def arm(self, backup, seconds):
        """One detached owner holds the lock, runs children and restores.

        EOF, explicit recovery and expiry take the SAME rollback path after
        killing the active process group and reaping its leader. This is not
        power-loss or owner-SIGKILL recovery.
        """
        lock = open(self.config_dir / '.route-owner.lock', 'a')
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            lock.close()
            raise TransactionError('transaction lock busy') from exc
        parent, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
        expires = time.monotonic() + seconds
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
                self._own(child, backup, expires)
            finally:
                child.close()
                lock.close()
                os._exit(0)
        child.close()
        lock.close()  # owner retains the same locked open description
        self.owner = parent
        self.owner_pid = pid
        if parent.recv(1) != b'R':
            raise TransactionError('owner readiness failed')

        def disarm():
            self.request({'op': 'disarm'})
            parent.close()
            self.owner = None
            os.waitpid(pid, 0)
        return disarm

    def _own(self, channel, backup, expires):
        def send(value):
            try:
                channel.sendall(json.dumps(value).encode())
            except OSError:
                pass

        self.owning = True
        channel.sendall(b'R')
        while time.monotonic() < expires:
            ready, _, _ = select.select([channel], [], [], max(0, expires - time.monotonic()))
            if not ready:
                break
            data = channel.recv(1024 * 1024)
            if not data:
                break
            message = json.loads(data)
            if message['op'] == 'disarm':
                if time.monotonic() >= expires:
                    break
                send({'stdout': ''})
                return
            if message['op'] != 'run':
                break
            try:
                output = self._owned_command(message['argv'], channel, expires)
            except Exception as exc:
                send({'error': str(exc)})
                break
            send({'stdout': output})
        try:
            rollback(self, backup)
            outcome = 'both configs restored; runtime recovery unproven'
            response = {'restored': True}
        except Exception as exc:
            outcome = f'ROLLBACK FAILED: {exc}'
            response = {'error': outcome}
        private_write(backup / 'watchdog-result.txt', outcome.encode())
        send(response)

    def _owned_command(self, argv, channel, expires):
        # Files avoid pipe-buffer deadlocks without a reader thread.
        import tempfile
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out,
                                    stderr=err, start_new_session=True)
            end = min(expires, time.monotonic() + COMMAND_TIMEOUT)
            try:
                while proc.poll() is None:
                    if time.monotonic() >= end:
                        raise TimeoutError('command/transaction deadline expired')
                    if channel is None:
                        time.sleep(.02)
                    elif select.select([channel], [], [], min(.02, max(0, end - time.monotonic())))[0]:
                        raise TransactionError('caller cancelled or disconnected')
            finally:
                # Also kill descendants left behind by a successful leader.
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
                # killpg delivery is asynchronous. Do not restore until every
                # member is dead (zombies cannot mutate); Linux-only prototype.
                while group_alive(proc.pid):
                    time.sleep(.01)
            out.seek(0)
            err.seek(0)
            if proc.returncode:
                raise TransactionError(f'command failed ({proc.returncode}): {err.read().decode()}')
            return out.read().decode()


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
