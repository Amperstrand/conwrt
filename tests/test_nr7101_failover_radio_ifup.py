"""Execute the actual radio recovery task with isolated command stubs."""
import os
import pathlib
import subprocess

import jinja2
import pytest
import yaml

REPO = pathlib.Path(__file__).parents[1]
TASKS = REPO / 'ansible/roles/nr7101_failover/tasks/main.yml'


def task():
    return next(t for t in yaml.safe_load(TASKS.read_text())
                if t.get('register') == 'failover_radio')


STUB = r'''#!/bin/sh
name=${0##*/}
printf '%s %s\n' "$name" "$*" >> "$STUB/calls"
case "$name" in
uci)
    [ "$1" = -q ] && shift
    [ "$1" = get ] && [ "$2" = network.wwan.device ] || exit 1
    [ "$MODE" = missing ] || echo phy0-sta0 ;;
iw)
    if [ "$MODE" != down ] && [ "$MODE" != ubus-fail ] && [ "$MODE" != never-link ] || [ -f "$STUB/up" ] && [ "$MODE" != never-link ]; then
        echo 'Connected to aa:bb:cc:dd:ee:ff'
    else echo 'Not connected.'; fi ;;
ip)
    if [ "$MODE" = healthy ] || [ -f "$STUB/up" ] && [ "$MODE" != never-address ]; then
        echo '    inet 192.0.2.10/24 scope global phy0-sta0'
    fi ;;
ifup)
    [ "$MODE" != ifup-fail ] || exit 7
    touch "$STUB/up" ;;
ubus)
    [ "$MODE" != ubus-fail ] || exit 8
    if [ "$2" = network.interface.wwan ]; then
        [ "$MODE" = netifd-down ] && echo false || echo true
    fi ;;
jsonfilter) read -r value; printf '%s\n' "$value" ;;
sleep) : ;;
*) exit 99 ;;
esac
'''


def run(tmp_path, mode):
    for name in ('uci', 'iw', 'ip', 'ifup', 'ubus', 'jsonfilter', 'sleep'):
        p = tmp_path / name
        p.write_text(STUB)
        p.chmod(0o755)
    env = dict(os.environ, STUB=str(tmp_path), MODE=mode,
               PATH=f'{tmp_path}:/usr/bin:/bin')
    template = jinja2.Environment().from_string(task()['ansible.builtin.raw'])
    body = template.render(nr7101_failover_sta_leg='wwan',
                           nr7101_failover_sta_radio='radio0',
                           nr7101_failover_radio_wait=0,
                           nr7101_failover_radio_retries=2)
    result = subprocess.run(['sh', '-c', body], env=env, text=True,
                            capture_output=True, timeout=5)
    calls = (tmp_path / 'calls').read_text().splitlines()
    changed = jinja2.Environment().compile_expression(task()['changed_when'])(
        failover_radio={'stdout': result.stdout, 'stdout_lines': result.stdout.splitlines(),
                        'rc': result.returncode})
    return result, calls, changed


def test_healthy_is_unchanged(tmp_path):
    result, calls, changed = run(tmp_path, 'healthy')
    assert result.returncode == 0
    assert not changed
    assert not any(c.startswith(('ubus call network.wireless ', 'ifup ')) for c in calls)


def test_associated_unaddressed_only_ifup(tmp_path):
    result, calls, changed = run(tmp_path, 'addressless')
    assert result.returncode == 0
    assert changed
    assert 'ifup wwan' in calls
    assert not any(c.startswith('ubus call network.wireless ') for c in calls)


def test_disconnected_cycles_only_selected_radio(tmp_path):
    result, calls, changed = run(tmp_path, 'down')
    assert result.returncode == 0
    assert changed
    assert [c for c in calls if c.startswith('ubus call network.wireless ')] == [
        'ubus call network.wireless down {"device":"radio0"}',
        'ubus call network.wireless up {"device":"radio0"}']
    assert calls.index('ifup wwan') > next(i for i,c in enumerate(calls) if c.startswith('ubus call network.wireless up'))


@pytest.mark.parametrize('mode', ['ifup-fail', 'ubus-fail', 'never-link', 'never-address', 'netifd-down'])
def test_recovery_failure_propagates(tmp_path, mode):
    result, calls, changed = run(tmp_path, mode)
    assert result.returncode != 0
    assert not changed
    if mode == 'ifup-fail':
        assert 'ifup-failed' in result.stdout
    if mode == 'ubus-fail':
        assert not any(c.startswith('ifup ') for c in calls)


def test_missing_device_is_unchanged(tmp_path):
    result, calls, changed = run(tmp_path, 'missing')
    assert result.returncode == 0
    assert not changed
    assert not any(c.startswith(('ubus call network.wireless ', 'ifup ')) for c in calls)
