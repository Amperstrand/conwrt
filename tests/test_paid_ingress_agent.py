"""Execute the generated lease agent under BusyBox sh, with stubs.

``tests/test_paid_ingress_ops.py`` asserts on rendered text; nothing there
runs the agent, which is how a fail-open design leaked: a redirect committed
before a reboot, with its ownership record gone from tmpfs, was never
removed. This file extracts the agent script from the builder's output,
rewrites its absolute paths into a tmp dir with sed, and runs it under
``busybox sh``:

- ``sleep`` and ``logger`` are shell functions PREPENDED to the script. In
  BusyBox's standalone shell they are builtin applets and ignore PATH stubs.
  ``sleep`` counts polls and exits the script after N; on a chosen poll it
  wipes the tmpfs record (a reboot) or backdates the persistent mirror.
- ``curl``, ``jsonfilter`` and ``uci`` are stub executables first on PATH,
  driven by a scenario file with one token per poll (the last one repeats):

  ===========================  =========================================
  ``json:<body>``              HTTP 200 with ``<body>``
  ``http:<status>:<body>``     that status with ``<body>``, curl exit 0
  ``fail:<rc>``                transport error: status 000, curl exit ``rc``
  ===========================  =========================================

  The curl stub honours ``-w`` and ``-f`` like the real one, so one set of
  scenarios drives the agent as it was before the fix and after it.
- ``/etc/init.d/firewall`` is a stub that appends to a log; its line count is
  the reload count. The ``uci`` stub is a file-backed store whose contents
  are the sections left behind.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

from profile.ops import UciSet, render_shell
from test_paid_ingress_ops import BASE  # the target must parse as IPv4
from use_cases.paid_ingress import _build_paid_ingress_ops

BUSYBOX = shutil.which("busybox")

pytestmark = pytest.mark.skipif(BUSYBOX is None, reason="busybox is not installed")

_AGENT_HEAD = "cat > /usr/bin/tollgate-ingress-agent << 'PAID_INGRESS_AGENT_EOF'\n"
_AGENT_TAIL = "\nPAID_INGRESS_AGENT_EOF"

_SECTION = "pf_tcp_18090"
_OPTIONS = {
    "name": "Paid-Ingress-18090",
    "src": "wan",
    "dest": "lan",
    "proto": "tcp",
    "src_dport": "18090",
    "dest_ip": BASE["target_ip"],
    "dest_port": "8080",
    "target": "DNAT",
    "family": "ipv4",
    "enabled": "1",
}

ACTIVE = 'json:{"state": "active", "port_start": 18090}'
ACTIVE_OTHER_PORT = 'json:{"state": "active", "port_start": 18091}'
REVOKED = 'json:{"state": "revoked"}'
OUTAGE_LOG = "-t tollgate-ingress lease fetch failed; keeping last redirect"

_FUNCTIONS_SH = """\
# Stand-in for OpenWrt's /lib/functions.sh: just enough config_load /
# config_get for the agent, reading the stub uci store. A missing option
# yields an empty value, as the real config_get does.
config_load() {
\tCONFIG="$1"
}
config_get() {
\t_value="$(uci -q get "$CONFIG.$2.$3")"
\teval "$1=$_value"
}
"""

_FIREWALL_STUB = """\
#!/bin/sh
echo "$*" >> "$FIREWALL_LOG"
"""

_UCI_STUB = r"""#!/bin/sh
# Stub uci: a file-backed store, one "config.section[.key]=value" line per
# section type or option in $UCI_STORE. Supports what the agent and the
# harness use: -q get C.s.k, set C.s.k=v, set C.s=type, -q delete C.s,
# commit C. A change is visible at once, which is how the real uci answers
# get (it merges its staging area into the committed file).
store="${UCI_STORE:?}"
touch "$store"

# Rewrite the store without the line keyed $1; with a second argument
# "tree", everything under "$1." goes too (a section delete).
_without() {
	: > "$store.new"
	while IFS= read -r line; do
		case "$line" in
		"$1="*) continue ;;
		"$1".*=*) [ "${2:-}" = tree ] && continue ;;
		esac
		printf '%s\n' "$line" >> "$store.new"
	done < "$store"
	mv "$store.new" "$store"
}

cmd="" quiet=0
while [ $# -gt 0 ]; do
	case "$1" in
	-q) quiet=1; shift ;;
	get | set | delete | commit) cmd="$1"; shift; break ;;
	*) echo "uci stub: unsupported arguments: $*" >&2; exit 99 ;;
	esac
done

case "$cmd" in
	get)
		value="" found=0
		while IFS= read -r line; do
			case "$line" in
			"$1="*) value="${line#*=}"; found=1; break ;;
			esac
		done < "$store"
		[ "$found" = 1 ] || exit 1
		printf '%s\n' "$value"
		;;
	set)
		_without "${1%%=*}"
		printf '%s\n' "$1" >> "$store"
		;;
	delete)
		_without "$1" tree
		;;
	commit) ;;
	*) echo "uci stub: no command" >&2; exit 99 ;;
esac
exit 0
"""

_CURL_STUB = r"""#!/bin/sh
# Stub curl: one scenario line per call, the last line repeating.
#   json:<body>           HTTP 200 with <body>
#   http:<status>:<body>  that status with <body>, exit 0
#   fail:<rc>             transport error: status 000, exit <rc>
# -w is honoured (%{http_code} is expanded, after the body, like the real
# curl) and -f turns an HTTP error into exit 22 with no body.
scenario="${CURL_SCENARIO:?}"
calls=0
[ -f "$CURL_CALLS" ] && calls="$(cat "$CURL_CALLS")"
calls=$((calls + 1))
echo "$calls" > "$CURL_CALLS"
line="$(sed -n "${calls}p" "$scenario")"
[ -n "$line" ] || line="$(tail -n 1 "$scenario")"

status=200 body="" rc=0
case "$line" in
	json:*) body="${line#json:}" ;;
	http:*) rest="${line#http:}"; status="${rest%%:*}"; body="${rest#*:}" ;;
	fail:*) status=000; rc="${line#fail:}" ;;
	*) echo "curl stub: bad scenario line: $line" >&2; exit 99 ;;
esac

write_out="" out="" fail_on_http=0
while [ $# -gt 0 ]; do
	case "$1" in
	-w) write_out="$2"; shift 2 ;;
	-o) out="$2"; shift 2 ;;
	--connect-timeout | --max-time) shift 2 ;;
	-*) case "${1#-}" in *f*) fail_on_http=1 ;; esac; shift ;;
	*) shift ;;
	esac
done

if [ "$fail_on_http" = 1 ] && [ "$status" -ge 400 ]; then
	body=""
	rc=22
fi
if [ -n "$out" ]; then
	printf '%s' "$body" > "$out"
else
	printf '%s' "$body"
fi
if [ -n "$write_out" ]; then
	printf '%s\n' "$write_out" | sed "s/%{http_code}/$status/g"
fi
exit "$rc"
"""

_JSONFILTER_STUB = """\
#!/usr/bin/env python3
# Stub for OpenWrt's jsonfilter: -e '@.name' prints root["name"]. A missing
# key, a non-object or invalid JSON prints nothing and exits 1.
import json
import sys

expr = ""
args = sys.argv[1:]
for i, arg in enumerate(args):
    if arg == "-e" and i + 1 < len(args):
        expr = args[i + 1]
try:
    doc = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
if not (expr.startswith("@.") and isinstance(doc, dict)):
    sys.exit(1)
key = expr[2:]
if key not in doc or isinstance(doc[key], (dict, list)):
    sys.exit(1)
print(doc[key])
"""


def _lines(path: Path) -> list[str]:
    return path.read_text().splitlines() if path.exists() else []


def _write_exec(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(0o755)


def _agent_text() -> str:
    """The heredoc body the builder ships as /usr/bin/tollgate-ingress-agent."""
    rendered = render_shell(_build_paid_ingress_ops(dict(BASE)))
    start = rendered.index(_AGENT_HEAD) + len(_AGENT_HEAD)
    end = rendered.index(_AGENT_TAIL, start)
    return rendered[start:end] + "\n"


def _rewritten(agent: str, root: Path) -> str:
    """The agent with its absolute paths seded into the sandbox."""
    rules = [
        f"s#/var/run#{root}/var/run#g",
        f"s#/etc/init.d/firewall#{root}/etc/init.d/firewall#g",
        f"s#/lib/functions.sh#{root}/lib/functions.sh#g",
        f"s#/etc/tollgate-ingress-agent.section#{root}/etc/tollgate-ingress-agent.section#g",
    ]
    sed = ["sed", *(part for rule in rules for part in ("-e", rule))]
    done = subprocess.run(sed, input=agent, capture_output=True, text=True, check=True)
    # The rewrite must be total: nothing may touch the host's real /var/run,
    # /etc or /lib (the agent hosts run these tests as root). With the
    # sandbox prefix removed, any such path left is a leak.
    leftover = done.stdout.replace(f"{root}/", "")
    for absolute in ("/var/run", "/etc/", "/lib/"):
        assert absolute not in leftover, f"agent still names {absolute!r}"
    return done.stdout


@dataclass
class AgentRun:
    root: Path
    store: Path
    firewall_log: Path
    logger_log: Path
    runtime: Path
    mirror: Path

    def sections(self) -> dict[str, dict[str, str]]:
        """The firewall sections left in the uci store: {section: {option: value}}."""
        out: dict[str, dict[str, str]] = {}
        for line in _lines(self.store):
            key, _, value = line.partition("=")
            parts = key.split(".")
            if len(parts) == 3 and parts[0] == "firewall":
                out.setdefault(parts[1], {})[parts[2]] = value
        return out

    @property
    def reloads(self) -> int:
        return len(_lines(self.firewall_log))

    @property
    def log_lines(self) -> list[str]:
        return _lines(self.logger_log)

    def record(self, which: Path) -> str | None:
        """An ownership record's content, or None when it does not exist."""
        return which.read_text().strip() if which.exists() else None


def _preamble(run: AgentRun, polls: int, wipe_at: int, backdate_at: int) -> str:
    return "\n".join([
        "# --- harness: tests/test_paid_ingress_agent.py ---",
        "POLL=0",
        "sleep() {",
        "\tPOLL=$((POLL + 1))",
        f'\tif [ "$POLL" = {wipe_at} ]; then rm -f "{run.runtime}"; fi',
        f'\tif [ "$POLL" = {backdate_at} ]; then [ -f "{run.mirror}" ] '
        f'&& touch -t 200001010000 "{run.mirror}"; fi',
        f'\tif [ "$POLL" -ge {polls} ]; then exit 0; fi',
        "}",
        f'logger() {{ printf \'%s\\n\' "$*" >> "{run.logger_log}"; }}',
        "# --- end harness ---",
        "",
    ])


def _run_agent(
    tmp_path: Path,
    scenario: list[str],
    polls: int,
    *,
    wipe_at: int = 0,
    backdate_at: int = 0,
    committed: dict[str, dict[str, str]] | None = None,
    runtime: str | None = None,
    mirror: str | None = None,
) -> AgentRun:
    """Run the generated agent for ``polls`` polls against ``scenario``.

    ``committed`` pre-seeds redirect sections in the uci store (a redirect
    the firewall loaded from an earlier commit); ``runtime`` and ``mirror``
    pre-seed the ownership records. ``wipe_at`` removes the tmpfs record
    after that poll (a reboot); ``backdate_at`` stamps the persistent mirror
    to the year 2000 after that poll.
    """
    assert BUSYBOX is not None  # the module-level skip lets only a host with it get here
    root = tmp_path / "root"
    for rel in ("var/run", "etc/init.d", "lib", "bin"):
        (root / rel).mkdir(parents=True, exist_ok=True)
    run = AgentRun(
        root=root,
        store=root / "uci.store",
        firewall_log=root / "firewall.log",
        logger_log=root / "logger.log",
        runtime=root / "var/run/tollgate-ingress-agent.section",
        mirror=root / "etc/tollgate-ingress-agent.section",
    )

    # the agent's own config, exactly as the builder emits it
    lines = []
    for op in _build_paid_ingress_ops(dict(BASE)):
        if isinstance(op, UciSet) and op.config == "tollgate_ingress":
            lines += [f"tollgate_ingress.{op.section}.{k}={v}" for k, v in op.values.items()]
    for section, options in (committed or {}).items():
        lines.append(f"firewall.{section}=redirect")
        lines += [f"firewall.{section}.{k}={v}" for k, v in options.items()]
    run.store.write_text("".join(f"{line}\n" for line in lines))
    if runtime is not None:
        run.runtime.write_text(runtime + "\n")
    if mirror is not None:
        run.mirror.write_text(mirror + "\n")
    (root / "scenario").write_text("".join(f"{token}\n" for token in scenario))

    stubs = root / "bin"
    _write_exec(stubs / "curl", _CURL_STUB)
    _write_exec(stubs / "uci", _UCI_STUB)
    _write_exec(stubs / "jsonfilter", _JSONFILTER_STUB)
    (stubs / "python3").symlink_to(sys.executable)
    _write_exec(root / "etc/init.d/firewall", _FIREWALL_STUB)
    (root / "lib/functions.sh").write_text(_FUNCTIONS_SH)

    shebang, _, rest = _rewritten(_agent_text(), root).partition("\n")
    script = root / "agent.sh"
    script.write_text(shebang + "\n" + _preamble(run, polls, wipe_at, backdate_at) + rest)

    env = {
        "PATH": f"{stubs}:{Path(sys.executable).parent}:/usr/bin:/bin",
        "UCI_STORE": str(run.store),
        "CURL_SCENARIO": str(root / "scenario"),
        "CURL_CALLS": str(root / "curl.calls"),
        "FIREWALL_LOG": str(run.firewall_log),
    }
    proc = subprocess.run(
        [BUSYBOX, "sh", str(script)], env=env, capture_output=True, text=True, timeout=60, check=False
    )
    assert proc.returncode == 0, f"agent exited {proc.returncode}: {proc.stderr}"
    assert proc.stderr == "", proc.stderr
    return run


def test_the_extraction_is_the_agents_heredoc_body():
    agent = _agent_text()
    assert agent.startswith("#!/bin/sh\n")
    assert agent.endswith("done\n")
    assert ". /lib/functions.sh" in agent


class TestLeaseAgent:
    def test_stable_active_lease_installs_once_then_stays_silent(self, tmp_path):
        run = _run_agent(tmp_path, [ACTIVE], polls=4)
        assert run.reloads == 1
        assert run.sections() == {_SECTION: _OPTIONS}
        assert run.record(run.runtime) == _SECTION
        assert run.log_lines == []

    def test_port_change_deletes_the_old_section_and_moves_both_records(self, tmp_path):
        run = _run_agent(tmp_path, [ACTIVE, ACTIVE_OTHER_PORT], polls=3)
        assert run.reloads == 2
        assert run.sections() == {"pf_tcp_18091": dict(_OPTIONS, name="Paid-Ingress-18091", src_dport="18091")}
        assert run.record(run.runtime) == "pf_tcp_18091"
        assert run.record(run.mirror) == "pf_tcp_18091"

    def test_revoked_lease_removes_the_redirect_and_both_records(self, tmp_path):
        run = _run_agent(tmp_path, [ACTIVE, REVOKED], polls=3)
        assert run.reloads == 2
        assert run.sections() == {}
        assert run.record(run.runtime) is None
        assert run.record(run.mirror) is None
        assert run.log_lines == []

    @pytest.mark.parametrize(
        "outage",
        ["fail:7", "fail:28", 'http:503:{"error": "unavailable"}', "http:401:"],
        ids=["connection-refused", "timeout", "http-503", "http-401"],
    )
    def test_outage_while_active_keeps_the_redirect_and_logs_once(self, tmp_path, outage):
        run = _run_agent(tmp_path, [ACTIVE, outage], polls=4)
        assert run.reloads == 1
        assert run.sections() == {_SECTION: _OPTIONS}
        assert run.record(run.runtime) == _SECTION
        assert run.log_lines == [OUTAGE_LOG]

    @pytest.mark.parametrize("status", ["404", "410"])
    def test_http_gone_status_removes_the_redirect(self, tmp_path, status):
        run = _run_agent(tmp_path, [ACTIVE, f'http:{status}:{{"error": "no such lease"}}'], polls=3)
        assert run.reloads == 2
        assert run.sections() == {}
        assert run.record(run.runtime) is None
        assert run.record(run.mirror) is None
        assert run.log_lines == [f"-t tollgate-ingress lease gone (HTTP {status}); removed redirect {_SECTION}"]

    @pytest.mark.parametrize(
        "body, status",
        [
            ('json:{"lease": "lease-abc123"}', "200"),
            ("http:200:<html>captive portal</html>", "200"),
            ("http:204:", "204"),
        ],
        ids=["no-state", "not-json", "empty"],
    )
    def test_2xx_without_a_state_keeps_the_redirect_and_logs_once(self, tmp_path, body, status):
        # A 2xx body with no state is not a signal (a captive-portal page, a
        # broken answer): taking a working lease down needs an explicit
        # answer, so this fails open like an outage and says so once.
        run = _run_agent(tmp_path, [ACTIVE, body, body], polls=4)
        assert run.reloads == 1
        assert run.sections() == {_SECTION: _OPTIONS}
        assert run.log_lines == [
            f"-t tollgate-ingress lease answer without a state (HTTP {status}); keeping last redirect"
        ]

    @pytest.mark.parametrize("state", ["revoked", "expired", "suspended"])
    def test_2xx_with_an_explicit_non_active_state_removes_the_redirect(self, tmp_path, state):
        # The control plane was reached and names a state that is not
        # active: definitive, the redirect comes down.
        run = _run_agent(tmp_path, [ACTIVE, f'json:{{"state": "{state}"}}'], polls=3)
        assert run.reloads == 2
        assert run.sections() == {}
        assert run.record(run.runtime) is None
        assert run.record(run.mirror) is None

    def test_reboot_then_revoked_removes_the_committed_redirect(self, tmp_path):
        # The ownership record lives in /var/run, which is tmpfs: after a
        # reboot it is gone while the committed redirect is still loaded. A
        # lease revoked in the meantime must still take the redirect down.
        run = _run_agent(tmp_path, [ACTIVE, REVOKED], polls=3, wipe_at=1)
        assert run.reloads == 2
        assert run.sections() == {}
        assert run.record(run.runtime) is None
        assert run.record(run.mirror) is None

    def test_agent_starting_after_a_reboot_removes_a_revoked_redirect(self, tmp_path):
        # Same loss seen from a fresh start: only the persistent mirror names
        # the committed redirect.
        run = _run_agent(tmp_path, [REVOKED], polls=2, committed={_SECTION: _OPTIONS}, mirror=_SECTION)
        assert run.reloads == 1
        assert run.sections() == {}
        assert run.record(run.runtime) is None
        assert run.record(run.mirror) is None

    def test_a_redirect_the_agent_does_not_own_is_left_alone(self, tmp_path):
        run = _run_agent(tmp_path, [REVOKED], polls=2, committed={_SECTION: _OPTIONS})
        assert run.reloads == 0
        assert run.sections() == {_SECTION: _OPTIONS}
        assert run.log_lines == []

    def test_reboot_while_active_reattaches_ownership_without_reinstalling(self, tmp_path):
        run = _run_agent(tmp_path, [ACTIVE], polls=3, wipe_at=1)
        assert run.reloads == 1
        assert run.sections() == {_SECTION: _OPTIONS}
        assert run.record(run.runtime) == _SECTION
        assert run.record(run.mirror) == _SECTION

    def test_a_missing_mirror_is_repaired_on_the_next_active_poll(self, tmp_path):
        # An agent upgraded from the record-less version owns the redirect
        # through /var/run only; the mirror must appear without a reinstall.
        run = _run_agent(tmp_path, [ACTIVE], polls=3, committed={_SECTION: _OPTIONS}, runtime=_SECTION)
        assert run.reloads == 0
        assert run.record(run.mirror) == _SECTION

    @pytest.mark.parametrize(
        "port_start, section, src_dport",
        [
            ("70000", _SECTION, "18090"),
            ("65536", _SECTION, "18090"),
            ("0", _SECTION, "18090"),
            ("65535", "pf_tcp_65535", "65535"),
        ],
    )
    def test_port_start_is_bounded_to_1_65535(self, tmp_path, port_start, section, src_dport):
        run = _run_agent(tmp_path, [f'json:{{"state": "active", "port_start": {port_start}}}'], polls=2)
        assert run.reloads == 1
        assert run.sections() == {section: dict(_OPTIONS, name=f"Paid-Ingress-{src_dport}", src_dport=src_dport)}

    def test_mirror_is_not_rewritten_on_an_unchanged_active_poll(self, tmp_path):
        # Flash-wear guard. After poll 1 the mirror is stamped to the year
        # 2000; a rewrite on any later poll would stamp it with the current
        # time. The tmpfs record, by contrast, is rewritten every active poll.
        started = time.time()
        run = _run_agent(tmp_path, [ACTIVE], polls=4, backdate_at=1)
        assert run.record(run.mirror) == _SECTION
        assert run.mirror.stat().st_mtime < 1_000_000_000
        assert run.record(run.runtime) == _SECTION
        assert run.runtime.stat().st_mtime >= started
        assert run.reloads == 1
