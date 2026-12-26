#!/usr/bin/env python3
"""Host harness for the conwrt ucode spike (spikes/ucode/*.uc).

Everything runs on the build host. ucode's native `uci` module talks to the real
libuci, pointed at a scratch config tree via CONWRT_UCI_CONFDIR / CONWRT_UCI_SAVEDIR,
so staging, readback, commit and revert carry libuci's real semantics. No device, no
network, no ubus socket.

    eval "$(scripts/ucode-toolchain.sh build)"        # the pinned interpreter, built if needed
    python3 spikes/ucode/run.py

The applier is delivered exactly as it would be over SSH: the program is streamed
through stdin as `apply.uc` + one trailing line that calls run() with the plan.

Exit status is non-zero if any check fails. The table is the evidence quoted in
docs/spike-ucode.md.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def _default_interpreter() -> tuple[Path, str]:
    """(binary, LD_LIBRARY_PATH): the pinned toolchain when it is built, else the host
    build in ~/.local. An interpreter named through $UCODE gets the environment's own
    LD_LIBRARY_PATH, or none: nothing is assumed about an interpreter that was named."""
    pinned = Path(os.environ.get("CONWRT_UCODE_TOOLCHAIN_DIR", Path.home() / ".cache/conwrt-ucode-toolchain"))
    if "UCODE" in os.environ:
        return Path(os.environ["UCODE"]), os.environ.get("LD_LIBRARY_PATH", "")
    if (pinned / "prefix/bin/ucode").exists():
        return pinned / "prefix/bin/ucode", str(pinned / "prefix/lib")
    return Path.home() / ".local/bin/ucode", str(Path.home() / ".local/lib")


UCODE, LD_LIBRARY_PATH = _default_interpreter()

# The value class that needs hand-rolled escaping at nine places in the shell path.
HOSTILE = 'it\'s "$HOME" `id` && rm -rf / \\ ; 10.231.9.$_host'

SYSTEM_CONF = """config system 'system'
\toption hostname 'OpenWrt'
\toption zonename 'UTC'
\toption timezone 'UTC0'

config ntp 'ntp'
\toption enabled '1'
"""

DHCP_CONF = """config dhcp 'lan'
\toption interface 'lan'
\toption start '100'
"""

PLAN = {
    "id": "spike-demo",
    "ops": [
        {"op": "uci_set", "config": "system", "section": "@system[0]", "option": "hostname", "value": "spike-r1"},
        {"op": "uci_delete", "config": "system", "section": "system", "option": "zonename"},
        {
            "op": "uci_add",
            "config": "dhcp",
            "type": "host",
            "name": "printer",
            "options": {"mac": "aa:bb:cc:00:00:01", "ip": "192.0.2.50"},
        },
        {
            "op": "uci_add_list",
            "config": "dhcp",
            "section": "printer",
            "option": "tags",
            "values": ["bench", "v4-only"],
        },
        {"op": "uci_set", "config": "dhcp", "section": "lan", "option": "ignore", "value": "1"},
        {"op": "service", "service": "okd", "action": "restart"},
        {"op": "check", "uci": {"config": "dhcp", "section": "lan", "option": "ignore", "equals": "1"}},
        {"op": "check", "command": 'test -f "$CONWRT_UCI_CONFDIR/dhcp"'},
    ],
}


# --- plumbing ---------------------------------------------------------------------


def ucode_env(root: Path) -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        {
            "LD_LIBRARY_PATH": LD_LIBRARY_PATH,
            "CONWRT_UCI_CONFDIR": str(root / "etc/config"),
            "CONWRT_UCI_SAVEDIR": str(root / "save"),
            "CONWRT_INITD": str(root / "initd"),
        }
    )
    return env


def run_ucode(lib: Path, tail: str, args=(), env=None):
    program = lib.read_text() + "\n" + tail + "\n"
    p = subprocess.run([UCODE, "-", *args], input=program, capture_output=True, text=True, env=env, timeout=30)
    report = json.loads(p.stdout) if p.stdout.strip() else None
    return p.returncode, report, p.stderr


def apply(plan: dict, root: Path, args=()):
    # json.dumps twice: a JSON document quoted as a ucode string literal, parsed by json()
    # The flags travel IN THIS LINE, as an array literal, never on the command line. It is
    # the one form that works on every 25.12 interpreter: 25.12.0 to 25.12.6 parse a
    # `--flag` after `-` as interpreter options (each character an "invalid option", and
    # `--on-dirty=…` as `-o n-dirty=…`, a bytecode file in the cwd), so ARGV arrives
    # empty and a requested dry run applies for real. 25.12.7 does pass it through.
    tail = "exit(main_plan(%s, %s));" % (json.dumps(json.dumps(plan)), json.dumps(list(args)))
    return run_ucode(HERE / "apply.uc", tail, (), ucode_env(root))


_ROOTS: list[Path] = []


def _cleanup() -> None:
    """Remove only the scratch trees this process created. A glob over $TMPDIR would
    delete another harness instance's trees mid-run."""
    for root in _ROOTS:
        shutil.rmtree(root, ignore_errors=True)
    _ROOTS.clear()


def scratch() -> Path:
    root = Path(tempfile.mkdtemp(prefix="conwrt-ucode-spike."))
    (root / "etc/config").mkdir(parents=True)
    (root / "save").mkdir()
    (root / "initd").mkdir()
    (root / "etc/config/system").write_text(SYSTEM_CONF)
    (root / "etc/config/dhcp").write_text(DHCP_CONF)
    (root / "initd/okd").write_text('#!/bin/sh\necho "$0 $@" >> "$CONWRT_INITD/log"\nexit 0\n')
    (root / "initd/badd").write_text("#!/bin/sh\nexit 7\n")
    for f in ("okd", "badd"):
        (root / "initd" / f).chmod(0o755)
    _ROOTS.append(root)
    return root


def leave_debris(root: Path) -> None:
    """What an aborted run leaves in /tmp/.uci: staged changes that outlive the session."""
    tail = (
        'let c = uci.cursor(getenv("CONWRT_UCI_CONFDIR"), getenv("CONWRT_UCI_SAVEDIR")); '
        'c.load("system"); c.set("system", "system", "hostname", "left-by-an-aborted-run"); c.save("system");'
    )
    run_ucode(HERE / "apply.uc", tail, (), ucode_env(root))


def snapshot(root: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in sorted((root / "etc/config").iterdir())}


def no_residue(root: Path) -> bool:
    """libuci keeps staged deltas in memory until save()/commit(); an aborted or dry
    run must leave no non-empty delta behind in the save dir."""
    return all(p.stat().st_size == 0 for p in (root / "save").iterdir())


def json_get_shell(helper: str, key: str, fixture: Path) -> str:
    """Run conwrt's json_get() VERBATIM in a PATH sandbox that holds the interpreter and
    nothing else: no jq, so this is the branch a router takes when jq cannot be
    installed. Until roadmap U1 the function fell back to sed there, and returned ''
    for every string value; it is ucode's json() now."""
    with tempfile.TemporaryDirectory() as only:
        os.symlink(UCODE, Path(only) / "ucode")
        p = subprocess.run(
            ["/bin/sh", "-c", helper + f"\njson_get {key}"],
            input=fixture.read_text(),
            capture_output=True,
            text=True,
            env={"PATH": only, "LD_LIBRARY_PATH": LD_LIBRARY_PATH},
            timeout=30,
        )
    return p.stdout


def status_tail(expr: str, fixture: Path) -> str:
    return 'let d = json(fs.readfile(%s)); printf("%%J\\n", %s);' % (json.dumps(str(fixture)), expr)


# --- checks -----------------------------------------------------------------------


def c_happy_path():
    root = scratch()
    rc, rep, err = apply(PLAN, root)
    log = (root / "initd/log").read_text().strip()
    return (
        rc == 0
        and rep["ok"]
        and rep["committed"] == ["system", "dhcp"]
        and rep["verified"] == 8
        and rep["shell_ops"] == 1  # the command check reaches a shell and is counted
        and rep["created"]["2"] == "printer"
        and "config host 'printer'" in (root / "etc/config/dhcp").read_text()
        and "option hostname 'spike-r1'" in (root / "etc/config/system").read_text()
        and "zonename" not in (root / "etc/config/system").read_text()
        and log.endswith("okd restart"),
        f"exit={rc} committed={rep and rep['committed']} verified={rep and rep['verified']} created={rep and rep['created']}"
        + (f" stderr={err.strip()}" if err.strip() else ""),
    )


def c_hostile_values():
    root = scratch()
    p1 = {
        "id": "hostile",
        "ops": [
            {"op": "uci_set", "config": "system", "section": "system", "option": "zonename", "value": HOSTILE},
            {"op": "check", "uci": {"config": "system", "section": "system", "option": "zonename", "equals": HOSTILE}},
        ],
    }
    p2 = {"id": "hostile-read", "ops": [p1["ops"][1]]}
    rc1, r1, _ = apply(p1, root)
    rc2, r2, _ = apply(p2, root)  # a fresh process reads it back
    return (
        rc1 == 0 and rc2 == 0 and r2["post"][0]["observed"] == HOSTILE,
        f"value with quotes/$/backticks/&&/backslash stored byte-exact: write exit={rc1}, fresh-process read exit={rc2}",
    )


def c_dirty_baseline_refused():
    root = scratch()
    leave_debris(root)
    before = snapshot(root)
    rc, rep, _ = apply(PLAN, root)
    return (
        rc == 3 and rep["committed"] == [] and "uncommitted changes" in rep["errors"][0] and snapshot(root) == before,
        f"exit={rc} committed={rep['committed']} error={rep['errors'][0][:96]}...",
    )


def c_dirty_baseline_revert_foreign():
    """The debris is another process's staged change (leave_debris runs a second ucode
    process that save()s), and `--on-dirty=revert-foreign` discards it: on a live unit
    that is a service's working set or LuCI's unsaved edits. The old spelling,
    `--on-dirty=revert`, is refused as a usage error."""
    root = scratch()
    leave_debris(root)
    rc, rep, _ = apply(PLAN, root, ("--on-dirty=revert-foreign",))
    ok = (
        rc == 0
        and rep["on_dirty"] == "revert-foreign"
        and rep["reverted"] == ["system"]
        and not (root / "save/system").read_bytes()
        and "option hostname 'spike-r1'" in (root / "etc/config/system").read_text()
    )
    detail = f"exit={rc} reverted={rep['reverted']} on_dirty={rep['on_dirty']}, other process's debris gone"
    leave_debris(root)
    rc2, rep2, _ = apply(PLAN, root, ("--on-dirty=revert",))
    ok = ok and rc2 == 1 and rep2["committed"] == [] and "renamed" in rep2["errors"][0]
    ok = ok and (root / "save/system").stat().st_size > 0
    return ok, detail + f"; old spelling: exit={rc2}, error={rep2['errors'][0][:58]}..., debris untouched"


def c_dry_run():
    root = scratch()
    before = snapshot(root)
    rc1, r1, _ = apply(PLAN, root, ("--dry-run",))
    untouched = snapshot(root) == before and no_residue(root)
    rc2, r2, _ = apply(PLAN, root)
    return (
        rc1 == 0 and r1["dry_run"] is True and r1["committed"] == [] and untouched and rc2 == 0,
        f"exit={rc1} committed={r1['committed']} staged={sorted(r1['staged'])} files byte-identical + no residue; then a real run exit={rc2}",
    )


def c_bad_target_never_commits():
    root = scratch()
    before = snapshot(root)
    bad = {
        "id": "bad-target",
        "ops": [{"op": "uci_set", "config": "system", "section": "@system[9]", "option": "hostname", "value": "x"}],
    }
    rc1, r1, _ = apply(bad, root)
    untouched = snapshot(root) == before and no_residue(root)
    rc2, _, _ = apply(PLAN, root)
    return (
        rc1 == 2 and r1["committed"] == [] and untouched and rc2 == 0,
        f"exit={rc1} committed={r1['committed']} error={r1['errors'][0][:84]}; files byte-identical + no residue; next run exit={rc2}",
    )


def c_wrong_expectation_fails_loudly():
    root = scratch()
    p = {
        "id": "wrong-expectation",
        "ops": [
            {"op": "uci_set", "config": "system", "section": "@system[0]", "option": "hostname", "value": "spike-r1"},
            {
                "op": "check",
                "uci": {"config": "system", "section": "@system[0]", "option": "hostname", "equals": "spike-r2"},
            },
        ],
    }
    rc, rep, _ = apply(p, root)
    last = rep["post"][-1]
    return (
        rc == 4 and rep["committed"] == ["system"] and last["ok"] is False and last["observed"] == "spike-r1",
        f"exit={rc} committed={rep['committed']} observed={last['observed']!r}",
    )


def c_service_and_shell_failures():
    root = scratch()
    p = {
        "id": "post-failures",
        "ops": [
            {"op": "service", "service": "badd", "action": "restart"},
            {"op": "shell", "command": "exit 0"},
            {"op": "shell", "command": "exit 3"},
        ],
    }
    rc, rep, _ = apply(p, root)
    return (
        rc == 4 and rep["shell_ops"] == 2 and [e["exit"] for e in rep["post"]] == [7, 0, 3],
        f"exit={rc} shell_ops={rep['shell_ops']} exits={[e['exit'] for e in rep['post']]}",
    )


def c_invalid_plan_refused_untouched():
    root = scratch()
    before = snapshot(root)
    p1 = {"id": "unknown-op", "ops": [{"op": "rmrf", "path": "/"}]}
    p2 = {"id": "path-in-service", "ops": [{"op": "service", "service": "../../tmp/x", "action": "restart"}]}
    p3 = {
        "id": "non-string-value",
        "ops": [{"op": "uci_set", "config": "system", "section": "system", "option": "hostname", "value": 12}],
    }
    p4 = {
        "id": "absent-false",
        "ops": [
            {"op": "check", "uci": {"config": "system", "section": "system", "option": "hostname", "absent": False}}
        ],
    }
    p5 = {
        "id": "control-char",
        "ops": [{"op": "uci_set", "config": "system", "section": "system", "option": "hostname", "value": "a\nb"}],
    }
    rcs = [apply(p, root)[0] for p in (p1, p2, p3, p4, p5)]
    msg = apply(p1, root)[1]["errors"][0]
    return (
        rcs == [1, 1, 1, 1, 1] and snapshot(root) == before,
        f"exit codes={rcs}; first error: {msg}",
    )


def c_status_iface_fixtures():
    up = HERE / "fixtures/iface_up.json"
    down = HERE / "fixtures/iface_down.json"
    _, a, _ = run_ucode(HERE / "status.uc", status_tail("iface(json(fs.readfile(%s)))" % json.dumps(str(up)), up))
    _, b, _ = run_ucode(HERE / "status.uc", status_tail("iface(json(fs.readfile(%s)))" % json.dumps(str(down)), down))
    # the shell idioms conwrt uses today, on the same bytes (positive control)
    sh_up = (
        subprocess.run(
            ["sh", "-c", "grep -q '\"up\":[ ]*true'"], input=up.read_text(), capture_output=True, text=True
        ).returncode
        == 0
    )
    sh_down = (
        subprocess.run(
            ["sh", "-c", "grep -q '\"up\":[ ]*true'"], input=down.read_text(), capture_output=True, text=True
        ).returncode
        == 0
    )
    sh_l3 = subprocess.run(
        ["sh", "-c", 'grep -o \'"l3_device": *"[^"]*"\' | cut -d\'"\' -f4'],
        input=up.read_text(),
        capture_output=True,
        text=True,
    ).stdout.strip()
    return (
        a == {"up": True, "state": "up", "l3dev": "br-lan", "uptime_s": 4312, "ipv4": ["192.0.2.1/24"]}
        and b["up"] is False
        and b["state"] == "pending"
        and sh_up
        and not sh_down
        and sh_l3 == "br-lan",
        f"ucode: {a['state']}/{a['l3dev']}/{a['ipv4']} then {b['state']}; shell idioms agree on these fixtures",
    )


def c_json_get_ab():
    """conwrt's own json_get(), verbatim, against json() on the same bytes.

    The `ucode` column reads the expression with the interpreter — for `city` a nested
    path, to show what a real parser reaches. `json_get()` reads a TOP-LEVEL key and must
    return that value, raw, and nothing for a key that is not there (`city` is nested in
    api_nested.json). It did not before roadmap U1: its sed fallback returned '' for every
    string value, which is the finding docs/spike-ucode.md §8.1 recorded.
    """
    src = (REPO / "scripts/use_cases/vpn_providers/base.py").read_text()
    # The literal's VALUE: the source text has `\\n` where the shell must see `\n`.
    helper = ast.literal_eval(re.search(r'^JSON_HELPER_SH = (""".*?""")$', src, re.S | re.M).group(1))
    cases = [
        ("api_simple.json", "name", "d.name", lambda d: d["name"]),
        ("api_nested.json", "name", "d.name", lambda d: d["name"]),
        ("api_nested.json", "city", "d.location.city", lambda d: d["location"]["city"]),
    ]
    lines, ok = [], True
    for fname, key, expr, oracle in cases:
        fixture = HERE / "fixtures" / fname
        doc = json.loads(fixture.read_text())
        want = oracle(doc)
        _, got, _ = run_ucode(HERE / "status.uc", status_tail(expr, fixture))
        top = doc.get(key)
        helper_want = "" if top is None or top is False else f"{top}\n"
        shell = json_get_shell(helper, key, fixture)
        ok = ok and got == want and shell == helper_want
        lines.append(f"{fname} {key!r}: true={want!r} ucode={got!r} json_get({key!r})={shell!r}")
    return ok, "\n      ".join(lines)


def c_malformed_plan_is_a_report():
    root = scratch()
    rc, rep, _ = run_ucode(HERE / "apply.uc", 'exit(main_plan("{not json", ARGV));', (), ucode_env(root))
    return rc == 1 and "not valid JSON" in rep["errors"][0], f"exit={rc} error={rep['errors'][0][:88]}"


def c_dry_run_keeps_debris():
    root = scratch()
    leave_debris(root)
    rc, rep, _ = apply(PLAN, root, ("--dry-run", "--on-dirty=revert-foreign"))
    return (
        rc == 3 and rep["reverted"] == [] and not no_residue(root),
        f"exit={rc} another run's staged changes kept={not no_residue(root)}",
    )


def c_cli_flag_wins():
    root = scratch()
    leave_debris(root)
    rc, rep, _ = apply(dict(PLAN, on_dirty="revert-foreign"), root, ("--on-dirty=abort",))
    return (
        rc == 3 and rep["reverted"] == [] and not no_residue(root),
        f"plan asked revert-foreign, flag asked abort: exit={rc} staged changes kept={not no_residue(root)}",
    )


# --- the applier's own guards (review of 2026-12-25; hardware found the first) ----------

# What hardware re-applied: the uci_add and the uci_add_list of PLAN, on their own.
ADD_ONLY = {"id": "add-only", "ops": [PLAN["ops"][2], PLAN["ops"][3]]}


def c_rerun_refused():
    """On hardware a rerun exited 0 and wrote a second `tags 'bench'` and a second, empty
    `config host 'printer'`: libuci adds a section under a name that exists, and appends
    a list value that is already there. Duplicate named sections are the dnsmasq crash
    class. A rerun is now refused at stage time and touches nothing."""
    root = scratch()
    rc1, _, _ = apply(ADD_ONLY, root)
    after = snapshot(root)
    rc2, r2, _ = apply(ADD_ONLY, root)
    dhcp = (root / "etc/config/dhcp").read_text()
    refused_by_name = (
        rc1 == 0
        and rc2 == 2
        and r2["committed"] == []
        and "already exists" in r2["errors"][0]
        and "'printer'" in r2["errors"][0]
        and dhcp.count("config host 'printer'") == 1
        and dhcp.count("'bench'") == 1
        and snapshot(root) == after
        and no_residue(root)
    )
    list_only = {
        "id": "list-only",
        "ops": [
            {"op": "uci_add_list", "config": "dhcp", "section": "printer", "option": "tags", "values": ["v4-only"]}
        ],
    }
    rc3, r3, _ = apply(list_only, root)
    list_refused = rc3 == 2 and "already in" in r3["errors"][0] and snapshot(root) == after
    # the full demo plan stops even earlier: its delete of what is no longer there fails
    rc4, r4, _ = apply(PLAN, root)
    plan_refused = rc4 == 2 and r4["committed"] == [] and snapshot(root) == after
    return (
        refused_by_name and list_refused and plan_refused,
        f"add-only: first run exit={rc1}, rerun exit={rc2} committed={r2['committed']}, one printer and one 'bench', "
        f"error={r2['errors'][0][8:78]}...; list-only rerun exit={rc3}; full plan rerun exit={rc4}; "
        f"files byte-identical + no residue",
    )


def c_nothing_staged_is_not_committed():
    """A plan that is already true stages no delta: libuci records none for a set to the
    value in the file. There is then nothing to commit, the file is not even rewritten,
    and it is not listed under `committed` - the rerun of a set-only plan is a no-op.
    (`changes()` answers null for a config without deltas.)"""
    root = scratch()
    before = snapshot(root)
    p = {
        "id": "already-true",
        "ops": [
            {"op": "uci_set", "config": "system", "section": "system", "option": "hostname", "value": "OpenWrt"},
            {"op": "uci_set", "config": "dhcp", "section": "lan", "option": "ignore", "value": "1"},
        ],
    }
    rc, rep, _ = apply(p, root)
    # the control: the other config WAS committed, and a commit rewrites a file in
    # libuci's own layout - so a hand-written file that is byte-identical was not touched
    return (
        rc == 0
        and rep["committed"] == ["dhcp"]
        and not rep["staged"]["system"]
        and len(rep["staged"]["dhcp"]) == 1
        and (root / "etc/config/system").read_bytes() == before["system"]
        and (root / "etc/config/dhcp").read_bytes() != before["dhcp"],
        f"exit={rc} committed={rep['committed']} staged: system {len(rep['staged']['system'] or [])}, "
        f"dhcp {len(rep['staged']['dhcp'])}; system byte-identical (not rewritten), dhcp changed",
    )


def c_names_and_control_chars_refused():
    """libuci does not check names a program hands to its API: an option called
    "bad option" is accepted, and a section can be renamed to "bad-name". Written to a
    config, the first is a line that no longer parses; staged and reverted, it is a
    delta line that libuci itself cannot read back, so revert()'s filter cannot drop it
    and it stays in the staging area. The applier checks every name against uci's own
    identifier rules, and every string field for a control character, before anything
    is touched. The control runs the same calls and lets the process end: nothing is
    saved, so nothing is written."""
    root = scratch()
    before = snapshot(root)
    control = (
        'let c = uci.cursor(getenv("CONWRT_UCI_CONFDIR"), getenv("CONWRT_UCI_SAVEDIR")); c.load("system"); '
        'let a = c.set("system", "system", "bad option", "x"); '
        'let b = (c.rename("system", c.add("system", "ntp"), "bad-name") != null); '
        'printf("%J\\n", { set_bad_option: a, rename_bad_name: b });'
    )
    _, ctl, _ = run_ucode(HERE / "apply.uc", control, (), ucode_env(root))
    set_ = {"op": "uci_set", "config": "system", "section": "system", "option": "hostname", "value": "x"}
    add = {"op": "uci_add", "config": "dhcp", "type": "host", "options": {"mac": "aa:bb:cc:00:00:02"}}

    def one(op: dict) -> dict:
        return {"ops": [op]}  # a plan of this one op

    plans = [
        (one(dict(set_, config="sys.tem")), "package name"),
        (one(dict(set_, section="@system[0]x")), "anonymous reference"),
        (one(dict(set_, option="bad option")), "uci name"),
        (one(dict(set_, option=".type")), "uci name"),
        (one(dict(set_, option="bad'option")), "uci name"),
        (one(dict(set_, option='bad"option')), "uci name"),
        (one(dict(add, name="bad-name")), "uci name"),
        (one(dict(add, type="nt p")), "section type"),
        (one(dict(add, options={"bad option": "x"})), "uci name"),
        (one(dict(set_, value="a\tb")), "control characters"),
        (one(dict(set_, value="a\x1bb")), "control characters"),
        (one(dict(set_, value="a\x7fb")), "control characters"),
        (one(dict(set_, value="a\x00b")), "control characters"),
        ({"id": "a\nb", "ops": []}, "control characters"),
        ({"on_dirty": "revert", "ops": []}, "revert-foreign"),
        (
            one(
                {
                    "op": "check",
                    "uci": {"config": "system", "section": "system", "option": "hostname", "equals": "x\ny"},
                }
            ),
            "control characters",
        ),
    ]
    runs = [apply({"id": f"invalid-{n}", **plan}, root) for n, (plan, _) in enumerate(plans)]
    codes = [rc for rc, _, _ in runs]
    wrong = [
        n for n, ((_, want), (_, rep, _)) in enumerate(zip(plans, runs, strict=True)) if want not in rep["errors"][0]
    ]
    untouched = snapshot(root) == before and no_residue(root)
    return (
        ctl == {"set_bad_option": True, "rename_bad_name": True}
        and codes == [1] * len(plans)
        and wrong == []
        and untouched,
        f"libuci itself accepts both: {ctl}; {len(plans)} plans refused, exit codes all 1: {codes == [1] * len(plans)}, "
        f"each error names its rule: {not wrong}{'' if not wrong else f' (plan {wrong})'}, "
        f"files byte-identical + no residue: {untouched}",
    )


CHECKS = [
    ("happy_path", c_happy_path),
    ("hostile_values", c_hostile_values),
    ("dirty_baseline_refused", c_dirty_baseline_refused),
    ("dirty_baseline_revert_foreign", c_dirty_baseline_revert_foreign),
    ("dry_run", c_dry_run),
    ("bad_target_never_commits", c_bad_target_never_commits),
    ("wrong_expectation_fails_loudly", c_wrong_expectation_fails_loudly),
    ("service_and_shell_failures", c_service_and_shell_failures),
    ("invalid_plan_refused_untouched", c_invalid_plan_refused_untouched),
    ("status_iface_fixtures", c_status_iface_fixtures),
    ("json_get_ab", c_json_get_ab),
    ("malformed_plan_is_a_report", c_malformed_plan_is_a_report),
    ("dry_run_keeps_debris", c_dry_run_keeps_debris),
    ("cli_flag_wins", c_cli_flag_wins),
    ("rerun_refused", c_rerun_refused),
    ("nothing_staged_is_not_committed", c_nothing_staged_is_not_committed),
    ("names_and_control_chars_refused", c_names_and_control_chars_refused),
]


def main() -> int:
    if not UCODE.exists():
        print(f"ucode not found at {UCODE} (set UCODE=...)", file=sys.stderr)
        return 2
    failed = 0
    for name, fn in CHECKS:
        try:
            ok, detail = fn()
        except Exception as exc:  # a crashed check is a failed check
            ok, detail = False, f"EXCEPTION {type(exc).__name__}: {exc}"
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {name:32s} {detail}")
        _cleanup()  # only the trees this process created; never a glob over $TMPDIR
    print(f"\n{len(CHECKS) - failed}/{len(CHECKS)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
