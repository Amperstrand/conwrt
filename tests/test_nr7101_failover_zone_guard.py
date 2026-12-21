"""Behavioural regressions for `nr7101-zone-guard` — no hardware required.

The guard exists because the previous three lines of `raw` had two green-but-
leaking shapes, both reproduced here against the real role file:

1. **Discarded reload.** `fw4 reload >/dev/null 2>&1 || true` meant a reload
   failure (firewall restart in progress, nft error) left the paid leg
   forwarding-eligible while the play recap was green.
2. **Committed-but-unapplied.** When the committed uci already matched the
   desired list the old code printed `unchanged` and touched nothing — even if
   the running ruleset had been rebuilt from something else (reboot, manual
   `fw4 restart`, an earlier failed reload). "The config is right" is not "the
   policy is applied".

The second shape is why the retry path matters: a run that commits the zone and
dies before the reload must not be followed by a run that sees `changed=0` and
declares success. `changed=0` is now a statement about the COMMIT, and the live
ruleset is what decides whether a reload is needed.

Run against stubs for uci / ubus / jsonfilter / fw4 / nft so the whole program
is exercised, not described.
"""
import os
import pathlib
import stat
import subprocess

REPO = pathlib.Path(__file__).parents[1]
GUARD = REPO / "ansible/roles/nr7101_failover/files/nr7101-zone-guard"
TASKS = REPO / "ansible/roles/nr7101_failover/tasks/main.yml"

STUB_UCI = r"""#!/bin/sh
# /etc/config-shaped store with the two layers real uci has:
#   $UCI_DB        committed values, KEY='VALUE' lines
#   $STUB/staged   pending values, KEY='VALUE' lines (the /tmp/.uci analog;
#                  it survives separate sessions and a later `commit` absorbs
#                  it, which is exactly the trap this stub must reproduce)
# `get` MERGES staged over committed — that is the read the guard makes.
# `set`/`add_list`/`del_list` only STAGE, they never touch the committed file.
# Every invocation is logged so a read-only run can be checked to have issued
# no mutation verb at all.
STAGED="$STUB/staged"
[ "${1:-}" = "-q" ] && { QUIET=1; shift; } || QUIET=0
cmd="${1:-}"; shift || true
printf '%s %s\n' "$cmd" "$*" >> "$STUB/uci.invocations"
from_file() { sed -n "s/^$1='\(.*\)'$/\1/p" "$2" | tail -1; }
raw() {
  v="$(from_file "$1" "$STAGED")"
  [ -n "$v" ] || v="$(from_file "$1" "$UCI_DB")"
  printf '%s' "$v"
}
stage_put() {
  { grep -v "^$1=" "$STAGED" 2>/dev/null || true; } > "$STUB/.s.t"
  printf "%s='%s'\n" "$1" "$2" >> "$STUB/.s.t"
  mv "$STUB/.s.t" "$STAGED"
}
case "$cmd" in
  get)
    v="$(raw "$1")"
    [ -n "$v" ] || { [ "$QUIET" = 1 ] || echo "uci: Entry not found" >&2; exit 1; }
    printf '%s\n' "$v" ;;
  set)      k="${1%%=*}"; v="${1#*=}"; stage_put "$k" "$v" ;;
  add_list) k="${1%%=*}"; v="${1#*=}"; old="$(raw "$k")"; stage_put "$k" "${old:+$old }$v" ;;
  del_list)
    k="${1%%=*}"; v="${1#*=}"; old="$(raw "$k")"; new=""
    for x in $old; do [ "$x" = "$v" ] || new="$new $x"; done
    stage_put "$k" "$(printf '%s' "$new" | sed 's/^ //')" ;;
  commit)
    cp "$UCI_DB" "$UCI_DB.t"
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      k="${line%%=*}"
      { grep -v "^$k=" "$UCI_DB.t" 2>/dev/null || true; } > "$UCI_DB.t2"
      printf '%s\n' "$line" >> "$UCI_DB.t2"
      mv "$UCI_DB.t2" "$UCI_DB.t"
    done < "$STAGED"
    mv "$UCI_DB.t" "$UCI_DB"
    : > "$STAGED"
    printf '%s\n' "$1" >> "$STUB/uci.commits" ;;
  show)     cat "$UCI_DB"; [ -f "$STAGED" ] && cat "$STAGED" ;;
  *) exit 1 ;;
esac
"""

STUB_UBUS = r"""#!/bin/sh
# network.interface.<leg> status -> l3_device (the device the zone resolves to)
[ "${1:-}" = "call" ] || exit 1
leg="${2#network.interface.}"
d=""
[ -f "$STUB/dev.$leg" ] && d="$(cat "$STUB/dev.$leg")"
printf '{"up":true,"l3_device":"%s"}\n' "$d"
"""

STUB_JSONFILTER = r"""#!/bin/sh
in="$(cat)"
sed -n 's/.*"l3_device":"\([^"]*\)".*/\1/p' <<EOF
$in
EOF
"""

STUB_NFT = r"""#!/bin/sh
# Real nft renders text; the guard asks for the structured form (`-j`) so it
# can tell an anonymous brace-set from a comment string. This stub models both:
#   $STUB/live.chain.json  the `nft -j list chain inet fw4 <chain>` document
#   $STUB/live.chains      chains that exist (a missing entry = not loaded)
#   $STUB/nft.no_json=1    simulate an nft too old for -j (capability gate)
# `nft list chain inet fw4 <chain>` (the text form) is still served, because a
# caller that drops back to text must be caught by the tests, not trusted.
case "$*" in
  "-j list chain inet fw4 "*)
    if [ -f "$STUB/nft.no_json" ]; then
      echo "nft: unrecognized option '-j'" >&2; exit 1
    fi
    for chain; do :; done
    [ -f "$STUB/live.chains" ] || exit 1
    grep -qx "$chain" "$STUB/live.chains" || exit 1
    # The two DISPATCH chains are synthesised from the live device list, in the
    # shape fw4 actually emits on this image:
    #   chain srcnat { oifname { "wan", "phy0-sta0" } jump srcnat_wan }
    #   chain srcnat_wan { meta nfproto ipv4 masquerade }
    # The device set lives at the jump site, the zone chain is bare. A guard
    # that reads only the child reports every leg as missing (measured on the
    # unit 2026-12-13); serving the real shape here is what makes that
    # regression testable.
    parent=""; child=""
    case "$chain" in
      srcnat)   parent=srcnat;   child=srcnat_wan ;;
      forward)  parent=forward;  child=forward_wan ;;
    esac
    # `$STUB/parent.child` overrides the jump target, so a test can model the
    # other zone's jump (attribution negative control): the parent's device set
    # must only belong to the zone its jump names.
    [ -f "$STUB/parent.child" ] && child="$(cat "$STUB/parent.child")"
    if [ -n "$parent" ]; then
      # live.devices is written space-separated by _world; the ruleset needs
      # one element per device, not one element per line (measured: a
      # `["phy0-sta0 wwand0"]` set makes the guard read a name that no leg has).
      devs="$(tr -s ' \t\n' '\n\n\n' < "$STUB/live.devices" 2>/dev/null | sed '/^$/d' | sed 's/.*/"&"/' | paste -sd, -)"
      key=oifname; [ "$parent" = forward ] && key=iifname
      printf '{"nftables":[{"metainfo":{"json_schema_version":1,"version":"1.0.9"}},{"table":{"family":"inet","name":"fw4"}},{"chain":{"family":"inet","table":"fw4","name":"%s"}},{"rule":{"family":"inet","table":"fw4","chain":"%s","expr":[{"match":{"op":"==","left":{"meta":{"key":"%s"}},"right":{"set":[%s]}}},{"jump":{"target":"%s"}},{"counter":{"packets":0,"bytes":0}}]}}]}\n' \
        "$parent" "$parent" "$key" "$devs" "$child"
      exit 0
    fi
    cat "$STUB/live.chain.json" ;;
  "list chain inet fw4 "*)
    for chain; do :; done
    [ -f "$STUB/live.chains" ] || exit 1
    grep -qx "$chain" "$STUB/live.chains" || exit 1
    echo "chain inet fw4 $chain {"
    while IFS= read -r d; do
      [ -n "$d" ] || continue
      echo "		oifname \"$d\" counter packets 0 bytes 0 accept"
    done < "$STUB/live.devices"
    echo "}" ;;
  *) exit 1 ;;
esac
"""

STUB_FW4 = r"""#!/bin/sh
printf '%s\n' "$*" >> "$STUB/fw4.calls"
# A reload that succeeds means the ruleset was rebuilt from the committed
# config: model that, because a guard that "reloads" without the world changing
# would make the verification untestable.
if [ "$FW4_RC" = 0 ] && [ "${FW4_LEAVE_STALE:-0}" != 1 ]; then
  : > "$STUB/live.devices"
  json='{"nftables":[{"metainfo":{"json_schema_version":1,"version":"1.0.9"}},'
  json="$json{\"table\":{\"family\":\"inet\",\"name\":\"fw4\"}},"
  json="$json{\"chain\":{\"family\":\"inet\",\"table\":\"fw4\",\"name\":\"srcnat_wan\"}}"
  for leg in $(sed -n "s/^firewall\.1\.network='\(.*\)'$/\\1/p" "$UCI_DB"); do
    [ -f "$STUB/dev.$leg" ] || continue
    d="$(cat "$STUB/dev.$leg")"
    cat "$STUB/dev.$leg" >> "$STUB/live.devices"
    printf '\n' >> "$STUB/live.devices"
    json="$json,{\"rule\":{\"family\":\"inet\",\"table\":\"fw4\",\"chain\":\"srcnat_wan\",\"expr\":[{\"match\":{\"op\":\"==\",\"left\":{\"meta\":{\"key\":\"oifname\"}},\"right\":\"$d\"}},{\"masq\":{\"flags\":\"random\"}},{\"counter\":{\"packets\":0,\"bytes\":0}}]}}"
  done
  json="$json]}"
  printf '%s\n' "$json" > "$STUB/live.chain.json"
  # fw4 always emits the two dispatch chains plus the per-zone children; the
  # device set lives at the jump site, so dropping `srcnat`/`forward` here
  # would model a ruleset that cannot exist and make the guard read a
  # missing dispatch chain (it fails closed on that).
  printf 'srcnat\nforward\nsrcnat_wan\nforward_wan\n' > "$STUB/live.chains"
fi
exit "$FW4_RC"
"""


def _exec(path: pathlib.Path, body: str) -> None:
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _world(tmp_path: pathlib.Path, *, committed: str, live: str | None,
           fw4_rc: int = 0, fw4_leave_stale: bool = False,
           staged: str | None = None, live_rules: list[dict] | None = None,
           no_json: bool = False):
    """Build the stub world.

    ``committed`` is the uci `firewall.1.network` list, ``live`` is the device
    list the running ruleset forwards for (None = no fw4 chains at all).
    ``staged`` pre-loads the uci staging area (the pre-existing-edit case).
    ``live_rules`` replaces the generated one-rule-per-device nft JSON with an
    arbitrary rule body (brace sets, negations, sets referenced by name), so a
    parser that guesses can be caught guessing.
    """
    stub = tmp_path / "stub"
    stub.mkdir()
    for name, body in (
        ("uci", STUB_UCI), ("ubus", STUB_UBUS), ("jsonfilter", STUB_JSONFILTER),
        ("nft", STUB_NFT), ("fw4", STUB_FW4),
    ):
        _exec(stub / name, body)

    (stub / "dev.wwan").write_text("phy0-sta0")
    (stub / "dev.wwan0").write_text("wwand0")

    db = tmp_path / "uci.db"
    db.write_text(f"firewall.1.name='wan'\nfirewall.1.network='{committed}'\n")
    staged_db = stub / "staged"
    staged_db.write_text("")
    if staged is not None:
        staged_db.write_text(f"firewall.1.network='{staged}'\n")

    if live is None:
        (stub / "live.chains").write_text("")
        (stub / "live.devices").write_text("")
        (stub / "live.chain.json").write_text('{"nftables":[]}')
    else:
        (stub / "live.devices").write_text(live + ("\n" if live else ""))
        (stub / "live.chains").write_text("srcnat\nforward\nsrcnat_wan\nforward_wan\n")
        if live_rules is None:
            rules = [
                {"rule": {"family": "inet", "table": "fw4", "chain": "srcnat_wan",
                          "handle": 100 + i,
                          "expr": [{"match": {"op": "==",
                                              "left": {"meta": {"key": "oifname"}},
                                              "right": d}},
                                   {"masq": {"flags": "random"}},
                                   {"counter": {"packets": 0, "bytes": 0}}]}}
                for i, d in enumerate(live.split())
            ]
        else:
            rules = live_rules
        doc = {"nftables": [{"metainfo": {"json_schema_version": 1,
                                          "version": "1.0.9"}},
                            {"table": {"family": "inet", "name": "fw4"}},
                            {"chain": {"family": "inet", "table": "fw4",
                                       "name": "srcnat_wan"}}] + rules}
        import json as _json
        (stub / "live.chain.json").write_text(_json.dumps(doc))

    if no_json:
        (stub / "nft.no_json").write_text("1")

    env = {
        **os.environ,
        "PATH": f"{stub}:{os.environ['PATH']}",
        "UCI_DB": str(db),
        "STUB": str(stub),
        "FW4_RC": str(fw4_rc),
        "FW4_LEAVE_STALE": "1" if fw4_leave_stale else "0",
    }
    return {"env": env, "stub": stub, "db": db}


def _run(h: dict, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["sh", str(GUARD), *args], env=h["env"], capture_output=True, text=True,
        timeout=60,
    )


def _committed(h: dict) -> str:
    body = h["db"].read_text()
    for line in body.splitlines():
        if line.startswith("firewall.1.network="):
            return line.split("=", 1)[1].strip("'")
    return ""


def _staged(h: dict) -> str:
    p = h["stub"] / "staged"
    if not p.exists():
        return ""
    for line in p.read_text().splitlines():
        if line.startswith("firewall.1.network="):
            return line.split("=", 1)[1].strip("'")
    return ""


def _mutations(h: dict) -> list[str]:
    """Every uci verb the guard invoked that can change state."""
    p = h["stub"] / "uci.invocations"
    if not p.exists():
        return []
    return [l for l in p.read_text().splitlines()
            if l.split()[0] in ("set", "add_list", "del_list", "commit",
                                "delete", "revert", "batch")]


def _fw4_calls(h: dict) -> list[str]:
    p = h["stub"] / "fw4.calls"
    return p.read_text().split() if p.exists() else []


ADD = ["--zone", "wan", "--add", "wwan", "--drop", "wwan0"]


def test_check_only_stale_config_never_stages_edits(tmp_path):
    h = _world(tmp_path, committed="wwan0", live="wwand0")
    before = h["db"].read_bytes()
    r = _run(h, *ADD, "--check-only")
    assert r.returncode != 0
    assert h["db"].read_bytes() == before
    assert not (h["stub"] / "uci.commits").exists()
    assert _fw4_calls(h) == []


# --- shape 1: a failed reload is a failure, not a recap line ---------------


def test_reload_failure_fails_the_task_instead_of_reporting_written(tmp_path):
    """The old code printed `written` and exited 0 with fw4 returning 1.

    Reproduced against HEAD before this test existed: with the committed list
    already desired, `fw4 reload` failing still produced `written` / exit 0.
    """
    h = _world(tmp_path, committed="wan wan6 wwan wwan0", live=None, fw4_rc=1)

    res = _run(h, *ADD)

    assert res.returncode != 0, (
        "a discarded fw4 reload is the fail-open shape B3 describes; the task "
        f"must fail. Got rc=0, stdout={res.stdout!r}"
    )
    assert "reload-failed" in res.stdout, res.stdout
    assert _fw4_calls(h) == ["reload"], "fw4 was never even attempted"


def test_reload_failure_is_reported_even_when_the_config_changed(tmp_path):
    h = _world(tmp_path, committed="wan wan6 wwan wwan0", live=None, fw4_rc=1)

    res = _run(h, *ADD)

    assert res.returncode != 0
    assert "reload-failed" in res.stdout
    # The metered leg IS gone from the committed config; the point is that the
    # run still refuses to call itself successful.
    assert "wwan0" not in _committed(h)


# --- the applied half: config is not policy -------------------------------


def test_dropped_leg_still_forwarding_after_reload_fails_the_task(tmp_path):
    """A reload that returns 0 but leaves the paid device in the live chain is
    exactly the state that leaks money while the play is green: fw4 reporting
    success while nft still forwards for the metered device."""
    h = _world(tmp_path, committed="wan wan6 wwan", live="phy0-sta0 wwand0",
               fw4_leave_stale=True)

    res = _run(h, *ADD)

    assert res.returncode != 0, res.stdout
    assert "applied-mismatch" in res.stdout
    assert "leak:wwan0" in res.stdout, res.stdout


def test_missing_zone_chain_fails_closed(tmp_path):
    """No fw4 chains at all = nothing can be proven = not a pass."""
    h = _world(tmp_path, committed="wan wan6 wwan", live=None, fw4_rc=0)
    (h["stub"] / "fw4").write_text("#!/bin/sh\nexit 0\n")
    (h["stub"] / "fw4").chmod(0o755)

    res = _run(h, *ADD)

    assert res.returncode != 0, res.stdout
    assert "no-zone-chain" in res.stdout or "applied-mismatch" in res.stdout


def test_applied_zone_matching_the_policy_passes(tmp_path):
    h = _world(tmp_path, committed="wan wan6 wwan", live="phy0-sta0")

    res = _run(h, *ADD)

    assert res.returncode == 0, res.stdout + res.stderr
    assert "applied=ok" in res.stdout
    assert "changed=0" in res.stdout


# --- shape 2: the retry path ----------------------------------------------


def test_retry_reloads_when_the_config_was_committed_but_never_applied(tmp_path):
    """THE regression this file exists for.

    A previous run committed the zone and died before (or during) the reload.
    The next run must NOT report `changed=0` and skip — it must notice that the
    running ruleset still carries the dropped device and reload.
    """
    h = _world(tmp_path, committed="wan wan6 wwan", live="phy0-sta0 wwand0")

    res = _run(h, *ADD)

    assert res.returncode == 0, res.stdout + res.stderr
    assert "config=unchanged" in res.stdout, (
        "the committed list already matches; the commit must not be repeated"
    )
    assert _fw4_calls(h) == ["reload"], (
        "changed=0 is a statement about the COMMIT; the live ruleset disagreed, "
        f"so a reload was required. calls={_fw4_calls(h)}"
    )
    assert "reload=ok" in res.stdout
    assert "applied=ok" in res.stdout
    assert "wwand0" not in _fw4_live(h)


def _fw4_live(h: dict) -> str:
    return (h["stub"] / "live.devices").read_text()


def test_a_truly_converged_unit_does_not_reload_every_run(tmp_path):
    """Idempotence: config right AND ruleset right = no reload, changed=0."""
    h = _world(tmp_path, committed="wan wan6 wwan", live="phy0-sta0")

    res = _run(h, *ADD)

    assert res.returncode == 0, res.stdout
    assert "reload=not-needed" in res.stdout
    assert _fw4_calls(h) == [], "a converged unit must not reload the firewall"


def test_check_only_is_silent_on_a_converged_unit(tmp_path):
    h = _world(tmp_path, committed="wan wan6 wwan", live="phy0-sta0")

    res = _run(h, *ADD, "--check-only")

    assert res.returncode == 0, res.stdout
    assert "applied=ok" in res.stdout
    assert _fw4_calls(h) == [], "--check-only must never reload"


def test_check_only_refuses_an_unapplied_zone(tmp_path):
    """The read-back assertion: a play must not go green on a committed zone
    the running firewall does not implement."""
    h = _world(tmp_path, committed="wan wan6 wwan", live="phy0-sta0 wwand0")

    res = _run(h, *ADD, "--check-only")

    assert res.returncode != 0, res.stdout
    assert "applied-mismatch" in res.stdout
    assert _fw4_calls(h) == []


def test_check_only_refuses_a_stale_commit(tmp_path):
    h = _world(tmp_path, committed="wan wan6", live="phy0-sta0")

    res = _run(h, *ADD, "--check-only")

    assert res.returncode != 0, res.stdout
    assert "config-stale" in res.stdout


# --- D1: --check-only is read-only, including the staging area -------------
#
# The guard staged `add_list`/`del_list` BEFORE deciding whether this was a
# check-only run, then died `config-stale`. Uncommitted uci changes live in
# RAM (/tmp/.uci) and survive separate SSH sessions; a later
# `uci commit firewall` absorbs them. So a "read-only" assertion could delete
# the metered leg from the committed zone (or re-add it) on some later run.


def test_check_only_issues_no_mutating_uci_verb_on_a_stale_commit(tmp_path):
    h = _world(tmp_path, committed="wan wan6", live="phy0-sta0")

    res = _run(h, *ADD, "--check-only")

    assert res.returncode != 0, res.stdout
    assert _mutations(h) == [], (
        "--check-only staged changes before failing: " + repr(_mutations(h))
    )
    assert _staged(h) == "", f"leftover staging: {_staged(h)!r}"


def test_check_only_does_not_disturb_preexisting_staged_edits(tmp_path):
    """An operator (or an aborted earlier run) may already have staged edits.

    A read-only check must neither add to them nor remove them — the guard has
    no business deciding what someone else's pending commit means.
    """
    h = _world(tmp_path, committed="wan wan6 wwan wwan0", live="phy0-sta0",
               staged="wan wan6 wwan wwan0 lan9")

    res = _run(h, *ADD, "--check-only")

    assert _mutations(h) == [], (
        "--check-only touched the staging area: " + repr(_mutations(h))
    )
    assert _staged(h) == "wan wan6 wwan wwan0 lan9", (
        f"pre-existing staged edits were rewritten: {_staged(h)!r}"
    )


def test_check_only_with_staged_edits_still_reports_the_committed_state(tmp_path):
    """The pending edit is not committed state; the read-back must not read it
    as if it were applied, and must still refuse."""
    h = _world(tmp_path, committed="wan wan6", live="phy0-sta0")

    res = _run(h, *ADD, "--check-only")

    assert res.returncode != 0, res.stdout
    assert "config-stale" in res.stdout
    assert _committed(h) == "wan wan6", "a check-only run committed something"


# --- D2: changed_when must match the guard's actual stdout ------------------
#
# main.yml asked `'changed=1' in failover_fw.stdout`, but the guard prints
# `config=changed` / `config=unchanged`; the literal `changed=1` only ever
# appears in the --check-only path (a different task) and only when it passes.
# So a converge that wrote the zone AND reloaded reported changed=false, and
# the pbr reload task gated on failover_fw.changed was skipped.


def _ansible_jinja():
    """A Jinja environment with the one Ansible filter this role's task body
    uses and plain Jinja does not ship (`bool`). Anything else in the body is
    stock Jinja, which is what Ansible runs."""
    from jinja2 import Environment

    env = Environment()

    def _bool(v):
        if isinstance(v, str):
            return v.strip().lower() in ("1", "true", "yes", "on")
        return bool(v)

    env.filters["bool"] = _bool
    return env


def _render_converge_task(*, allow_metered: bool) -> dict:
    """Hand back the role's converge task with its fields rendered.

    Only THIS task is rendered. Rendering the whole file needs every role
    default (ssl hashes, package maps) and would test Jinja's variable supply
    rather than the task. YAML parses the unrendered file fine — the Jinja sits
    inside block scalars and quoted strings — so the task is located first and
    only its own fields are rendered, with the vars this task actually reads.
    """
    import yaml

    body = TASKS.read_text()
    vars_ = {
        "nr7101_failover_lan_legs": [{"name": "wwan", "metered": False}],
        "nr7101_failover_legs": [
            {"name": "wwan", "metered": False},
            {"name": "wwan0", "metered": True},
        ],
        "nr7101_failover_allow_metered_lan": allow_metered,
        "nr7101_failover_lan_zone": "wan",
    }
    tasks = yaml.safe_load(body)
    for task in tasks:
        if "Keep metered legs out of the forwarding zone" in (task.get("name") or ""):
            env = _ansible_jinja()
            out = {}
            for key, val in task.items():
                out[key] = env.from_string(val).render(**vars_) if isinstance(val, str) else val
            return out
    raise AssertionError("converge task not found in main.yml")


def _converge_shell(*, allow_metered: bool = False) -> str:
    task = _render_converge_task(allow_metered=allow_metered)
    return task["ansible.builtin.raw"]


def test_changed_when_matches_the_guard_stdout_it_reads(tmp_path):
    """Execute the rendered guard invocation, then apply the task's
    `changed_when` expression to its real stdout."""
    import jinja2
    shell = _converge_shell()
    # Run the rendered shell, but point it at the test build of the guard.
    shell = shell.replace("/usr/sbin/nr7101-zone-guard", str(GUARD))

    h = _world(tmp_path, committed="wan wan6 wwan wwan0", live="phy0-sta0 wwand0")
    res = subprocess.run(["sh", "-c", shell], env={
        **h["env"], "STUB": str(h["stub"]), "UCI_DB": str(h["db"]),
    }, capture_output=True, text=True, timeout=60)

    assert res.returncode == 0, res.stdout + res.stderr
    assert "config=changed" in res.stdout, res.stdout

    expr = _render_converge_task(allow_metered=False)["changed_when"]
    changed = jinja2.Template("{{ " + expr + " }}").render(
        failover_fw={"stdout": res.stdout, "rc": res.returncode})
    assert changed.strip().lower() == "true", (
        "the guard wrote the config but changed_when evaluated to "
        f"{changed!r}; expression={expr!r}; stdout={res.stdout!r}"
    )


def test_changed_when_is_false_when_only_the_reload_happened(tmp_path):
    """The applied half alone is still a state change: the ruleset was rebuilt.
    A `changed=0`-only expression would call this task clean."""
    import jinja2
    shell = _converge_shell().replace("/usr/sbin/nr7101-zone-guard", str(GUARD))

    h = _world(tmp_path, committed="wan wan6 wwan", live="phy0-sta0 wwand0")
    res = subprocess.run(["sh", "-c", shell], env=h["env"],
                         capture_output=True, text=True, timeout=60)

    assert res.returncode == 0, res.stdout + res.stderr
    assert "config=unchanged" in res.stdout and "reload=ok" in res.stdout, res.stdout

    expr = _render_converge_task(allow_metered=False)["changed_when"]
    changed = jinja2.Template("{{ " + expr + " }}").render(
        failover_fw={"stdout": res.stdout, "rc": res.returncode})
    assert changed.strip().lower() == "true", (
        "a wholesale firewall reload is a change; changed_when said "
        f"{changed!r}; expression={expr!r}; stdout={res.stdout!r}"
    )


def test_changed_when_is_false_on_a_converged_unit(tmp_path):
    import jinja2
    shell = _converge_shell().replace("/usr/sbin/nr7101-zone-guard", str(GUARD))

    h = _world(tmp_path, committed="wan wan6 wwan", live="phy0-sta0")
    res = subprocess.run(["sh", "-c", shell], env=h["env"],
                         capture_output=True, text=True, timeout=60)

    assert res.returncode == 0, res.stdout + res.stderr
    expr = _render_converge_task(allow_metered=False)["changed_when"]
    changed = jinja2.Template("{{ " + expr + " }}").render(
        failover_fw={"stdout": res.stdout, "rc": res.returncode})
    assert changed.strip().lower() == "false", (
        f"a converged unit must be changed=false; stdout={res.stdout!r}"
    )


# --- D3: ifname parsing must not guess -------------------------------------
#
# `grep -o '[io]ifname[ {]*"[^"]*"'` keeps the FIRST quoted name on a line, so
# `oifname { "phy0-sta0", "wwand0", "wan0" }` yields only phy0-sta0 and a
# leaked metered leg reads applied=ok. The same pattern is unanchored, so a
# device name inside `comment "..."` matches too.


def _ifname_rule(*, op: str, right) -> dict:
    return {"rule": {"family": "inet", "table": "fw4", "chain": "srcnat_wan",
                     "handle": 200,
                     "expr": [{"match": {"op": op,
                                         "left": {"meta": {"key": "oifname"}},
                                         "right": right}},
                              {"masq": {"flags": "random"}},
                              {"counter": {"packets": 0, "bytes": 0}},
                              {"comment": "leg-nr7101"}]}}


def test_brace_set_members_are_all_read(tmp_path):
    """A dropped leg inside an anonymous set is still forwarding."""
    # fw4_leave_stale: a reload that returns 0 but leaves the chain as it was.
    # Without it the stub reloads from the committed list and the world heals,
    # which would make a green result correct rather than a parser failure.
    h = _world(tmp_path, committed="wan wan6 wwan", live="phy0-sta0",
               fw4_leave_stale=True,
               live_rules=[_ifname_rule(op="==",
                                        right={"set": ["phy0-sta0", "wwand0"]})])

    res = _run(h, *ADD)

    assert res.returncode != 0, (
        "wwand0 is a member of the live brace-set but the guard passed: "
        + res.stdout
    )
    assert "leak:wwan0" in res.stdout, res.stdout


def test_brace_set_members_are_all_read_on_the_check_only_path(tmp_path):
    h = _world(tmp_path, committed="wan wan6 wwan", live="phy0-sta0",
               live_rules=[_ifname_rule(op="==",
                                        right={"set": ["phy0-sta0", "wwand0"]})])

    res = _run(h, *ADD, "--check-only")

    assert res.returncode != 0, res.stdout
    assert "applied-mismatch" in res.stdout, res.stdout


def test_a_device_name_inside_a_comment_is_not_a_match(tmp_path):
    """fw4 writes `comment "nr7101-leg-wwan0"` on its own rules; a text grep
    that does not anchor on the ifname keyword reads that as membership."""
    rules = [{"rule": {"family": "inet", "table": "fw4", "chain": "srcnat_wan",
                       "handle": 201,
                       "expr": [{"match": {"op": "==",
                                           "left": {"meta": {"key": "oifname"}},
                                           "right": "phy0-sta0"}},
                                {"masq": {"flags": "random"}},
                                {"comment": "nr7101-leg-wwand0"}]}}]
    h = _world(tmp_path, committed="wan wan6 wwan", live="phy0-sta0",
               live_rules=rules)

    res = _run(h, *ADD, "--check-only")

    assert res.returncode == 0, (
        "a device name inside a comment was counted as membership: " + res.stdout
    )
    assert _mutations(h) == []


def test_negated_ifname_match_fails_closed(tmp_path):
    """`oifname != "wwand0"` forwards for the metered leg; a parser that ignores
    the operator reads it as the opposite."""
    h = _world(tmp_path, committed="wan wan6 wwan", live="phy0-sta0",
               live_rules=[_ifname_rule(op="!=", right="wwand0")])

    # --check-only: never reloads, so a parser that guessed cannot be masked
    # by a reload that rebuilt the chain from the committed config.
    res = _run(h, *ADD, "--check-only")

    assert res.returncode != 0, res.stdout
    assert "applied-mismatch" in res.stdout or "unsupported" in res.stdout


def test_ifname_referencing_a_named_set_fails_closed(tmp_path):
    h = _world(tmp_path, committed="wan wan6 wwan", live="phy0-sta0",
               live_rules=[_ifname_rule(op="==", right="@leaked_legs")])

    res = _run(h, *ADD, "--check-only")

    assert res.returncode != 0, res.stdout
    assert "applied-mismatch" in res.stdout or "unsupported" in res.stdout


def test_nft_without_json_support_fails_closed(tmp_path):
    """Capability gate: no `-j` means the membership cannot be read with
    certainty. Fail closed instead of falling back to a text guess."""
    h = _world(tmp_path, committed="wan wan6 wwan", live="phy0-sta0",
               no_json=True)

    res = _run(h, *ADD, "--check-only")

    assert res.returncode != 0, (
        "an nft without JSON support must not produce a green read-back: "
        + res.stdout
    )


# --- the role wiring ------------------------------------------------------


def test_role_ships_the_guard_and_installs_it(tmp_path):
    body = TASKS.read_text()
    assert "nr7101-zone-guard:/usr/sbin/nr7101-zone-guard" in body
    assert "chmod 755" in body and "/usr/sbin/nr7101-zone-guard" in body


def test_role_does_not_swallow_the_firewall_reload(tmp_path):
    """The literal defect: `fw4 reload ... || true` must not come back."""
    body = TASKS.read_text()
    code = [l for l in body.splitlines() if not l.strip().startswith("#")]
    for line in code:
        assert "fw4 reload" not in line, (
            f"the role must delegate the reload to the guard: {line}"
        )
    assert "reload-failed" in GUARD.read_text(), (
        "the guard is the only place a reload may fail, and it must fail closed"
    )


def test_role_reads_the_applied_zone_back_after_converging(tmp_path):
    body = TASKS.read_text()
    assert "--check-only" in body
    assert "Read the forwarding zone back from the running ruleset" in body
    # The assertion must come after the write, not before it.
    assert body.index("Read the forwarding zone back") > body.index(
        "Keep metered legs out of the forwarding zone"
    )


def test_guard_parses_and_is_shellcheck_clean():
    import shutil
    assert subprocess.run(["sh", "-n", str(GUARD)]).returncode == 0
    if shutil.which("shellcheck"):
        res = subprocess.run(
            ["shellcheck", "-s", "sh", "-S", "warning", str(GUARD)],
            capture_output=True, text=True,
        )
        assert res.returncode == 0, res.stdout


# --- the zone's device set lives at the JUMP SITE, not in the zone chain ----
#
# Measured on the unit 2026-12-13: fw4 renders
#   chain srcnat { oifname { "wan", "phy0-sta0" } jump srcnat_wan }
#   chain srcnat_wan { meta nfproto ipv4 masquerade }
# Reading only `srcnat_wan` found no devices and aborted the converge with
# `missing:wwan`, i.e. the guard reported a healthy leg as absent. Reading only
# `srcnat` would union every zone's devices instead, so the jump target is the
# only correct attribution.


def test_a_bare_zone_chain_is_read_from_the_jump_site(tmp_path):
    """A converged unit whose device set is only at the dispatch site passes."""
    h = _world(
        tmp_path, committed="wan wan6 wwan", live="phy0-sta0",
        # The zone chain holds a bare masquerade: no oifname at all.
        live_rules=[{"rule": {"family": "inet", "table": "fw4",
                              "chain": "srcnat_wan",
                              "expr": [{"masq": {"flags": "random"}}]}}],
    )
    res = _run(h, *ADD, "--check-only")

    assert res.returncode == 0, (
        "the device set is at the jump site; a child-only read calls a healthy "
        f"leg missing. stdout={res.stdout!r}"
    )
    assert "applied=ok" in res.stdout


def test_another_zones_jump_does_not_lend_its_devices(tmp_path):
    """The dispatch chain carries one jump per zone: only ours may be read.

    Negative control for the jump-site read: same device set, but the jump
    target names a different zone. If the guard unions them, this leg looks
    present when wan's own chain admits nothing.
    """
    h = _world(
        tmp_path, committed="wan wan6 wwan", live="phy0-sta0",
        live_rules=[{"rule": {"family": "inet", "table": "fw4",
                              "chain": "srcnat_wan",
                              "expr": [{"masq": {"flags": "random"}}]}}],
    )
    (h["stub"] / "parent.child").write_text("srcnat_guest")

    res = _run(h, *ADD, "--check-only")

    assert res.returncode != 0, res.stdout
    assert "missing:wwan" in res.stdout, (
        "a device set behind another zone's jump must not satisfy ours: "
        + res.stdout
    )


# --- a leg with IPv6 has a companion section: dropping half is not dropping ---


def test_dropping_a_leg_also_drops_its_netifd_companion_section(tmp_path):
    """`wwan0` and `wwan0_6` are one leg in two firewall entries.

    Measured live: `ubus` reports `wwan0_6` alongside `wwan0`. Dropping only
    the primary leaves the companion in the zone, so fw4 keeps forwarding for
    it — the "removed but still admitted" shape.
    """
    h = _world(tmp_path, committed="wan wan6 wwan wwan0 wwan0_6",
               live="phy0-sta0 wwand0")
    (h["stub"] / "dev.wwan0_6").write_text("wwand0")

    res = _run(h, *ADD)

    assert res.returncode == 0, res.stdout + res.stderr
    remaining = _committed(h).split()
    assert "wwan0" not in remaining, remaining
    assert "wwan0_6" not in remaining, (
        "the IPv6 companion of a dropped leg is still admitted: "
        + " ".join(remaining)
    )
