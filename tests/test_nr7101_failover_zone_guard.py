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
# /etc/config-shaped store: key='value'; `get` prints the unquoted value.
[ "${1:-}" = "-q" ] && { QUIET=1; shift; } || QUIET=0
cmd="${1:-}"; shift || true
raw() { sed -n "s/^$1='\(.*\)'$/\1/p" "$UCI_DB" | tail -1; }
put() {
  { grep -v "^$1=" "$UCI_DB" 2>/dev/null || true; } > "$UCI_DB.t"
  printf "%s='%s'\n" "$1" "$2" >> "$UCI_DB.t"
  mv "$UCI_DB.t" "$UCI_DB"
}
case "$cmd" in
  get)
    v="$(raw "$1")"
    [ -n "$v" ] || { [ "$QUIET" = 1 ] || echo "uci: Entry not found" >&2; exit 1; }
    printf '%s\n' "$v" ;;
  set)      k="${1%%=*}"; v="${1#*=}"; put "$k" "$v" ;;
  add_list) k="${1%%=*}"; v="${1#*=}"; old="$(raw "$k")"; put "$k" "${old:+$old }$v" ;;
  del_list)
    k="${1%%=*}"; v="${1#*=}"; old="$(raw "$k")"; new=""
    for x in $old; do [ "$x" = "$v" ] || new="$new $x"; done
    put "$k" "$(printf '%s' "$new" | sed 's/^ //')" ;;
  commit)   printf '%s\n' "$1" >> "$STUB/uci.commits" ;;
  show)     sed -n 'p' "$UCI_DB" ;;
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
# `nft list chain inet fw4 <chain>` renders the ring the guard greps. The
# applied device set lives in $STUB/live.devices (one per line); an empty file
# means the chain exists but forwards for nothing. A missing live file means
# the chain does not exist at all (fw4 not loaded).
chain="$5"
[ -f "$STUB/live.chains" ] || exit 1
grep -qx "$chain" "$STUB/live.chains" || exit 1
echo "chain inet fw4 $chain {"
while IFS= read -r d; do
  [ -n "$d" ] || continue
  echo "		oifname \"$d\" counter packets 0 bytes 0 accept"
done < "$STUB/live.devices"
echo "}"
"""

STUB_FW4 = r"""#!/bin/sh
printf '%s\n' "$*" >> "$STUB/fw4.calls"
# A reload that succeeds means the ruleset was rebuilt from the committed
# config: model that, because a guard that "reloads" without the world changing
# would make the verification untestable.
if [ "$FW4_RC" = 0 ] && [ "${FW4_LEAVE_STALE:-0}" != 1 ]; then
  : > "$STUB/live.devices"
  for leg in $(sed -n "s/^firewall\.1\.network='\(.*\)'$/\1/p" "$UCI_DB"); do
    [ -f "$STUB/dev.$leg" ] || continue
    cat "$STUB/dev.$leg" >> "$STUB/live.devices"
    printf '\n' >> "$STUB/live.devices"
  done
  : > "$STUB/live.chains"
  printf 'srcnat_wan\nforward_wan\n' > "$STUB/live.chains"
fi
exit "$FW4_RC"
"""


def _exec(path: pathlib.Path, body: str) -> None:
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _world(tmp_path: pathlib.Path, *, committed: str, live: str | None,
           fw4_rc: int = 0, fw4_leave_stale: bool = False):
    """Build the stub world.

    ``committed`` is the uci `firewall.1.network` list, ``live`` is the device
    list the running ruleset forwards for (None = no fw4 chains at all).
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

    if live is None:
        (stub / "live.chains").write_text("")
        (stub / "live.devices").write_text("")
    else:
        (stub / "live.devices").write_text(live + ("\n" if live else ""))
        (stub / "live.chains").write_text("srcnat_wan\nforward_wan\n")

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
