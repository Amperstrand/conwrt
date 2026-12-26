# ucode spike — prototypes and host harness

Companion code for [`docs/spike-ucode.md`](../../docs/spike-ucode.md) and the evidence
behind [ADR-0017](../../docs/adr/ADR-0017-ucode-on-device-layer.md). It answers one
question on a real interpreter: *can conwrt's on-device
work be "data in, JSON out, executed by one ucode program" instead of shell text that
the host rendered?*

| File | What it is |
|---|---|
| `apply.uc` | plan-as-data applier: JSON plan → names checked → libuci staging → clean-baseline gate → value readback before and after commit → a commit is a changed file → services as argv → one JSON report |
| `status.uc` | status-as-data: ubus replies and JSON files become values, not `grep`/`sed`/`awk` output |
| `run.py` | host harness: 17 checks against real libuci in a scratch tree, plus an A/B that runs conwrt's own `json_get()` verbatim |
| `fixtures/` | canned `ubus call network.interface.X status` replies and API documents |
| `EVIDENCE.txt` | the harness table from the run quoted in the findings doc |

## Run it

Needs a host `ucode` built with its native `uci` module (libuci). Run it on the pinned
interpreter — the one OpenWrt 25.12.7 ships, the minimum supported release. The toolchain
script builds it under `~/.cache/conwrt-ucode-toolchain` (`make ucode-gate` does the
same), and `pytest tests/test_ucode_spike.py` runs each check as a test.

```sh
eval "$(scripts/ucode-toolchain.sh build)"   # a fresh host: builds, then prints the environment
eval "$(scripts/ucode-toolchain.sh env)"     # a host that is built already: exports UCODE, LD_LIBRARY_PATH
python3 spikes/ucode/run.py
```

On a host where `/tmp` is quota-limited, `export TMPDIR=$HOME/.cache/tmp` (any directory
you can write) before any of this: the gate's scratch directory and the build tools'
intermediates follow `TMPDIR`.

Another host build works too (`UCODE=~/.local/bin/ucode LD_LIBRARY_PATH=~/.local/lib`);
the table is the same on a 2026-11 build, on the pinned one and on the one 25.12.0 to
25.12.6 ship (`EVIDENCE.txt`).

Exit status is non-zero if any check fails. Nothing touches a device, the network or
the host's `/etc/config`: the applier refuses to run unless the config directory given
in `CONWRT_UCI_CONFDIR` exists, and the harness always points it at a scratch tree.

To send a plan the way `conwrt apply` would, nothing is installed on the device — the
program is streamed through stdin, exactly like today's `sh -s`:

```sh
{ cat apply.uc; printf '\nexit(main_plan(%s, ["--dry-run"]));\n' "$(python3 -c 'import json,sys; print(json.dumps(open(sys.argv[1]).read()))' plan.json)"; } \
  | ssh root@<unit-ip> ucode -
```

The flags are in that last line, never on the command line. That is the one form that
works on every 25.12 interpreter: the one 25.12.7 ships does pass `ucode - --dry-run`
through to `ARGV`, but 25.12.0 to 25.12.6 parse each character as an interpreter option
(`--on-dirty=…` becomes `-o n-dirty=…`, a bytecode file in the cwd), so the program runs
without the flag and exits 0 — a requested dry run applies for real. Units below the
minimum are still on the bench.

## Plan shape

One plan is one transaction: every `uci_*` op stages and is verified, then commits;
`service`, `shell` and `check` ops run afterwards in plan order.

```json
{ "id": "example", "ops": [
  { "op": "uci_set",     "config": "system", "section": "@system[0]", "option": "hostname", "value": "r1" },
  { "op": "uci_add",     "config": "dhcp", "type": "host", "name": "printer", "options": { "mac": "aa:bb:cc:00:00:01" } },
  { "op": "uci_add_list", "config": "dhcp", "section": "printer", "option": "tags", "values": ["bench"] },
  { "op": "uci_delete",  "config": "system", "section": "ntp" },
  { "op": "service",     "service": "dnsmasq", "action": "restart" },
  { "op": "check",       "uci": { "config": "dhcp", "section": "lan", "option": "ignore", "equals": "1" } },
  { "op": "check",       "command": "test -x /etc/init.d/dnsmasq" },
  { "op": "shell",       "command": "echo escape hatch, reported and counted" } ] }
```

- `section` is a section name, or an anonymous section as `@type[index]`.
- Config, section, option and type names are held to uci's own identifier rules (letters,
  digits, underscore; a config or a type may also contain a hyphen), and no string field
  may contain a control character. libuci does not check: through its API an option
  called `bad option` is accepted — written, a line that no longer parses; staged and
  reverted, a delta line libuci itself cannot read back.
- A rerun is refused, never duplicated: an `uci_add` under a name that exists fails at
  stage time ("already exists — plans must converge"), and so does a list value that is
  already there. On hardware a rerun had written a second list entry and a second, empty
  section of the same name. An anonymous `uci_add` cannot converge: name sections.
- A config is listed under `committed` only if its file changed. A plan that is already
  true stages no delta and commits nothing (exit 0).

Exit codes: `0` ok · `1` invalid plan or usage, or a plan that is not JSON · `2` aborted,
nothing committed (all reverted) — also a rerun that would duplicate · `3` dirty baseline
refused · `4` committed (check `committed`: a multi-config plan can stop halfway, or a
commit left its file unchanged), a later step failed.

## The dirty-baseline flag: `--on-dirty=revert-foreign`

By default a config that carries staged changes is refused. The flag discards them
first, and its name says what that means: **every staged change of that config, whoever
staged it** — a service's working set, LuCI's unsaved edits. The mechanism is libuci's:
`uci_set_savedir()` *appends* the given directory to a delta search list that already
holds `/tmp/.uci`, and every load applies `<dir>/<config>` for each directory in the
list. So a cursor's save-dir argument isolates where changes are *written*, not which
staged changes a load *sees*; `changes(cfg)` reports all of them and `revert(cfg)`
discards all of them (found on hardware, 2026-12-25:
`docs/ucode/BENCH-BASELINE-2026-12-25.md`). The old spelling, `--on-dirty=revert`, is a
usage error. A dry run never discards anything.

## Not covered by this spike

- On a unit: `--on-dirty=revert-foreign` against a config with a real delta (it ran on
  scratch names only), and the checks the hardware run skipped (`hostile_values`,
  `wrong_expectation_fails_loudly`, `cli_flag_wins`, a non-JSON plan, 12 of the 16
  name/control plans, a rerun of an anonymous add). Everything else has run at the floor,
  on 25.12.7 — 22 runs, no deviation (`docs/ucode/BENCH-BASELINE-2026-12-25.md`,
  section 7), and the same matrix ran on 25.12.6 before the guards existed.
- The exit-4 branch "changes were staged but the file is byte-identical". No valid plan
  reaches it (tried 2026-12-26): libuci records no delta for a set to the value already
  in the file, and a plan that would stage a net-zero change - an option deleted and set
  back, or set to another value and back - fails its own readback first, exit 2. It is a
  safety net for the case a review found, names that libuci accepts through its API but
  never writes; the name checks stop those before anything is staged.
- Creating a config file that does not exist yet, making a rerun a no-op (it is refused
  today; upsert and set semantics for lists are U3), values other than strings and lists
  of strings, and a per-op timeout (the host enforces one).
- The live `ubus` half of `status.uc` (needs a ubus socket) and `uloop` daemons.
- Packages (apk/opkg), multi-transaction plans, and the deadman switch.
