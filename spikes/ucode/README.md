# ucode spike — prototypes and host harness

Companion code for [`docs/spike-ucode.md`](../../docs/spike-ucode.md) and the evidence
behind [ADR-0017](../../docs/adr/ADR-0017-ucode-on-device-layer.md). It answers one
question on a real interpreter: *can conwrt's on-device
work be "data in, JSON out, executed by one ucode program" instead of shell text that
the host rendered?*

| File | What it is |
|---|---|
| `apply.uc` | plan-as-data applier: JSON plan → libuci staging → clean-baseline gate → value readback before and after commit → services as argv → one JSON report |
| `status.uc` | status-as-data: ubus replies and JSON files become values, not `grep`/`sed`/`awk` output |
| `run.py` | host harness: 14 checks against real libuci in a scratch tree, plus an A/B that runs conwrt's own `json_get()` verbatim |
| `fixtures/` | canned `ubus call network.interface.X status` replies and API documents |
| `EVIDENCE.txt` | the harness table from the run quoted in the findings doc |

## Run it

Needs a host `ucode` built with its native `uci` module (libuci). Run it on the
interpreter OpenWrt 25.12 release images ship — the one the compile gate uses. The
toolchain script builds it under `~/.cache/conwrt-ucode-toolchain` on first use
(`make ucode-gate` does the same), and `pytest tests/test_ucode_spike.py` runs each
check as a test.

```sh
eval "$(scripts/ucode-toolchain.sh env)"   # exports UCODE, LD_LIBRARY_PATH, UCODE_MODULE_PATH
python3 spikes/ucode/run.py
```

Another host build works too (`UCODE=~/.local/bin/ucode LD_LIBRARY_PATH=~/.local/lib`);
the table is the same on a 2026-11 build and on the pinned one (`EVIDENCE.txt`).

Exit status is non-zero if any check fails. Nothing touches a device, the network or
the host's `/etc/config`: the applier refuses to run unless the config directory given
in `CONWRT_UCI_CONFDIR` exists, and the harness always points it at a scratch tree.

To send a plan the way `conwrt apply` would, nothing is installed on the device — the
program is streamed through stdin, exactly like today's `sh -s`:

```sh
{ cat apply.uc; printf '\nexit(main_plan(%s, ["--dry-run"]));\n' "$(python3 -c 'import json,sys; print(json.dumps(open(sys.argv[1]).read()))' plan.json)"; } \
  | ssh root@<unit-ip> ucode -
```

The flags are in that last line, not on the command line: the interpreter 25.12.6
ships parses a `--flag` after `-` as interpreter options, so it never reaches `ARGV`
there — and a requested `--dry-run` would apply for real.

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

Exit codes: `0` ok · `1` invalid plan or usage, or a plan that is not JSON · `2`
aborted, nothing committed · `3` dirty baseline refused · `4` committed (check
`committed`: a multi-config plan can stop halfway), a later step failed.

## Not covered by this spike

- What the applier does on a device, or in the OpenWrt VM harness. The first hardware
  run reached a unit but only as far as a syntax error (`throw`); with the fix in this
  tree that run is being repeated (`docs/ucode/BENCH-BASELINE-2026-12-25.md`). On the
  host the prototypes pass on the interpreter 25.12.6 ships and on a newer build alike.
- Creating a config file that does not exist yet, re-running a plan (`uci_add` of an
  existing name fails), list or numeric values, and a per-op timeout (the host enforces
  one).
- The live `ubus` half of `status.uc` (needs a ubus socket) and `uloop` daemons.
- Packages (apk/opkg), multi-transaction plans, and the deadman switch.
