# Spike: ucode for conwrt — what OpenWrt does with it, and what conwrt should do

Date: 2026-12-25 · Lane: `ucode-spike/feat` · ADR: [ADR-0017](adr/ADR-0017-ucode-on-device-layer.md)
Roadmap: [roadmap/ucode-roadmap.md](roadmap/ucode-roadmap.md)
Scope: host-only, OpenWrt 25.x only. Nothing was flashed, no device, VM or bench port
was touched.

conwrt focuses on 25.x (owner, 2026-12-25), so 25.12 is the only floor here. The 24.10
column in §1–§2 is upstream evidence, not a conwrt target.

Owner ask: *"OpenWrt is using more and more ucode. Spike it for conwrt and see what
parts of conwrt should be ucode instead of custom stuff. Analyse best practices and
give advice."*

## Advice in short

1. **Adopt ucode as conwrt's on-device execution layer — for plans and probes — and
   nowhere else.** The host keeps planning in Rust/Python; the device gets *data in,
   JSON out, one interpreter* instead of shell text the host rendered.
2. **Start with the read-only half** (verification, probes, status reads). It is where
   conwrt hand-rolls the most and where a mistake cannot break a unit.
3. **Then make "plan as data" a rendering of `conwrt apply`**, behind the existing
   deadman, with the shell renderer kept one release as the rollback.
4. **Stop writing new ash daemons.** Where upstream already ships the daemon, use it
   (mwan3 per ADR-0016, wwand per ADR-0014); where conwrt must own one, write it in
   ucode with host-side mock tests, the way firewall4 does.
5. **Keep Rust for anything that verifies, decrypts, or must also build for an MCU**
   (`conwrt-agent`, `conwrt-provision-agent`). ucode is not a fit for the trust layer.
6. **First-boot stays shell**: OpenWrt sources every `/etc/uci-defaults/*` file as a
   shell script (verified for 24.10 and main, which brackets 25.12). A ucode first-boot
   step can only be a shim.
7. **Write against the 25.12 floor**: `netifd` puts `ucode` and its `fs`, `ubus`, `uci`
   and `uloop` modules in every image; anything else is a declared package dependency.
   Pin CI to the interpreter of the **minimum supported release** — 25.12.7, so
   `2026-07-09` (`b885dd0f`), by the owner's ruling of 2026-12-25 — which is older than
   the host build this spike ran on. (This advice first named that commit as "the 25.12
   snapshot", then `2026-01-16` as "what releases ship"; see §8.3 for how it moved.)

## What was measured

- Two read-only surveys of conwrt at `aec9d625`: what actually reaches a router
  through every apply path, what the on-device Rust agents and ADRs say, and the
  on-router shell inventory. The counts quoted below (314 `ShellCommand` ops against
  102 `UciSet`, ~10,600 lines of on-router shell, 14 JSON-as-text sites) come from those
  sessions: the line references are in the tree, the transcripts are not.
- Upstream sources, read at `openwrt-24.10`, `openwrt-25.12` and `main`: the `.uc`
  file census of the core tree, the `ucode`, `netifd`, `firewall4`, `wifi-scripts`,
  `cli` and `provision` Makefiles, firewall4 (`sbin/fw4`, `main.uc`, `fw4.uc`,
  `mocklib.uc`), netifd's `main.uc` and proto loaders, and `package/utils/cli`'s module
  API.
- Two prototypes in [`spikes/ucode/`](../spikes/ucode/README.md), run on the build host
  against real libuci in a scratch tree (17 checks, all passing on the pinned 25.12.7
  interpreter, on the 25.12.6 one and on a 2026-11 host build — §4).

## 1. OpenWrt is moving its core logic to ucode — the evidence

| | 24.10 | 25.12 | main |
|---|---|---|---|
| `.uc` files in the core tree | 8 | 39 | 44 |
| where | wifi-scripts, hostapd glue, packet-steering | + netifd `main.uc`/`utils.uc`, the wifi rework, umdns, unetd/unetmsg, `cli`, `provision` | + netifd proto handlers (`proto-ucode.uc`), `wireguard.uc` |

- `netifd` on 25.12 **depends on** `+ucode +ucode-mod-fs +ucode-mod-ubus
  +ucode-mod-uloop +ucode-mod-uci`, so they are in every 25.12 image.
- firewall4 has been ucode since it replaced fw3 (22.03) and is the reference program.
- New in 2025, both by the ucode author: `cli` (an interactive CLI whose modules are
  ucode files with typed arguments, reading state through ubus) and `provision` (a ucode
  library that keeps a JSON provisioning document in a UBI volume). Neither is a default
  package.
- Outside the core tree, the things conwrt already depends on are ucode: wwand (a
  `ucode` process), mwan3/mwan4 route monitors, LuCI's rpcd status backend
  (`/usr/share/rpcd/ucode/luci`).
- Direction of travel, from the mwan3 maintainer (openwrt-devel, 2025-11-17, recorded in
  [`docs/multiwan/OPTIMIZATIONS.md`](multiwan/OPTIMIZATIONS.md)): ucode services, state
  in the service, nftables through fw4 includes.

## 2. Availability floor — the first question for anything that runs on a device

| | 24.10 (out of scope; for contrast) | 25.12 (the floor) |
|---|---|---|
| interpreter | `2025-07-18` at branch head | 25.12.7 ships `2026-07-09` (`b885dd0f`): the floor, as the minimum supported release. 25.12.0 to 25.12.6 ship `2026-01-16` (`85922056`); the branch carries `2026.10` or later |
| guaranteed modules | `fs`, `ubus`, `uci` (via firewall4), `nl80211`, `rtnl` on wifi targets | `fs`, `ubus`, `uci`, `uloop` (via netifd); one 25.12.6 image (EdgeRouter 6P, mips64) also ships `html`, `log`, `math`, `uclient` |
| absent from the packages checked | `uloop` (none of firewall4, netifd, wifi-scripts pulls it), `struct`, `digest` | `struct`, `digest`, `rtnl` (absent from that image's package list) |

Consequences for conwrt:

- On 25.12 a plan applier or a daemon can rely on `uci`, `ubus`, `fs` and `uloop`.
  Declare them in the package anyway, and declare `struct`, `digest` or `rtnl` when
  used.
- The host build this spike ran on (2026-11) is newer than the floor: CI must compile
  every `.uc` file with the floor interpreter (pinned in `scripts/ucode-toolchain.json`),
  not with whatever is handy — nor with a branch snapshot. The floor is the interpreter
  of the minimum supported release, 25.12.7 (§8.3 says how that was settled).
- Install modules as packages from the feed. The NR7101 notes record what happens
  otherwise: the image's `ucode` is statically linked, so an SDK build had to
  hand-deploy `.so` files (`docs/nr7101/NR7101-CELLULAR-GUIDE.md`), and 32 files under
  `/usr/share/ucode/wwand/` belonged to no package (`docs/nr7101/PINNED-STACK.md`).
- Known upstream defect: `wwand stop` logs an exit-time SIGSEGV in
  `libucode.so.20230711` (issue #1011, no reproducer). It affects the shutdown of
  long-running daemons, not one-shot scripts.
- AGENTS.md says *"On-device shell scripts use BusyBox tools only"*. That rule predates
  this floor and needs a sibling: ucode's core plus `uci`/`ubus`/`fs` are platform
  primitives on both lines; every other module is a declared dependency.

## 3. Best practices, taken from what the reference programs do

| # | Pattern | Where it is seen | What it means for conwrt |
|---|---|---|---|
| 1 | Thin shell wrapper around a ucode core | `/sbin/fw4` keeps `flock`, state files and usage text; `utpl -S main.uc` does the work | Shell is not banned; it is used for what it is good at. Locking and the deadman can stay shell |
| 2 | A pure library plus a dispatcher | `main.uc` switches on `ACTION`; `fw4.uc` never touches argv | Pure functions are testable on the host with no device |
| 3 | Host-side tests through mocks | `mocklib.uc` replaces `system`, `time`, `print` and feeds `tests/mocks/` | conwrt's Python engine tests only run `sh -n` (the Rust profile tests execute blocks under the host `sh` with stubs); BusyBox `ash` is exercised only in the VM harness. A ucode core gets real unit tests |
| 4 | Data in, data out | `cursor.foreach`, `ubus.connect()`, `fs.popen()` + `json()` | Retires `grep`/`sed`/`awk` over JSON, one idiom per site |
| 5 | Processes as argv, not shell strings | `system([...], timeout)` | No quoting layer exists to get wrong |
| 6 | Strict mode, `warn()` to stderr, `exit(n)` | the `cli`, `netifd` and `provision` files open with `'use strict';` | An uncaught exception exits **254**: a wrapper must treat any non-zero as failure |
| 7 | Dependencies declared in the package | `DEPENDS:=+ucode +ucode-mod-…` | conwrt's applier package lists its modules; it never bundles an interpreter |
| 8 | Templates only for output that must be text | `templates/ruleset.uc` renders nftables | Config values are never templated |
| 9 | Daemons: `uloop` + ubus, guarded callbacks | netifd `main.uc`: `uloop.guard`, `ubus.guard`, callbacks wrapped in `try/catch` | The shape conwrt's ash watchdogs should have |
| 10 | The process is named `ucode` | `pidof wwand` finds nothing (NR7101 notes) | Identify daemons by procd or their ubus object, not by `pidof` |

Language behaviour that cost time in this spike, in the first hour and in its hardware
runs (confirmed on the pinned 25.12.7 interpreter, on the 25.12.6 one and on the host
build; see §4 and [the baseline](ucode/BENCH-BASELINE-2026-12-25.md)):

- No 25.12 interpreter through 25.12.7 has a `throw` statement (upstream added it on
  2026-10-19). `throw X;` is a syntax error, exit 255, nothing runs. `die(X)` is the
  raise: a catchable exception on each of them.
- A flag after `ucode -` on the command line reaches `ARGV` on 25.12.7, and does not on
  25.12.0 to 25.12.6, which parse it as interpreter options and run the program without
  it. Flags travel inside the streamed line.
- A string cannot be indexed: `s[i]` is a run-time `Reference error`. Take a byte with
  `substr(s, i, 1)`.
- A regexp value has no method-call sugar: `re.test(s)` and `re.find(s)` compile and fail
  at run time. The functions work: `match(s, re)`, `replace(s, re, …)`, `split(s, re)`.
- No environment variable sets the module search path. An import resolves through `-L`,
  the path compiled into the interpreter, and the importing file's own directory.
- `for (let k, v in x)` binds the **key first**.
- Under `'use strict'` a function is bound where it is written; calling it above its
  declaration is a `Reference error` (exit 254).
- A section's `.type` is visible through `get_all()`, not `get()`.
- libuci keeps staged deltas in memory until `save()`/`commit()`; a killed one-shot
  program leaves no staging debris behind. Each `uci set` command in the shell path
  writes its delta to `/tmp/.uci` immediately — that is the debris AGENTS.md warns about.
- There are no hash functions in the core; digests live in the optional `digest` module.

## 4. What the prototype showed

`spikes/ucode/apply.uc` (330 code lines) takes a JSON plan and does, as engine
behaviour, what conwrt's shell path hand-writes per site:

| Engine behaviour | Replaces, today |
|---|---|
| refuse a config that already carries staged changes | per-site `uci -q revert`; the rule exists only in AGENTS.md — `apply.py` itself has no such gate |
| read every staged value back and compare, before any commit | readbacks embedded in shell text at ~10 sites (`builder.py:54-80`, `:264-274`, `net_roles.py:772-789`, `adopt.py:132-213`) |
| read it back again from a fresh cursor after commit | the post-commit `uci get` readbacks in the shell text. A same-boot re-read proves the file, not survival of a reboot, so `verify_persistence()` (`apply.py:661-745`) stays |
| validate the whole plan before touching anything | transport picked by regex over the generated shell (`apply.py:171-194`) |
| values as data, services as argv | `sh_quote` (`shell_safe.py:28-32`) plus nine hand-inlined copies of the same escape |
| one JSON report | `echo k=$(…)` and `split("=", 1)` (`postflash.py:499-520`, `apply.py:720-724`) |

For scale: `render_shell` (`scripts/profile/ops.py:135-192`) is 58 lines and only
renders; it has no baseline gate, no readback, no commit protocol and no report.

Harness result (`spikes/ucode/EVIDENCE.txt`, 17/17 on the pinned 25.12.7 interpreter,
and the same table byte for byte on the 25.12.6 interpreter and on a 2026-11 host build):

```
PASS  happy_path                       exit=0 committed=['system', 'dhcp'] verified=8 created={'2': 'printer'}
PASS  hostile_values                   value with quotes/$/backticks/&&/backslash stored byte-exact: write exit=0, fresh-process read exit=0
PASS  dirty_baseline_refused           exit=3 committed=[] error=[baseline] uci 'system' carries uncommitted changes from an earlier run or another process (stag...
PASS  dirty_baseline_revert_foreign    exit=0 reverted=['system'] on_dirty=revert-foreign, other process's debris gone; old spelling: exit=1, error=[validate] usage: '--on-dirty=revert' was renamed '--on-di..., debris untouched
PASS  dry_run                          exit=0 committed=[] staged=['dhcp', 'system'] files byte-identical + no residue; then a real run exit=0
PASS  bad_target_never_commits         exit=2 committed=[] error=[stage] ops[0] uci_set: set: Entry not found; files byte-identical + no residue; next run exit=0
PASS  wrong_expectation_fails_loudly   exit=4 committed=['system'] observed='spike-r1'
PASS  service_and_shell_failures       exit=4 shell_ops=2 exits=[7, 0, 3]
PASS  invalid_plan_refused_untouched   exit codes=[1, 1, 1, 1, 1]; first error: [validate] plan invalid: ops[0].op 'rmrf' is not a known op
PASS  status_iface_fixtures            ucode: up/br-lan/['192.0.2.1/24'] then pending; shell idioms agree on these fixtures
PASS  json_get_ab                      api_simple.json 'name': true='wg-lease' ucode='wg-lease' json_get('name')='wg-lease\n'
      api_nested.json 'name': true='wg-lease' ucode='wg-lease' json_get('name')='wg-lease\n'
      api_nested.json 'city': true='Stockholm, SE' ucode='Stockholm, SE' json_get('city')=''
PASS  malformed_plan_is_a_report       exit=1 error=[parse] plan is not valid JSON: Failed to parse JSON string: quoted object property name
PASS  dry_run_keeps_debris             exit=3 another run's staged changes kept=True
PASS  cli_flag_wins                    plan asked revert-foreign, flag asked abort: exit=3 staged changes kept=True
PASS  rerun_refused                    add-only: first run exit=0, rerun exit=2 committed=[], one printer and one 'bench', error=ops[0] uci_add: a section named 'printer' already exists in 'dhcp' - a...; list-only rerun exit=2; full plan rerun exit=2; files byte-identical + no residue
PASS  nothing_staged_is_not_committed  exit=0 committed=['dhcp'] staged: system 0, dhcp 1; system byte-identical (not rewritten), dhcp changed
PASS  names_and_control_chars_refused  libuci itself accepts both: {'set_bad_option': True, 'rename_bad_name': True}; 16 plans refused, exit codes all 1: True, each error names its rule: True, files byte-identical + no residue: True

17/17 checks passed
```

Reading the table honestly:

- **The readback gate does not catch a wrong intention.** The `$_host` incident
  (`docs/gotchas.md:365-384`) wrote exactly the literal that was asked for; a readback of
  "what was asked" passes. What retires that bug class is the absence of a second
  language between the plan and libuci: there is no quote for a `$` to hide inside. The
  `hostile_values` check shows a value containing `'`, `"`, `$`, backticks, `&&` and a
  backslash arriving byte-exact with no escaping code anywhere.
- **A finding in conwrt's own code:** the jq-less branch of `json_get()`
  (`scripts/use_cases/vpn_providers/base.py:26-38`) returns an **empty string for every
  string value**. Its `sed 's/[,"].*//'` deletes from the first quote, which is the
  opening quote of the value. That branch is the one a freshly flashed, offline router
  takes, because `jq` cannot be installed there. `json()` returns the right value on the
  same bytes. See §8. Fixed the same day (roadmap U1): the helper is `json()` now, and
  the `json_get()` column of a fresh harness run shows the true value.
- The text idioms are not uniformly bad: the up/down and `l3_device` pipelines agree with
  `json()` on ordinary fixtures. The case for ucode here is one parser instead of a
  dozen, nested paths and filters that text tools cannot express, no subprocess per
  field, and fixtures instead of no tests.

Not shown by this spike: the live `ubus` half of `status.uc`; `uloop` daemons;
packages; multi-transaction plans; the deadman. Shown since, on a real unit — first
on 25.12.6, below the minimum supported release, then at the floor on 25.12.7
([hardware baseline](ucode/BENCH-BASELINE-2026-12-25.md)): the four floor modules
load, one `ucode` spawn costs about 1.3 ms more than `ash`, and `json()` returns the
true values where `json_get()` did not. On both releases the applier ran its gate,
staging, readback, commit, check, dirty refusal and revert paths end to end — after
defects of the first design had shown up on the unit: `throw` is not a statement on
either interpreter, and on 25.12.6 a flag on the command line never arrived, so a
requested dry run applied for real. A rerun duplicated instead of failing, on both;
the three guards at the end of the table above answer that, and have run on the host
only.

## 5. Decision matrix

| conwrt part | Today | Verdict |
|---|---|---|
| Plan execution: UCI and service ops (`render.rs:75-284`, `ops.py:135-192`, `execute.rs:125-128`) | typed ops rendered to ash, one `sh -s` | **Move — pilot phase 2.** ADR-0006 already says "one semantic, three renderings"; this is the full-fidelity fourth |
| Readback, verification, status probes (`postflash.py:499-520`, `verify_router`) | `echo k=$(…)`, `grep`/`sed`/`awk` over JSON — 14 sites by the survey's count | **Move first — pilot phase 1.** Read-only, largest hand-rolled surface |
| ubus JSON-RPC over HTTP (`ubus_utils.py`, `ops.py:206-269`) | drops every `ShellCommand` op by default (`apply.py:590`) | **Retire in favour of the applier**, or make it fail closed on an unsupported op |
| Ash daemons: ssid gate (~475-line template), net_roles probes, nr7101-failover (551), zone-guard (437), rescue_watchdog, tofb-device.sh | shell loops, `ubus call` + `grep` | **No new ones.** Use upstream where it exists; rewrite the rest in ucode when next touched, each with host mock tests |
| Package installs (apk on 25.x) | shell | **Keep** for now; low churn, needs the network |
| First-boot: ASU `defaults`, overlay tarball, `uci-defaults` | shell by contract | **Keep shell.** Generated from the same plan; at most a shim that invokes ucode |
| `conwrt-agent` (postcard-rpc over COBS/TCP) | Rust | **Keep Rust** — the codec is shared with the MCU agents (ADR-0004) |
| `conwrt-provision-agent` (ed25519, HKDF, ChaCha20-Poly1305) | Rust, applies a shell script | **Keep Rust.** Its payload can become a plan executed by the applier, after phase 2 |
| Host planners and templating (four ad-hoc substitution schemes) | Python/Rust | **Keep.** `utpl` would add a host binary dependency for little gain |
| `conwrt-lite`, stock-firmware and bootloader paths | POSIX shell | **Keep** — stock firmware has no ucode |
| Upstream pieces to use instead of building: `provision` (UBI-backed JSON store), netifd proto handlers, `cli` modules, rpcd ucode plugins | not used | **Evaluate per need.** An rpcd plugin only once something consumes it (LuCI) |

## 6. Recommended pilot

| Phase | Size | Content | Gate to pass |
|---|---|---|---|
| 0 | ½ day | Ratify the floor (§2) in AGENTS.md; add a host ucode to CI pinned to the interpreter of the minimum supported release (`2026-07-09~b885dd0f`, 25.12.7) and use it as a compile gate for every `.uc` | the prototypes compile and pass on that interpreter |
| 1 | 1–2 days | A `probe` program streamed over SSH: read-only checks as data, JSON back. Replace `verify_router()` and the ubus-through-grep sites in the Python path | VM acceptance suite green; identical answers to the shell probes on the same units |
| 2 | 3–5 days | `conwrt apply --renderer ucode\|shell`: the Rust planner emits the plan, the deadman stays, shell remains the default until the gate passes | phase 1 gate plus: both renderers produce the same `uci show` on the VM matrix; a killed run leaves no residue (proven on host in §4, to be re-proven in the VM) |
| 3 | per use case | Rewrite a conwrt-owned ash daemon in ucode, only when that use case is touched anyway | host mock tests, and a cold-boot check on hardware per the U-Boot env rules |

Rollback at every phase is "switch the renderer back": the shell path stays intact.

Not worth doing: ucode for anything cryptographic; an rpcd plugin with no consumer;
rewriting `conwrt-lite`; a new health-check daemon (ADR-0016 forbids owning one).

## 7. Decision (promoted to [ADR-0017](adr/ADR-0017-ucode-on-device-layer.md))

> conwrt's on-device execution layer is ucode. Plans and probes cross the SSH
> boundary as JSON and are executed by one ucode program that enforces the house rules
> (clean baseline, value readback before and after commit, argv-only process starts,
> one JSON report). Shell remains for first-boot scripts, the deadman, the explicitly
> typed escape hatch and command checks (both counted). The host planners stay Rust
> and Python. The Rust agents stay Rust. Anything that needs a ucode module beyond
> `uci`, `ubus`, `fs` and `uloop` declares
> it as a package dependency. Every `.uc` file is compiled in CI against the
> interpreter of the minimum supported release. (conwrt targets OpenWrt 25.x only.)

## 8. Findings & caveats (recorded for the revisit)

1. **Bug, fixed the same day (roadmap U1):** `json_get()`'s jq-less fallback returned
   `''` for every string value (`base.py:35` then). It is ucode's `json()` now —
   verified on a unit running 25.12.6 ([hardware
   baseline](ucode/BENCH-BASELINE-2026-12-25.md), §4 and §5) and run for real by
   `tests/test_json_get_ucode.py`; the `json_get_ab` check in `spikes/ucode/run.py`
   fails if it ever returns '' again. A review found its comparisons loose: with `==`,
   ucode coerces, so `1` printed `true`. They are `===` now, and the strict text was
   verified on the unit too (on 25.12.6, 14 of 15 cases byte-identical, the fifteenth
   JSON spacing; on 25.12.7, six cases, equal on every one).
2. `render_ubus` applies a plan partially and silently: `skip_fallback` defaults to
   `True` (`apply.py:590`). Documented in code, but a plan with 314 `ShellCommand` ops
   against 102 `UciSet` means most plans lose most of themselves on that transport.
3. **How the floor was settled.** This doc first named the `openwrt-25.12` branch head
   (`b885dd0f`, 2026-07-09). A unit on 25.12.6 then showed that that release ships an
   older interpreter (`85922056`, 2026-01-16), and the floor was corrected to "whatever
   releases ship". The owner then set the minimum supported release at 25.12.7, so the
   floor is its interpreter, `b885dd0f` — the commit named at first, now by rule: it
   moves only when the minimum supported release moves. One thing did not change on the
   way: **no release through 25.12.7 has a `throw` statement** (upstream added it on
   2026-10-19), so `apply.uc` as merged compiled on none of them, and `die()` is the
   raise on all of them. With `die()` and the flags inside the streamed line the
   prototypes pass on the pinned host build (17/17), on the 25.12.6 interpreter and on
   the host build alike; on hardware they have run on one unit on 25.12.6 and at the floor,
   on 25.12.7, with the same results ([baseline](ucode/BENCH-BASELINE-2026-12-25.md)).
   libuci findings from the same hardware runs: `uci_set_savedir()` appends to a delta
   search list that already holds `/tmp/.uci`, so a cursor sees every staged change of a
   config name whoever staged it; a rerun duplicated instead of failing (libuci adds a
   section under a name that exists); and libuci's API does not check names — an option
   called `bad option` is accepted.
4. Golden files today are shell a human can read (`crates/conwrt-core/tests/goldens/`,
   44 files, 3,416 lines). A JSON plan needs an `--explain` renderer to keep dry-run reviewable.
5. Start-up cost of `ucode` versus `ash` on MT7621-class hardware is unmeasured.
   firewall4 runs it at every boot, so it is probably fine; it is not a number yet.
6. Debugging on a unit is by stack trace (`e.stacktrace[0].context`) and `warn()`.
   There is no step debugger in the image.
7. ucode has one upstream author. The bus factor is thin, but the interpreter now
   carries `netifd` and `firewall4`, so a stall would be an OpenWrt problem first.
8. The exit-time SIGSEGV (#1011) is open and affects daemon shutdown on the NR7101 line.
9. Not done: sizing the port of any specific ash daemon. The ssid gate is the largest
   and the best next candidate.

## Reproduction — exact commands

```sh
# prototypes against real libuci in a scratch tree (no device, no network)
eval "$(scripts/ucode-toolchain.sh build)"   # the pinned interpreter, built if needed
python3 spikes/ucode/run.py

# deliver a plan the way `sh -s` is delivered today: nothing installed on the unit
cd spikes/ucode
PLAN=$(python3 -c 'import json,sys; print(json.dumps(open(sys.argv[1]).read()))' plan.json)
# the flags go IN the closing line: after `ucode -` on the command line they do not
# reach ARGV on 25.12.0-25.12.6, and a requested dry run applies for real
{ cat apply.uc; printf '\nexit(main_plan(%s, ["--dry-run"]));\n' "$PLAN"; } | ssh root@<unit-ip> ucode -

# upstream facts, from the OpenWrt tree
#   .uc census:      git ls-tree -r --name-only <openwrt-24.10|openwrt-25.12|main> | grep '\.uc$'
#   module floor:    package/utils/ucode/Makefile, package/network/config/{netifd,firewall4,wifi-scripts}/Makefile
#   uci-defaults:    package/base-files/files/etc/init.d/boot  (uci_apply_defaults: sourced as shell)
#   reference code:  https://github.com/openwrt/firewall4 (root/usr/share/firewall4/, tests/mocks/)
```

Sources: `openwrt/openwrt` at `openwrt-24.10` (`ucode` `PKG_SOURCE_DATE 2025-07-18`),
tags `v25.12.0` to `v25.12.7` (`2026-01-16` through 25.12.6, `2026-07-09` for 25.12.7)
and `main`, fetched 2026-12-25; the `jow-/ucode` history, for what each interpreter can
compile; `openwrt/firewall4`
`main`; `openwrt/luci` `master` (`modules/luci-base/root/usr/share/rpcd/ucode/`); the
25.12.6 package list of an EdgeRouter 6P unit (mips64) in
`recipes/ubiquiti/edgerouter-6p/test-evidence/wave-0/w0-1-baseline/apk-packages.txt`;
the ucode interpreter in `~/.local/bin` on the build host (built 2026-11-14, not
rebuilt for this spike).
