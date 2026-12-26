# ucode hardware baseline — 2026-12-25

**Two runs of one bench unit, on two releases.** Sections 1 to 5 were measured on
OpenWrt **25.12.6** — one release below the minimum supported release, 25.12.7 (owner
ruling 2026-12-25) — with the interpreter 25.12.0 to 25.12.6 ship
(`ucode-2026.01.16~85922056-r2`). They show **backwards reach**: what conwrt's ucode does
on an interpreter older than the floor. The unit was then upgraded in place to **25.12.7**
and the applier matrix, the `ARGV` behaviour and `json_get()` were measured again at the
floor: **section 6 is the floor-level evidence this baseline owed.** The results are the
same on the two releases.

**What was host-only until section 7 (2026-12-26):** the guards this change adds after
both runs — a rerun is refused, names are checked, a commit means a changed file, the
dirty-baseline flag is renamed. Sections 1 to 6 predate them; section 7 is a third run on
the same unit, at the floor, with the hardened applier.

**What the runs changed.**

- `apply.uc` as merged did not compile on the unit: `throw` is not a statement there, on
  25.12.6 nor on 25.12.7. It raises with `die()` now — required at the floor, and it works
  on every 25.12 interpreter.
- On 25.12.6 a flag on the command line after `ucode -` does not reach `ARGV`, so a
  requested dry run applied for real; 25.12.7's interpreter does deliver it. The applier
  carries its flags inside the streamed line — the one form that works on both.
- A rerun of a plan was not refused, on either release: libuci adds a section under a
  name that exists. The prototype refuses it at stage time now.
- `--on-dirty=revert` discards another process's staged changes. It is named
  `--on-dirty=revert-foreign` now.
- ADR-0017 stays **accepted**. None of its reopen triggers is met; its decision 4 was
  amended twice the same day (the ADR says how).

One bench unit: **Extreme Networks WS-AP3915i**, first on OpenWrt 25.12.6
r33311-981c978eff, then — for section 6 — on 25.12.7 r33553-be3d18fc70 (kernel 6.12.122)
after an in-place, keep-config `sysupgrade` on the owner's order (`ipq40xx/generic`, 4×
Cortex-A7, 494 MiB RAM). Everything was streamed over SSH; nothing was installed; the only
path written on the unit was one `/tmp` scratch directory, removed afterwards; the real
`/etc/config` files involved and the real staging area were identical before and after
every run. Sources at conwrt `2d5b9e60` (merged program) and `24f0b068` (fixed program:
`die()` instead of `throw`, flags inside the streamed line).

## Interpreter facts

| Fact | Value on the unit |
|---|---|
| packages | `ucode-2026.01.16~85922056-r2`, `libucode20230711-2026.01.16~85922056-r2`, `libuci20250120-2025.12.02~66127cd7-r1` (older than the `2026-07-09` / `b885dd0f` the 25.12.7 release ships); floor modules `uci` `fs` `ubus` `uloop` all present and loading; also `digest` `html` `log` `math` `nl80211` `rtnl` `uclient` `lucihttp` |
| `jq` / `jsonfilter` | `jq` absent; `jsonfilter` present |
| `ucode -e 'print(type(json), " ", type(system), "\n")'` | `function function` |
| exit codes | `exit(n)` passes through; uncaught exception 254; **syntax error 255**, the number ssh also uses for its own failure |
| `throw` statement | **syntax error**: all 17 `throw` lines of the merged `apply.uc` rejected, including a plain `throw '…';`. `die("…")` raises a catchable exception instead |
| a flag after `ucode -` | not delivered: each character is parsed as an interpreter option, and `--on-dirty=…` becomes `-o n-dirty=…`, a bytecode file in the cwd; the program runs WITHOUT the flag and exits 0 |
| other constructs `apply.uc` uses | templates, `for (let k, v in …)`, `??`, ternary, regex literals, `%J`, nested functions, switch with blocks, `in` over arrays: all compile and behave as on the host build |

## Spawn cost: one ucode spawn ≈ 1.3 ms more than ash (≈1.24×). Quiet unit, governor `performance` at 716 MHz, clock `/proc/uptime` (centiseconds)

| Loop | N | elapsed | ms per spawn | clock error |
|---|---|---|---|---|
| `ucode -e 'print(1)'` | 100 | 0.65 s | 6.5 | ±0.10 |
| `sh -c 'echo 1'` (BusyBox ash) | 400 | 2.16 s | 5.4 | ±0.03 |
| `ucode -e 'print(1)'`, repeated | 100 | 0.69 s | 6.9 | ±0.10 |

## 1. First run — the merged program

`apply.uc` + `exit(main_plan(<plan>, ARGV));` streamed to a bare `ucode -`, against a
scratch config dir and save dir.

| Run | exit | outcome |
|---|---|---|
| a) `--dry-run` | 255 | syntax error; nothing ran |
| b) apply | 255 | syntax error; nothing ran |
| c) rerun of b) | 255 | void: no positive control |
| d) dirty baseline (seed, then rerun b) | 255, 255 | void: the seeder carries the same 17 `throw` lines |

The scratch files were byte-identical before and after, so nothing the applier does was
measured on the unit in that run. **The merged applier cannot run on this interpreter.**
Host only at the time, not run on the unit: with the 17 `throw X;` rewritten to `die(X);`,
the reports of a), b) and c) equal the merged program's, and re-applying does not fail
(exit 0, a second `tags 'bench'`, a second, empty section with the same name — a scratch
name in that run's record).

## 2. Rerun with the fixed program, and a libuci finding

The fixed program + its closing line, streamed to `ucode -` against a scratch config dir
and save dir. Three variants of the plan: the merged program; the fixed program naming
config files that a real staged delta on the unit also uses (`system`, `dhcp`); and the
fixed program naming config files no real delta uses.

| Run | merged program | fixed, names a real delta also uses (`system`, `dhcp`) | fixed, names no real delta uses |
|---|---|---|---|
| a) dry run | exit 255, syntax error, nothing ran | exit 3, `committed: []` | exit 0, `committed: []`, files unchanged, only empty delta files |
| b) apply | exit 255 | not run | exit 0, `committed: [both]`, 5 values verified, check passes |
| c) rerun of b) | void | not run | **exit 0**: a second `tags 'bench'` and a second, empty `config host` of the same name are written |
| d) own debris, then b) | void | not run | exit 3, `committed: []`, error names the config and "uncommitted changes"; debris not committed |
| e) own debris, then b) with `--on-dirty=revert` in the streamed line | void | not run | exit 0, `reverted: [one]`, `committed: [both]`; debris gone from the scratch tree only |

**Finding: the save-dir argument does not isolate what a load SEES.** With the names
`system` and `dhcp` the fixed program's gate refused although the scratch save dir was
empty: a cursor opened on the scratch conf dir and save dir still returned the unit's own
21 staged `dhcp` changes. In the libuci 25.12.6 ships, `uci_set_savedir()` appends the
given directory to a delta search list that already holds `/tmp/.uci`, and every load
applies `<dir>/<config>` for each directory in that list. The save-dir argument therefore
isolates where changes are written, not which staged changes a load sees. Confirmed twice
by a read-only probe: a scratch config named like a config with a real delta comes back
with that delta; a name no real delta uses comes back clean.

For a real plan against `/etc/config` that is the wanted behaviour (the gate fired on real
staged changes). For a scratch test on a live unit it means using config names no real
delta uses. And it means `revert(cfg)` discards every staged change of that config,
whoever staged it — the reason the flag is now `--on-dirty=revert-foreign`. From the same
source, not exercised on the unit: a commit through such a cursor would merge the foreign
staged changes into the file it commits.

## 3. The matrix completed

With isolated names the fixed applier ran end to end on the unit: dry run, apply, rerun,
own-debris refusal and the revert flag. Exit codes 0 / 0 / 0 / 3 / 0, one JSON report per
run, no interpreter message on stderr, real staging area unchanged (same delta files,
same line counts). One result differs from the plan: **re-applying is not refused on this
libuci; it exits 0 and duplicates.** The prototype refuses it now (run c above).

## 4. `json_get()`: old versus new (fixture on stdin; `jq` is absent, so "old" is the function's own sed branch)

The ucode helper as first written, with loose comparisons.

| stdin | key | true stdout | NEW (ucode) | OLD as merged |
|---|---|---|---|---|
| `api_simple.json` | `name` | `wg-lease` | `wg-lease`, rc 0, equal | empty, rc 0 |
| `api_nested.json` | `name` | `wg-lease` (top level) | `wg-lease`, rc 0, equal | empty, rc 0 |
| `api_nested.json` | `city` | empty (nested) | empty, rc 0, equal | empty, rc 0 |
| `{"k":null}` | `k` | empty | empty, rc 0, equal | **`null}`**, rc 0 |
| `{"k":false}` | `k` | empty | empty, rc 0, equal | **`false}`**, rc 0 |
| `{"k":"a, \"b\" é"}` | `k` | `a, "b" é` | `a, "b" é`, rc 0, equal | empty, rc 0 |

Its comparisons were `==`, which ucode coerces: on this interpreter `{"k":1}` printed
`true`, and `0`, `"0"`, `"00"` and `"0.0"` printed nothing, where the old jq branch
printed `1`, `0`, `0`, `00` and `0.0`.

## 5. `json_get()` with strict equality

The strict-equality `json_get()` text was verified on a real unit running 25.12.6 (below
the supported minimum): **14 of 15 cases byte-identical to the expected output, the
fifteenth differing only in JSON spacing for an object value; invalid JSON exits 254 with
empty stdout.** Nothing was written on the unit (the function was held in memory and fed
on stdin).

| Case | stdin | key | stdout | exit |
|---|---|---|---|---|
| c01 | `api_simple.json` | `name` | `wg-lease` | 0 |
| c02 | `api_nested.json` | `name` | `wg-lease` | 0 |
| c03 | `api_nested.json` | `city` | empty (the key is nested) | 0 |
| c04 | `{"k":null}` | `k` | empty | 0 |
| c05 | `{"k":false}` | `k` | empty | 0 |
| c06 | `{"k":true}` | `k` | `true` | 0 |
| c07 | `{"k":1}` | `k` | `1` | 0 |
| c08 | `{"k":0}` | `k` | `0` | 0 |
| c09 | `{"k":"0"}` | `k` | `0` | 0 |
| c10 | `{"k":"00"}` | `k` | `00` | 0 |
| c11 | `{"k":"0.0"}` | `k` | `0.0` | 0 |
| c12 | `{"k":"a, \"b\" é"}` | `k` | `a, "b" é` (UTF-8) | 0 |
| c13 | `{"k":{"a":1}}` | `k` | `{ "a": 1 }` — ucode's `%J` puts a space after the colon and the comma; jq's compact form is `{"a":1}` | 0 |
| c14 | `{"k":"x"}` | `nosuch` | empty | 0 |
| c15 | `{bad` | `k` | empty; stderr carries the parser's `Syntax error` | **254** |

`tests/test_json_get_ucode.py` holds the helper to this text and these bytes. No caller
passes an object or array value today. The same text was run at the floor: section 6.

## 6. The floor: the same matrix on 25.12.7

The unit, upgraded in place, now on 25.12.7: `ucode-2026.07.09~b885dd0f-r5` — the
interpreter the minimum supported release names — and the same `libuci`. The program is
the fixed one at `24f0b068`, unchanged since sections 2 and 3, streamed to a bare `ucode -`
against scratch names.

| Run | exit | result |
|---|---|---|
| a) dry run | 0 | `committed: []`, 5 values verified, files unchanged, no non-empty delta |
| b) apply | 0 | `committed: [both]`, check ok |
| c) rerun of b) | **0** | not refused: a second `tags 'bench'` and a second, empty `config host` of the same name are written |
| d) own debris, then b) | 3 | `committed: []`, error names the config and "uncommitted changes"; debris not committed |
| e) same debris, `--on-dirty=revert` in the streamed line | 0 | `reverted: [one]`, `committed: [both]` |

Identical to section 3 on 25.12.6 (0 / 0 / 0 / 3 / 0). Zero bytes of interpreter stderr
on every run; the real `system` and `dhcp` files byte-identical before and after; the real
staging area empty before and after. **The rerun duplicates at the floor too.** The
refusal this change adds to the prototype is the answer, and it holds on both
interpreters in the host harness.

### 25.12.6 against 25.12.7: interpreter facts

| Fact | 25.12.6 (sections 1–5) | 25.12.7 (this section) |
|---|---|---|
| `ucode` package | `2026.01.16~85922056-r2` | **`2026.07.09~b885dd0f-r5`** — the interpreter the minimum supported release names |
| `libuci` | `2025.12.02~66127cd7-r1` | same |
| exit codes: `exit(n)` / syntax error / uncaught exception | n / 255 / 254 | same |
| `throw "x";` | syntax error (255) | **still a syntax error (255)**: raising with `die()` stays required at the floor; `die()` is catchable |
| regexp values | not measured | **no method-call sugar**: `re.test(s)`, `re.find(s)` raise `Reference error: left-hand side expression is not an array or object` (254, catchable); the free `test()` and `find()` are not functions. The working forms are `match(subject, /re/)`, `replace()` and `split()` — the function form the applier already uses |
| modules | `uci fs ubus uloop` + `digest html log math nl80211 rtnl uclient lucihttp` | same; `jq` absent, `jsonfilter` present |
| templates, `%J`, `??`, ternary, `for (let k, v in …)`, `switch` | compile and run | compile and run |

The regexp row, reproduced off the unit on 2026-12-26: the snippets of that measurement
were run again on host builds of all three interpreters — `85922056`, `b885dd0f` (the
pin) and a 2026-11-14 build — with the unit's results and its byte offsets (28, 15, 51
and 34).
`re.test()`, `re.find()` and `regexp(…).find()` fail with the same `Reference error`
(exit 254); `replace()`, `split()` and `match()` work. It is a property of these
interpreters, not of 25.12.7 alone. So it is a rule, not an open discrepancy.

### Does a flag on the command line reach `ARGV`?

**Yes, on 25.12.7.** `ucode - --dry-run` gives `[ "--dry-run" ]`; `ucode - --dry-run
--on-dirty=revert` gives both; bare `ucode -` gives `[ ]`; `ucode - alpha beta` gives
`[ "alpha", "beta" ]`; `--dry-run` placed *before* `-` is taken as ucode's own option and
rejected. On 25.12.0 to 25.12.6 the same flags are consumed as options and never arrive
(section 1). conwrt carries its flags inside the streamed line on both.

### `json_get()` on 25.12.7

The strict-equality text, on the six cases of section 4: equal to the true value on every
one — the two string fixtures, the nested key (empty), a missing key (empty), `null`
(empty), `false` (empty), and the non-ASCII string exactly. Zero bytes of stderr. (`jq` is
absent, so the old helper's jq branch is still unmeasured.)

### The upgrade itself, species-level

- A keep-config `sysupgrade` on this image layout **rebuilds the overlay from the kept-file
  set**: the config archive is written at the overlay's first erase block followed by a
  jffs2 end-of-filesystem marker, and the kernel erases everything after that marker.
  `/etc/config`, keys, the password and the other keep-list files survive byte-identical;
  every package installed on top of the image is gone, and the image's own defaults
  return. Floor packages therefore have to come from the image, or be reinstalled for the
  new kernel.
- Checked before the write: the FIT inside the kernel partition and inside the 12 MiB the
  boot command reads; squashfs and the new kernel (6.12.112 → 6.12.122); the device's
  compat level equal to the image's, so no force and no `-n` were needed.
- The bootloader's TFTP fallback file is served by a dnsmasq that answers from an
  ephemeral port: a control fetch from a host with a default-drop input policy never
  completes, so such a host needs a packet-socket client, or another vantage, for the
  positive control.

## 7. The applier at `9cfc065d` on the same 25.12.7 unit: the guards, on hardware

The unit of section 6, on the same release and the same interpreter
(`ucode-2026.07.09~b885dd0f-r5`, `libuci 2025.12.02~66127cd7-r1`), on 2026-12-26. The
program is the applier as the hardening leaves it — `apply.uc` at `9cfc065d`, sha256
`77724bc6abf4c205…`, 622 lines — streamed to a bare `ucode -` behind nothing but its
closing line, the plan and the flags inside that line, exactly as in sections 2, 3 and 6
and against the same scratch names (`b1system`, `b1dhcp`: no staged delta on the unit uses
either name). The apply stream's sha256, read at the unit before the first run, equals the
host's. `CONWRT_INITD` pointed into the scratch tree throughout, so no `service` op could
reach `/etc/init.d`.

**Every guard the change adds holds on the unit, with the exit codes the README names.**
22 streamed runs, plus the two that seed debris: zero bytes of interpreter stderr, and
every report equal byte for byte to the one the pinned host interpreter prints for the
same stream (the save-dir path aside). The real `/etc/config` (22 files), the real staging
area and the unit's own 58 staged lines — an uncommitted working set a mesh service keeps
on a live unit — were the same before, after the matrix and after the clean-up. The
scratch tree is the only path that was written; it is gone.

| Run | exit | result on the unit |
|---|---|---|
| a) dry run | 0 | `committed: []`, 5 values verified, files unchanged, empty delta files only |
| b) apply | 0 | `committed: [b1system, b1dhcp]`; the values read back from the two files |
| c) rerun of b) | **2** | **refused**: `ops[1] uci_add: a section named 'b1host' already exists in 'b1dhcp' - already exists, plans must converge`; one `b1host`, one `'bench'`; both files byte-identical to after b) |
| d) debris in the private save dir (a second ucode process, `save()`d), then b) | 3 | `committed: []`, "carries uncommitted changes"; the debris (34 bytes) still there, not committed |
| e) the same debris, `--on-dirty=revert-foreign`, on the tree b) left | **2** | `reverted: [b1system]` — the debris is gone — and the plan is then a rerun of b), which is refused |
| e′) the same, on a fresh scratch tree | 0 | `reverted: [b1system]`, `committed: [b1system, b1dhcp]`; both files byte-identical to after b) |
| e″) debris, and the old spelling `--on-dirty=revert` | 1 | usage error, "was renamed `--on-dirty=revert-foreign`"; debris untouched |
| e‴) debris, and a dry run that asks for `revert-foreign` | 3 | `reverted: []`; a dry run never discards |
| f) a section name with a space; with a quote; an option called `bad option`; a value with `0x01` | 1 · 1 · 1 · 1 | refused at validation, each error naming its rule; files byte-identical, no delta |
| f) a plan that is already true; already true plus a change on the other config | 0 · 0 | `committed: []`, the file not even rewritten; then `committed: [b1dhcp]` only |
| f) a net-zero plan: hostname to another value and back | 2 | fails its own readback (`want "b6-tmp", got "b6-scratch"`); nothing committed |
| g) a list value that is already there; one that is not | 2 · 0 | refused, "already in", no second entry; then one `'v4-only'` added |
| g) `@system[9]`; an anonymous `uci_add`, addressed as `@host[1]` | 2 · 0 | `Entry not found`, nothing committed; then the unnamed section is written and its `.type` read back as `host` |
| g) `service`, a command check and two `shell` ops, the last one `exit 3` | 4 | `committed: [b1system]`, `shell_ops: 3`, exits `[0, 0, 0, 3]`; the scratch init script ran |

The controls for f), on the unit's own libuci: a cursor accepts an option called
`bad option` and a section renamed to `bad-name`
(`{ "set_bad_option": true, "rename_bad_name": true }` — in memory, nothing saved), and
`json()` turns `\u0001` into the byte (`byte1=1`), which the applier's check sees.

**Against sections 3 and 6.** Row c) is 2, not 0: the rerun that duplicated is refused,
and the files are byte-identical. Row e) is no longer 0 either, for the same reason — the
debris is discarded, and what remains is a rerun; the revert path itself ends in a commit
on a fresh tree (e′). The old spelling sections 3 and 6 ran is a usage error. Row g) is
new: the service-operation path, the applier's one `match()` call, runs on the floor
interpreter.

**Deviations from the README: none.** Two limits, both of them the README's own. The
exit-4 branch "changes were staged but the file is byte-identical" was not reached on the
unit either: no valid plan reaches it, and the net-zero plan stops at its readback. And
`--on-dirty=revert-foreign` ran on scratch names only — with a config name a real delta
uses it would discard the unit's own staged lines of that config, which is what the README
warns of and was not tried on the live unit.

Not run on the unit: `hostile_values` (quotes, `$`, backticks and backslash stored
byte-exact); a `check` with a `uci` expectation that fails after the commit
(`wrong_expectation_fails_loudly`); `cli_flag_wins`; a plan that is not JSON; twelve of
the harness's sixteen name-and-control plans; and a rerun of an anonymous `uci_add`, which
the README says cannot converge.

## What this proves and does not prove

Proves: the four floor modules are present and load on real units on 25.12.6 and on
25.12.7; the ucode `json()` helper returns the true values where the merged helper returns
empty or truthy garbage, with strict comparisons — the 15-case table on 25.12.6, six cases
at the floor; an interpreter spawn is cheap next to ash (on 25.12.6); the merged applier
cannot run on either interpreter, while the fixed one runs its gate, staging, readback,
commit, check, dirty refusal and revert paths end to end on both; a rerun duplicates
instead of being refused on both; and at the floor `throw` is still not a statement, a
regexp has no method sugar, and a flag on the command line reaches `ARGV`. And, at
`9cfc065d` on the 25.12.7 unit (section 7), the applier as the hardening leaves it: the
rerun refusal, the name and control-character checks, "commit means a changed file", the
renamed flag and its two rules (a dry run never discards, the old spelling is a usage
error) hold there with the README's exit codes — 0, 1, 2, 3 and 4 all seen — and its
service, command-check and shell ops run on the floor interpreter.

Does not prove: the exit-4 branch "changes were staged but the file is byte-identical"
(no valid plan reaches it); `--on-dirty=revert-foreign` against a config name a real delta
uses (deliberately not tried on the live unit); the hardened applier on any release other
than 25.12.7 — sections 1 to 5 ran an older program; a killed run on hardware; other
25.12.x releases or SoCs; the old helper's jq branch; spawn cost under boot or hotplug
load, or measured on 25.12.7.
