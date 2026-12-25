# ucode hardware baseline — lane B1 (2026-12-25)

**What this changes.** The floor moved from the branch-head snapshot (`b885dd0f`, 2026-07-09) to
the interpreter 25.12 release images ship (`85922056`, 2026-01-16), now pinned in
`scripts/ucode-toolchain.json` and compiled by `make ucode-gate` ([ADR-0017](../adr/ADR-0017-ucode-on-device-layer.md),
decision 4). `apply.uc` as merged did not compile on it; this PR raises with `die()` instead of `throw`,
which the floor does not have. The applier's on-device run with the FIXED program is being repeated and
will be appended below — until it is, nothing the applier does has been measured on hardware.

One bench unit: **Extreme Networks WS-AP3915i, OpenWrt 25.12.6 r33311-981c978eff** (`ipq40xx/generic`,
4× Cortex-A7, 494 MiB RAM). Streamed over SSH, nothing installed, one `/tmp` scratch directory removed
afterwards, real `/etc/config` byte-identical before and after. Sources at conwrt `2d5b9e60`.
**Headline: the merged `apply.uc` does not compile on this unit.** 25.12.6 ships
`ucode 2026.01.16~85922056-r2`, older than the `2026-07-09` / `b885dd0f` named as the 25.12 snapshot, and
that build has no `throw` statement: ADR-0017's first reopen trigger, met on the first device.

## Interpreter facts

| Fact | Value on the unit |
|---|---|
| ucode packages | `ucode-2026.01.16~85922056-r2`, `libucode20230711-2026.01.16~85922056-r2` |
| floor modules `uci` `fs` `ubus` `uloop` | all four in `/usr/lib/ucode`, all load (`cursor`, `readfile`, `connect`, `init` are functions); also present: `digest` `html` `log` `math` `nl80211` `rtnl` `uclient` `lucihttp` |
| `jq` / `jsonfilter` | `jq` absent; `jsonfilter` present |
| `ucode -e 'print(type(json), " ", type(system), "\n")'` | `function function` |
| exit codes | `exit(n)` passes through; uncaught exception 254; **syntax error 255**, the number ssh also uses for its own failure |
| `throw` statement | **syntax error**: all 17 `throw` lines of `apply.uc` rejected, including a plain `throw '…';`. `die("…")` raises a catchable exception instead |
| other constructs `apply.uc` uses | templates, `for (let k, v in …)`, `??`, ternary, regex literals, `%J`, nested functions, switch with blocks, `in` over arrays: all compile and behave as on the host build |

## Spawn cost: one ucode spawn ≈ 1.3 ms more than ash (≈1.24×). Quiet unit, governor `performance` at 716 MHz, clock `/proc/uptime` (centiseconds)

| Loop | N | elapsed | ms per spawn | clock error |
|---|---|---|---|---|
| `ucode -e 'print(1)'` | 100 | 0.65 s | 6.5 | ±0.10 |
| `sh -c 'echo 1'` (BusyBox ash) | 400 | 2.16 s | 5.4 | ±0.03 |
| `ucode -e 'print(1)'`, repeated | 100 | 0.69 s | 6.9 | ±0.10 |

## Applier: `apply.uc` + `exit(main_plan(<plan>, ARGV));` streamed to `ucode -`, scratch config and save dir

| Run | exit | outcome |
|---|---|---|
| a) `--dry-run` | 255 | syntax error; nothing ran |
| b) apply | 255 | syntax error; nothing ran |
| c) rerun of b) | 255 | void: no positive control |
| d) dirty baseline (seed, then rerun b) | 255, 255 | void: the seeder carries the same 17 `throw` lines |

The scratch files were byte-identical before and after; nothing the applier does was measured on hardware.
Host only, not run on the unit: with the 17 `throw X;` rewritten to `die(X);`, the reports of a), b) and c)
equal the merged program's; and re-applying does not fail (exit 0, a second `tags 'bench'`, a second empty `b1host`).

## `json_get()`: old versus new (fixture on stdin; `jq` is absent, so "old" is the function's own sed branch)

| stdin | key | true stdout | NEW (ucode) | OLD as merged |
|---|---|---|---|---|
| `api_simple.json` | `name` | `wg-lease` | `wg-lease`, rc 0, equal | empty, rc 0 |
| `api_nested.json` | `name` | `wg-lease` (top level) | `wg-lease`, rc 0, equal | empty, rc 0 |
| `api_nested.json` | `city` | empty (nested) | empty, rc 0, equal | empty, rc 0 |
| `{"k":null}` | `k` | empty | empty, rc 0, equal | **`null}`**, rc 0 |
| `{"k":false}` | `k` | empty | empty, rc 0, equal | **`false}`**, rc 0 |
| `{"k":"a, \"b\" é"}` | `k` | `a, "b" é` | `a, "b" é`, rc 0, equal | empty, rc 0 |

## What this proves and does not prove

Proves: on a real 25.12.6 unit the four floor modules are present and load; the ucode `json()` helper
returns the true values where the merged helper returns empty or truthy garbage; an interpreter spawn
is cheap next to ash; the merged applier cannot run on the interpreter 25.12.6 ships. Does not prove:
anything the applier does on any hardware; other 25.12.x releases or SoCs; the old helper's jq branch.
