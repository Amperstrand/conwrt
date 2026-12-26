# ucode Roadmap (U0–U7)

Status: proposed · Decision: [ADR-0017](../adr/ADR-0017-ucode-on-device-layer.md)
Evidence: [the ucode spike](../spike-ucode.md) · Scope: OpenWrt 25.x only
(owner, 2026-12-25). Items are dependency-ordered; each names its "done when".

## Where the work is

From the on-router survey at `aec9d625` (line counts are approximate):

| What runs on the router today | Size | ucode answer |
|---|---|---|
| Plans rendered to shell by the presets | ~3,900 lines across 49 presets, ~2,250 of it raw shell | the applier (U3) |
| Readback and status probes, JSON read as text | 14 sites: `ubus call … \| grep`, `jsonfilter`, three awk parsers, a jq-or-sed helper | the probe layer (U2) |
| Hand-written daemons and loops in ash | mt3000-ssid-gate (488-line render), net-roles ×3 (228), nr7101 failover family (1,207), pia watchdog ×5 (201), rescue-watchdog, nodns poll | adopt upstream, else port (U5) |
| Streamed tools and bench scripts | nadanada gates + wwand tools (2,177), conwrt-lite (1,044), tofb, nodns-bridge, gs1900-portmap | port when touched (U5) |
| Python on the router | the conwrt ipk, the openperf presets | leave; out of this roadmap |

Already ucode and staying so: the one-shot pbr patcher
(`ansible/roles/nr7101_failover/files/nr7101-pbr-p2p-patch.uc`), wwand, mwan3.

## U0 — Foundations (½–1 day) · first

- **U0.1 AGENTS.md.** Add the on-device rule next to "BusyBox tools only": on 25.12,
  ucode's core and its `fs`, `ubus`, `uci` and `uloop` modules are platform
  primitives; every other module is a declared dependency; `.uc` files are strict;
  nothing cryptographic is written in ucode.
- **U0.2 CI.** Build the interpreter of the **minimum supported release** on the runner
  — `ucode-2026.07.09~b885dd0f-r5` on 25.12.7 (owner ruling 2026-12-25) — pinned in
  `scripts/ucode-toolchain.json` together with what every other 25.12 release ships.
  Compile every tracked `.uc` with it (`make ucode-gate`). The gate resolves exactly the
  floor's four modules, and its controls refuse an interpreter that is not the pinned
  build, older or newer. Run `spikes/ucode/run.py` as a pytest that skips when the
  interpreter is absent, and make it pyright-clean when it moves under `tests/`.
- **U0.3 Package skeleton.** `conwrt-ucode`, an arch-independent apk installing
  `/usr/share/conwrt/ucode/*.uc`, `DEPENDS:=+ucode +ucode-mod-fs +ucode-mod-uci
  +ucode-mod-ubus`. Add it to `packaging/nr7101/config.tollgate`. Deferred to U3:
  until there is a product to ship, the package would carry prototypes only.
- **U0b — done 2026-12-26: conwrt's minimum OpenWrt is 25.12.7 everywhere.** The policy
  floor is in the pins SSOT (`docs/version-pins-ssot.md`, "Minimum supported release"),
  tied to the ucode pin by `tests/test_version_pins_minimum.py`; the plan-time and
  build-time checks refuse anything below it in Rust and in Python with one message
  (`CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1` proceeds with a warning); the defaults (default
  release, QEMU oracle, SDK image, mipsel toolchain) and 20 vanilla image pins moved to
  25.12.7; a species still qualified below it carries `openwrt.below_minimum`
  (`docs/DEPRECATION-24.10.md`); the 24.10 recipes are history. The two floors — ucode
  interpreter and OpenWrt release — are now the same release and move together.

Done when: a `.uc` file that does not compile on the floor interpreter fails CI; and
the applier runs on a real unit at or above the minimum supported release.

Done 2026-12-25: the compile gate, its CI workflow, and the pin with its rule
(`tests/test_ucode_toolchain.py` holds the pin to the minimum supported release). The
applier has run its gate, staging, readback, commit and refusal paths on one unit on
25.12.6 and again at the floor, on 25.12.7, with the same results
(`docs/ucode/BENCH-BASELINE-2026-12-25.md`, sections 3 and 6). What has not run on any
unit is the applier as this change leaves it: the rerun it now refuses, the names it now
checks. Two things an earlier "done when" listed belong elsewhere: the package installing
on a VM is U3's, with the package skeleton.

## U1 — Fix `json_get()` (½ day)

The jq-less branch of `json_get()` (`scripts/use_cases/vpn_providers/base.py:26-38`)
returns an empty string for every string value, and that is the branch an offline,
freshly flashed router takes. On 25.12 the fix is `json()` in ucode, not a better
`sed`. Add a test that executes the helper for real; none does today.

Done when: the three fixtures in `spikes/ucode/fixtures/api_*.json` return their
true values through the helper, in CI.

Done 2026-12-25: `json_get()` is ucode's `json()`, and `tests/test_json_get_ucode.py`
executes it for real in the `ucode` CI workflow — those three fixtures are its "done
when". The comparisons are strict (`===`): with `==`, ucode coerces, and on both
interpreters 25.12 ships `1` printed `true` while `0`, `"0"`, `"00"` and `"0.0"`
printed nothing. The strict text was verified on a unit running 25.12.6 (below the
minimum): 14 of 15 cases byte-identical, the fifteenth differing only in JSON spacing —
and on 25.12.7, for six cases, equal on every one.
Left as it was, on purpose: surfshark, mullvad and ivpn still select a server
with `jq` filters that a top-level lookup cannot express. That is the probe layer's
(U2) to replace.

## U2 — Probe layer (1–2 days)

A read-only `probe.uc` streamed over SSH: checks as data, one JSON report back.
Its first customer is the safe-base post-flight
([state-fabric-roadmap.md](state-fabric-roadmap.md), S1), a check of that shape over
the safe-base invariants of [ADR-0018](../adr/ADR-0018-router-states-and-safe-base.md).

- Replace text scraping: `echo k=$(…)` at `postflash.py:499-520` and `apply.py:720-724`,
  and the `cut` over `/etc/openwrt_release` at `tollgate.py:322`.
- Replace `ubus call … status | grep`: `lan_election.py:58`, `net_roles.py:110`,
  `:294`, `:416`, `:443-444`, `dut_recover.py:230`, `er6p_redeploy.py:123`.
- Replace `jsonfilter` and awk JSON: `nr7101-zone-guard` (a JSON parser in awk),
  `nr7101-failover`, `wwand-doctor`, `wwand-window`, the ssid gate, `auto_sqm.py`,
  `gs1900-portmap.sh`. Each keeps its pytest, fed with fixtures.

Done when: the VM acceptance suite passes, and on the same units every converted
probe returns what its shell predecessor returned.

## U3 — Applier (3–5 days)

Promote `spikes/ucode/apply.uc` from a prototype to the product.

- Add the package op (apk only) and checks over ubus.
- Add a config-creation op: the applier cannot stage into a package whose file does
  not exist yet, while goldens such as `auto-sqm.sh` and `tollgate.sh` `touch` the file
  first.
- Phase rule: a plan stages every uci op before any shell step, so the host splits a
  plan at each shell step a golden contains.
- The deadman stays shell; it is the rollback while the renderer is new.
- Rust `conwrt apply --renderer ucode|shell`, plus `--explain` so a dry run is still
  readable.
- Parity: both renderers must produce the same `uci show` on the VM matrix.
- After two green weeks make ucode the default, then retire the HTTP ubus transport
  or make it fail closed on an op it cannot carry.

Hard requirements, from the review and the hardware runs of 2026-12-25:

- **Plans converge.** The prototype refuses an `uci_add` under a name that exists
  ("already exists — plans must converge") and a list value that is already there; on
  hardware a rerun had exited 0 and written a second list entry and a second, empty
  section with the same name, which is the dnsmasq crash class. The product does
  upsert on name and set semantics for lists, so that a rerun is a no-op — or is
  refused; never a duplicate.
- **The dirty-baseline flag is redesigned.** It is `--on-dirty=revert-foreign` today
  because that is what it does: libuci's delta search list holds `/tmp/.uci` whatever
  save directory a cursor is given, so the flag discards every staged change of a
  config, another process's included.
- **The foreign-staging rule.** On a unit where a service keeps staged uci state, a
  plan touching those configs needs that state committed or reverted deliberately
  first — by the operator, not by the applier.
- **Commit means a changed file.** A config is `committed` only if its file changed.

Done when: ucode is the default renderer, and every `tests/fixtures/parity/golden/*.sh`
fixture applied by both renderers in the VM yields the same `uci show`.

## U4 — Provision payload (1–2 days, after U3)

`conwrt-provision-agent` applies a shell script today. Let the sealed envelope carry
a plan instead, executed by the applier. Signature verification stays in Rust. Add a
schema version (`conwrt-apply/0` → `/1`) so an old agent refuses a new plan.

Done when: a VM enrolls through the provision flow with a plan payload and no shell.

## U5 — Daemons (per unit, only when the unit is touched)

For each ash daemon, in this order: first ask whether upstream ships it; if so, adopt
and delete conwrt's copy. Only otherwise port to ucode (`uloop` plus `ubus`), with
host mock tests, and prove it with a cold boot on hardware.

| Order | Unit | Lines | Upstream check first |
|---|---|---|---|
| 1 | mt3000-ssid-gate | 488 | none known; port |
| 2 | net-roles daemons (tollgate-mode, conn-adapter, metered-guard) | 228 | mwan3 policies, ADR-0016 |
| 3 | nr7101 failover family: failover, zone guard, pbr-ruleset | 1,207 | mwan3; the zone guard's awk JSON parser goes first |
| 4 | pia watchdog, health, enforce, failopen, status | 201 | the OpenVPN upstream itself |
| 5 | rescue-watchdog, nodns poll | ~90 | none known; port |
| 6 | nadanada gates, wwand-doctor, wwand-window | 2,177 | stream as `ucode -` instead of `sh -s`; the holder scan is written three times |

Done when (per unit): the ash file is deleted, its replacement has host tests, and a
cold boot on hardware shows the service running under procd.

## U6 — Hygiene the survey surfaced (cheap, not ucode)

- `roles/fips`, `roles/fips-next`, `roles/fips-gateway` carry 1,023 lines of
  byte-identical shell each. Build the three variants from one tree.
- `make lint` skips `roles/` and `scripts/conwrt-lite/conwrt-lite.sh`.
- No test covers the fips on-router scripts, the pia scripts,
  `nodns-bridge-install.sh`, `gs1900-portmap.sh`, `bond_demo.sh` or `at-query.sh`.
- The fips scripts edit `fips.yaml` as indentation-sensitive text. That becomes a
  data read once those scripts are ported.

## U7 — Only when something consumes it

- An rpcd ucode plugin, or a module for OpenWrt's `cli` package, once a LuCI app or
  an on-device `conwrt status` exists.
- netifd protocol handlers in ucode (on main, not 25.12) if conwrt ever needs a
  protocol handler; it has none today.
- The `provision` package's UBI-backed JSON store for bootstrap data on UBI devices.
- Watch: issue #1011 (exit-time SIGSEGV), mwan4, and each new 25.12 point release — the
  floor moves only when the minimum supported release moves, never with a branch snapshot.

## Order and gates

| Step | Depends on | Gate |
|---|---|---|
| U0 | — | compile gate red on a broken `.uc`, and on an interpreter that is not the pinned build; package installs in the VM (U3) |
| U1 | U0 | helper returns true values in CI |
| U2 | U0 | VM suite green; probes agree with their shell predecessors |
| U3 | U2 | same `uci show` from both renderers on the VM matrix; a killed run leaves no residue |
| U4 | U3 | VM enrollment with a plan payload |
| U5, U6, U7 | any time | per-unit "done when" above |

Rollback at every step is switching back: the shell renderer and each shell daemon
stay in the tree until their replacement has passed its gate on hardware.

## Not in this roadmap

Rewriting `conwrt-lite` or any stock-firmware and bootloader path (stock firmware has
no ucode); ucode for anything cryptographic; a new health-check daemon (ADR-0016);
removing Python from the router.

## Measures

- Lines of on-device shell, by the survey's table above (today ~10,600 in files,
  ~2,250 rendered as raw shell).
- Sites that read JSON as text (today 14).
- `.uc` files exercised by a host test in CI, over all `.uc` files (today 2 of 3, in the
  `ucode` workflow: the spike's `apply.uc` and `status.uc`; the nr7101 patcher is compiled
  by the gate and run by nothing).
