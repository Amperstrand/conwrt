# ADR 0017: ucode as Conwrt's on-device execution layer

Status: accepted (owner, 2026-12-25; scope is OpenWrt 25.x only) · Reversible —
reopen triggers in "Open questions"
Amended 2026-12-25: floor corrected after the first hardware run — the release
interpreter is older than the branch commit first named, and has no `throw`.
Date: 2026-12-25
Scope: what runs on the router to apply a plan or read state. Host planners, the
Rust agents and first-boot scripts are named only to say what does not change.

Evidence: [the ucode spike](../spike-ucode.md) and its prototypes in
[`spikes/ucode/`](../../spikes/ucode/README.md). Plan of work:
[ucode-roadmap.md](../roadmap/ucode-roadmap.md). First hardware run:
[BENCH-BASELINE-2026-12-25.md](../ucode/BENCH-BASELINE-2026-12-25.md).

## Context

Every path by which conwrt configures a router ends in BusyBox shell text that the
host rendered: `ssh … sh -s` over stdin, uci-defaults baked into an image, or ubus
JSON-RPC that drops every `ShellCommand` op by default. The on-device Rust agent
applies a shell script too. Across the presets there are 314 `ShellCommand` ops
against 102 `UciSet` ops, and the survey of on-router code counts about 10,600 lines
of shell in 31 files plus about 2,250 raw shell lines rendered by presets.

That shape produces the bug classes conwrt's own rules are written against:

- quoting: one `sh_quote` helper, nine hand-inlined copies, and the `$_host` incident
  that wrote a literal string as the LAN address (`docs/gotchas.md`);
- verification hand-written in shell at roughly ten sites, and absent from the
  Python apply path itself;
- JSON read with `grep`, `sed` and `awk` at fourteen sites, plus a JSON parser of about
  130 lines written in awk; one of the fourteen, the jq-less `json_get()`, returns an
  empty string for every string value;
- state read back as text (`echo k=$(…)`), so the host parses words, not values.

OpenWrt itself has moved: 8 `.uc` files in the 24.10 core tree, 39 in 25.12, 44 on
main. On 25.12 `netifd` depends on ucode and its `fs`, `ubus`, `uloop` and `uci`
modules, so the interpreter is already in every image conwrt targets, and firewall4
is the reference for how to structure and test a ucode program.

## Decision

Conwrt's on-device execution layer is ucode.

1. Plans and probes cross the SSH boundary as JSON and are executed by one ucode
   program that enforces the house rules as engine behaviour: a clean baseline (a
   config carrying staged changes is refused), value readback before and after
   commit, process starts as argv rather than shell strings, and one JSON report.
2. Shell remains for first-boot scripts (OpenWrt sources `/etc/uci-defaults/*` as
   shell), for the deadman switch, for the explicitly typed escape hatch and for
   command checks. The report counts both of the last two.
3. Host planners stay Rust and Python. `conwrt-agent` and `conwrt-provision-agent`
   stay Rust: anything that verifies, decrypts, or must also build for an MCU is not
   written in ucode.
4. The floor is the interpreter OpenWrt 25.12 **release** images ship — oldest
   observed `2026.01.16~85922056`, measured on a 25.12.6 unit on 2026-12-25
   ([baseline](../ucode/BENCH-BASELINE-2026-12-25.md)) — with the `fs`, `ubus`,
   `uci` and `uloop` modules. It is pinned in `scripts/ucode-toolchain.json`, and
   CI compiles every `.uc` file against it. The `openwrt-25.12` branch head is
   newer than the release and is not the floor: images built from the branch carry
   `2026.07.09~b885dd0f`, and that interpreter has a `throw` statement the release
   lacks. A file that needs any other module declares it as a package dependency.
   Nothing bundles an interpreter.
5. Every `.uc` file is compiled in CI against that interpreter and tested on the
   host with mocks and fixtures, the way firewall4 tests its ruleset compiler.
6. No new ash daemons. Where OpenWrt or its feeds already ship the daemon, conwrt
   uses it (mwan3 per ADR-0016, wwand per ADR-0014). Where conwrt must own one, it is
   ucode.

## Consequences

- For uci values the rendering stops being a second language for values to be
  mangled in. The `$_host` class cannot occur there, because there is no quote for a
  `$` to hide inside. Shell ops and command checks keep every shell risk, which is
  why they are typed and counted.
- The house rules for uci move from prose in AGENTS.md into one tested program.
- A dry run stops being shell a human can read. It needs an `--explain` renderer.
- One plan is one transaction. Multi-phase plans are split on the host.
- conwrt gains a dependency on an interpreter it does not ship and cannot patch. An
  upstream defect, such as the exit-time SIGSEGV on wwand stop (issue #1011), becomes
  conwrt's defect.
- The release interpreter trails the branch. A construct added upstream after the
  release — `throw`, for one — is unavailable on a stock image until the next 25.12
  point release; the compile gate is what says so, before a unit does.
- Reviewers need to read ucode. The language is small, but it is new to this repo.

## Alternatives considered

- **Keep rendering shell.** Zero new dependencies, and it works today. It keeps every
  bug class above, and each fix is another per-site patch.
- **Execute typed ops natively in a Rust agent.** No scripting language at all. It
  costs a static binary per architecture against zero bytes for a program every image
  already interprets, and it does not help the probes and daemons that are not the
  agent.
- **An rpcd ucode plugin.** The right shape for a status API with a consumer. conwrt
  has none yet; revisit when a LuCI app or an on-device `conwrt status` needs one.
- **Lua or Python on the device.** Neither is in a default 25.12 image; Python on the
  router is already the heaviest thing conwrt installs.

## Open questions

Each is a trigger to reopen this decision:

- The pinned interpreter cannot host the applier or the probes on real hardware
  without a defect in ucode itself.
- A 25.12 release ships an interpreter older than the pinned one.
- Start-up cost of the interpreter on MT7621-class hardware makes first boot or
  hotplug scripts noticeably slower than ash. Not measured; firewall4 runs on every
  boot.
- The exit-time SIGSEGV (#1011) turns out to affect one-shot programs too.
