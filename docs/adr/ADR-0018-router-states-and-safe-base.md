# ADR 0018: Router states and the safe base

Status: accepted (owner interview 2026-12-25) · Reversible — reopen triggers in
"Open questions" · Scope: OpenWrt 25.x only. D7 is a recorded interpretation and
still waits for the owner's confirmation (the first open question).
Date: 2026-12-25
Plan of work: [state-fabric-roadmap.md](../roadmap/state-fabric-roadmap.md) (S0–S5).
Neighbours: [ADR-0006](ADR-0006-desired-state-profiles.md) (profiles),
[ADR-0010](ADR-0010-labgrid-boundary.md) (labgrid),
[ADR-0013](ADR-0013-trust-on-first-boot.md) (first contact),
[ADR-0017](ADR-0017-ucode-on-device-layer.md) (on-device execution).

## Context

**The ask.** The owner's framing, verbatim: *"put any router into any state to test
anything or act as anything"* and *"having the ability to put any router into any
configuration would be really useful for us when testing tollgate with prta"*. Trusted
boot is not wanted for routers any time soon. Of the state a router sits in between
tests: *"a default mode that routers get placed into that is safe"* and *"the default
state that a router comes up in is as a safe mode that we can start the provisioning
process from"*.

The first consumer is TollGate testing with PRTA (physical-router-test-automation,
`docs/PROVISION-PRTA.md`); TollGate is the router-side business conwrt integrates,
never implements (ADR-0007). A test needs a router in a known role when it starts — a
TollGate device under test (DUT), a captive portal, a simulated upstream, a client on
an access point — and needs the router back in a known state when it ends.

**What exists today.** Each item below was read at `master` on 2026-12-25.

*State vocabularies.* Eleven enumerations of the states a router, a bench port or a
run can be in, and they do not agree. `scripts/conwrt/seat.py` says it reports in the
`docs/DEVICE-TRANSITIONS.md` vocabulary, and three of its five verdicts are not in
that table.

| Where | What it enumerates |
|---|---|
| `docs/DEVICE-TRANSITIONS.md` §1 | `off`, `dark`, `uboot`, `recovery`, `stock`, `openwrt-fresh`, `openwrt-adopted`, `wedge` |
| `RouterStates` in `scripts/router_probe.py` | `off`, `uboot`, `openwrt_booting`, `openwrt_failsafe`, `openwrt_running`, `glinet_stock`, `linksys_stock`, `unknown` |
| `RouterState` in `crates/conwrt-probe-core/src/state.rs` (the port of the line above; removed 2026-12-30 as a dead duplicate — the `DeviceState` row below is the live Rust classifier) | the same eight |
| `DeviceState` in `crates/conwrt-core/src/state.rs` | `off`, `unreachable`, `uboot-recovery`, `openwrt`, `ssh-only`, `stock-vendor`, `unknown` |
| `scripts/discover_states.json` | `dark`, `methodology-unverified`, `v6-alive`, `v4-candidate`, `banner-up`, `stack-alive`, `shell-candidate` |
| `scripts/conwrt/seat.py` | `off`, `dark`, `l2-alive`, `alive`, `unprobed` |
| `next_action` in `scripts/conwrt/bootlisten.py` | `no-frames`, `v6door`, `alias-probe`, `dhcp-adopt`, `vendor-fallback`, `capture-longer` |
| `State` in `scripts/flash/context.py` | the flash state machine: detecting, uploading, rebooting, the bootloader, one stage set per method |
| `ConsoleState` in `crates/conwrt-serial/src/rescue.rs` | `Silent`, `UbootPrompt`, `Booting`, `LinuxAlive`, `Livelock`, `PreUbootStall` |
| `DeviceState` in `crates/conwrt-serial/src/recovery.rs` | `Healthy`, `WedgedLivelock`, `ConsoleWentQuiet`, `Unreachable` |
| `conwrt profile check`, `apps/conwrt-cli/src/profile_json.rs` | `declared`, `differs`, `refused`, `error` |

*The proposal that did not finish.* `docs/DEVICE-TRANSITIONS.md` (2026-09-22) proposed
the remedy: one vocabulary, resources declared per flash method, and a transition
that refuses to run when its resources or its envelope are missing. It is still
marked a proposal. Its data half landed: all 67 flash-method entries on the 29 models
in `models/*.json` carry `resources_required` and `envelope`,
`schemas/model.schema.json` restricts both to enumerated values, and
`tests/test_transition_annotations.py` fails when one is absent. Its refuse-in-code
half did not: no run-time code in this repository reads either field. Refusal exists
as prose a reader has to apply (`AGENTS.md`, `prompts/brick-risk-audit.md`), as flags
kept by hand per tool (`reset_allowed` in `scripts/bench_adopt.py`), and once as a
mechanism: in that same file, `stage_envelope` verifies a recovery envelope and
returns a receipt, and `stage_reset` refuses to run without one. That is the shape
D7 generalises.

*The configuration side.* The 1.x registry has 51 presets (`scripts/use_cases/`): 28
marked `tested`, 17 `untested`, 6 `experimental`. `profile.v1` (ADR-0006) declares
what a router should be, and `conwrt profile check` returns one verdict for it.
`provision.v1` (`docs/PROVISION-V1.md`) delivers a profile as a sealed, fleet-signed
envelope and applies it behind a deadman.

*The ingredients of a base state, none of them a default.* An image can bake the
rogue-DHCP triple (`StepKind.DHCP_DISABLE`), our public key (`StepKind.SSH_KEY`), a
password (`StepKind.PASSWORD`) and a management address derived from the unit's MAC
(`StepKind.LAN_IP_MAC_HASH`, the default `lan_ip_mode`). The sysupgrade overlay
(`scripts/profile/overlay.py`) writes the triple and the key and no wireless
configuration at all, so after a flash a unit can come up with the stock open access
point until something configures the radio. Two management access points exist and
differ: the image builder's opt-in `mgmt_wifi` step (`scripts/profile/wifi.py`) gives
the network its own bridge and subnet but sets `encryption='none'`; the
`fleet-identity` preset (`scripts/use_cases/fleet_identity.py`) encrypts with a
derived key but attaches its access point to `lan`, is opt-in, is untested, and skips
the access point without a word on a unit that has no radio. Checks are per path and
per step: `scripts/bench_adopt.py` ends with a `verify` stage of four facts,
individual steps read back what they wrote, and `conwrt profile check` compares a
device with one profile. No profile declares a base state, and nothing answers "is
this unit in state X" for the unit as a whole.

*Registries.* Unit state is recorded in four or more places: the bench registry's
device dossiers (`AGENTS.md`, "Lab Single Source of Truth"), the labgrid seed file
that places are derived from, PRTA's own inventory, and this repository's local
`data/inventory.jsonl`.

*The bench gets a known state the expensive way.* `tests/bench/conftest.py` puts a
router on each scenario's baked image — "each scenario is a flash away" — because
runtime changes wedged the box it was written for. On the COVR-X1860 a recovery flash
boots in about seventeen minutes on the dual-image path
(`models/dlink-covr-x1860-a1.json`). `scripts/bench_tollgate.py` maps the QEMU
TollGate test onto the bench, works out the switch port from the place name, and
installs with `opkg`.

## Decision

Eight rulings, in the owner's words where the record keeps them.

**D1 — Both layers are declared; the config layer is automated first.** A router's
state has two layers: what it is configured to do, and what it boots. Both are
declared from day one. The config layer — putting a role on a unit and taking it off
— is automated first. Boot-media transitions keep running through the per-species
runbooks that exist, behind the same verb as the config layer, and each is declared
with a risk class and a time budget.

**D2 — Converge to the declared state after every test.** Whatever a test does to a
unit, the run ends by converging the unit back to the safe base. A lesson from the
reviews that preceded the interview stands behind this: *a reboot is not a reset on a
router*. What a test commits lives on the overlay and survives the reboot, so
restarting a unit hands the next test every change the last one made. Convergence is
a readback and a reconciliation, never a power cycle. A from-flash drill per species
is an acceptance gate, not a per-test step: it proves once that the species can be
brought back from flash, and no test pays for a flash to get a clean start.

**D3 — The safe base is the default state.** It is the state every unit boots into
and returns to, and the state provisioning starts from. It is a set of checked
invariants, not a procedure: any path that gets a unit there serves, and what this
ADR fixes is the check that proves the unit is there.

1. **An always-on, isolated management SSID.** Its own interface and subnet, with a
   DHCP server on that subnet; encrypted with a key derived for the unit; never
   bridged into the LAN. It yields on a radio that a station or mesh role needs. The
   owner's wording allows both and either: *"mgmt wifi ssid with dhcp and/or a
   management vlan with dhcp"*. A species without a radio meets the reachability
   invariant in the wired form, a management VLAN with DHCP.
2. **Our public key**, in root's `authorized_keys`.
3. **A derived root password** — not blank, and not a literal chosen per image.
4. **The rogue-DHCP triple** on the LAN side: `dhcp.lan.ignore='1'`,
   `dhcp.lan.ra='disabled'`, `dhcp.lan.dhcpv6='disabled'`.
5. **A deterministic management address** on the wired side.
6. **The IPv6 link-local door**, which answers from boot whatever the IPv4
   configuration is.

The DHCP server of the first invariant runs on the management subnet and nowhere
else. A management VLAN counts only where the unit is that segment's one DHCP
authority; on a shared segment or a bench management VLAN the segment's authority
serves DHCP and the unit's LAN side stays disarmed (`AGENTS.md`, "Rogue-DHCP
Discipline").

A second lesson from the reviews follows from the list: **an unprovisioned router is
never a fresh OpenWrt with a blank root password and DHCP on.** That unit is an armed
rogue with an open door (`AGENTS.md`, "Rogue-DHCP Discipline";
`scripts/conwrt/device_credentials.py`). An unprovisioned router is one that sits in
the safe base and has not been given a role.

The check is what makes the base safe. After a transition, and after a boot, a
**post-flight** reads the device and reports every invariant in one JSON document.
Nothing is called converged on the strength of the commands that were sent.

**D4 — In the safe base, WAN is a DHCP client.** Its state is then known rather than
assumed. Forwarding is off by default until a test or the provision step asks for
it. Packages come from the bench artifact channel.

**D5 — The bench registry is the single authority for unit state.** A unit's
lifecycle becomes a closed list. The labgrid seed file, any `lab.yaml` copies and
PRTA's inventory are generated from the registry, and are no longer written by hand.

**D6 — The control plane is bench-only and hash-pinned in version 1.** A state
bundle is the `provision.v1` envelope plus a `profile.v1` profile. Version 1 relies
on hash pins for what a state names, its image and its artifacts. The envelope
itself is already signed: the `provision.v1` agent verifies the fleet signature
before it opens anything (`crates/conwrt-provision/src/envelope.rs`). Signing
switched on later would mean signing the state bundle's hash pin with that same
key. One Ed25519 fleet key. No Nostr keys on routers. No trusted boot.

Bench-only: the control plane runs on the bench, as `provision.v1` does on its
isolated VLAN. Hash-pinned: a state names its image and its artifacts by content
hash, and a pin that does not match fails loudly and says how to re-fetch.

D6 is about the control plane: how states are carried to units and checked.
`ap-nostr-id` and `vpn-node` are two untested role presets that place an
operator-supplied Nostr key on a unit as part of a role. Whether they stay on the
role list is not decided here.

**D7 — Unattended transitions.** The owner chose "everything behind a deadman". What
follows is a **recorded interpretation, flagged to the owner** (the first open
question): unattended transitions are permitted for every species and every
transition *when the mechanical envelope is complete*. Config class: a deadman plus
counted escape hatches. Boot-media class: additionally a recovery ladder with no
empty rung, backups, tested observation channels, and auto-reboot watchers killed
first. A deadman heals a wedged config; it cannot undo a bad flash. Where a rung is
empty the transition stays owner-timed — a person decides when it runs and watches
it run.

The envelope is not new prose. Each element is a rule that exists today and is
followed by reading; D7 turns it into something a program checks before the
transition starts:

| Envelope element | The rule it mechanizes |
|---|---|
| deadman | `AGENTS.md`, "Network-Gear Config Discipline": a self-reboot armed before any commit and reload |
| counted escape hatches | `AGENTS.md`, "Escape-Hatch Discipline" rule 1: fewer than two verified doors means stop |
| recovery ladder with no empty rung | `AGENTS.md`, "Brick-Zone Audit"; `docs/DEVICE-ONBOARDING-PLAYBOOK.md`, P2 |
| backups | `AGENTS.md`, "Decode Before Probe" gate 2: backups exist; the playbook's P1 |
| tested observation channels | `AGENTS.md`, "Irreversible Write Discipline" rule 6 |
| auto-reboot watchers killed first | `AGENTS.md`, "Brick-Zone Audit" |

The onboarding playbook already says where unattended operation comes from: the
owner's decision log, with anything not covered attendance-gated by default
(`docs/DEVICE-ONBOARDING-PLAYBOOK.md`, P11). Until the owner confirms this
interpretation, an unattended run stays within what the decision log already allows.

**D8 — First proof on the case-sealed D-Link COVR-X1860.** Any state to a TollGate
DUT, several cold boots converged, a power-cut soak, one recovery drill
(`models/dlink-covr-x1860-a1.json`). The species is case-sealed and has no serial
console, so it is where the safe base has to work with nobody holding a cable.

### The model

- **Config layer.** `safe-base` plus role deltas: `tollgate-dut`, `prta-client`,
  `upstream-sim`, `captive-portal` and the rest. A role delta is today's preset or
  `profile.v1` profile, written as its difference from `safe-base`. Some roles
  contradict an invariant by nature — a captive portal serves DHCP on its own
  isolated segment, a router role forwards — so a delta has to be able to say which
  invariant it suspends, and converging back restores it. How a delta says so is
  designed with the first deltas. The public key and the root password are the
  exception: the owner's word for them is "always", and no delta removes them.
- **Firmware and boot layer.** `stock`, `fresh` (OpenWrt from a pinned image),
  `initramfs`, `bootloader`, `wedged`, `dark`. The config layer exists only on a
  unit that runs OpenWrt.
- **One verdict** for "is this unit in state X": `declared` (read, and every
  declared value matches), `differs` (read, and at least one value does not),
  `refused` (not compared, for a reason the report names), `unknown` (not read).
  `conwrt profile check` already reports the first three, and `error` for a run that
  could not compare.
- **Transitions as data, per model.** This finishes what `docs/DEVICE-TRANSITIONS.md`
  started: the code refuses a transition whose `resources_required` or `envelope` is
  missing or not satisfied. Each transition carries its class (R, C, B or X), its
  expected time, its preconditions and its recovery ladder. D7 names two of the four
  classes: C is the config class and B the boot-media class. The direction record
  does not expand R and X; the roadmap's S2 fixes the meaning of all four in the
  table's schema before the first table is written.
- **One verb.** `conwrt state <unit> <state>` plans and, gated, executes. Every test
  ends by converging back to `safe-base`.

### Defaults taken without a question

The owner may overrule any of these:

- Patterns are borrowed from two sibling research lines inside the organisation,
  both named in the private direction record: the Kali line, the public repository
  `Amperstrand/kali-live-headless`, and the Seedling line, an internal boot-security
  line that is not public. Their code is on local-only branches and is not copied
  until it lands and is pinned.
- Test-defined state — a wallet, a mint pin, a portal session — stays in PRTA.
- labgrid keeps acquisition (ADR-0010). There is no new lease system.

### Patterns to borrow, not code

- From the Kali line: "mode" as a versioned state assignment with rollback; a
  guarded destructive action (proof of identity, a denylist, nothing mounted, a
  typed bypass, a full readback); the honesty tooling, as the post-flight on the
  device; later, the bench controller as one reproducible image.
- From the Seedling line: pins in two layers that fail loudly and name the re-fetch
  recipe; a provenance header on every result; a golden state tree for each state,
  meaning a configuration tree pinned by hash; build it twice, so that the image
  bake and adoption render the same configuration; one board contract; a host-wide
  slot lock, the unit still being acquired through labgrid.

## Consequences

- A test names a state and gets a verdict: `conwrt state <unit> <role>` before it,
  `conwrt state <unit> safe-base` after it. TollGate tests with PRTA stop depending
  on what the previous lane left on the unit.
- "A unit that boots" comes to mean a unit an operator can reach — on the management
  SSID where the species has a radio, on its wired address and on the link-local —
  with nobody having run a script. The blank-password audit in `scripts/conwrt/device_credentials.py` stays
  as a guard for units found in the old state; it is no longer the expected start.
- Every path that produces a configured unit has to end in the safe base: the image
  bake, the sysupgrade overlay, adoption and the provision payload. The two existing
  management access points become one that is both isolated and encrypted.
- `[password] mode = "key-only"` (`config.example.toml`) leaves a unit with a blank
  root password, outside the safe base. S1 of the roadmap either removes the mode or
  makes it an explicit, recorded deviation.
- The post-flight is an on-device program, so the safe base waits for the ucode
  probe layer (U2 in `docs/roadmap/ucode-roadmap.md`) and inherits ADR-0017's
  dependency on the interpreter the image ships.
- D7 and D8 together put unattended boot-media writes on a case-sealed unit with no
  serial console — the setting of the close calls of 2026-10-14 and 2026-10-15
  (`AGENTS.md`, "D-Link Recovery Flashing": a recovery server that serves one
  request, slow dual-image boots, baked keys that go stale). The envelope has to be
  mechanical before S3 runs unattended on that species.
- The registry work is not conwrt's alone: every lane that holds a copy has to
  agree before its copy is generated (S4).
- Scope is OpenWrt 25.x only. A species still pinned to 24.10
  (`docs/DEPRECATION-24.10.md`) is out of this decision until it moves.

## Alternatives considered

- **Declare the config layer only, and leave boot media as runbooks.** Less to
  declare up front. A boot-media transition would stay outside the verb, with no
  risk class, no time budget and no single place that refuses it — the state
  `docs/DEVICE-TRANSITIONS.md` has been in since September. Rejected (D1).
- **Start every test from a fresh flash.** Gives a state that is known because it
  was just written, and it is what the bench does today. It costs a flash per test
  — on the COVR-X1860 about seventeen minutes before the test starts — and it wears
  the flash. Rejected as a per-test step (D2); kept as an acceptance gate per
  species.
- **Trusted or measured boot.** Would let a test verify what the unit booted. The
  owner does not expect to need it for routers any time soon. Rejected (D6).
- **A new lease system for units.** labgrid already owns acquisition and places;
  conwrt must not duplicate it (ADR-0010). Rejected.
- **A new bundle format.** `provision.v1` already carries a profile in a sealed,
  signed envelope. Rejected: the state bundle is that envelope plus a profile (D6).
- **A management SSID switched on when needed.** Cheaper on the radio. The SSID is
  the door used when nothing else about the unit is known, and switching it on
  needs a door that already works. Rejected: it is always on (D3).
- **WAN with internet egress by default.** Convenient for installing packages. A
  unit that can reach the internet is a variable no test declared, and its packages
  then depend on an uplink the bench does not control. Rejected (D4): WAN is a DHCP
  client, forwarding is off, packages come from the bench artifact channel.

## Open questions

Each is a trigger to reopen this decision.

- **The owner's confirmation of the D7 interpretation.** D7 is written as recorded,
  not yet as confirmed. If the owner narrows it — fewer species, fewer transition
  classes, or nothing unattended on boot media — D7 reopens, and the roadmap's gate
  for unattended runs on hardware moves with it.
- **Where the fleet salt lives, and how it rotates.** Every derived credential in the
  safe base comes from it: the root password, the management key and the
  `provision.v1` device key. The v1 derivation is frozen and units in the field
  compute their root password with it (`crates/conwrt-core/src/identity.rs`), and
  `docs/PROVISION-V1.md` makes a rotation a new domain. A rotation therefore visits
  every unit. The owner ruled on 2026-12-25 on two things: the fleet salt can live
  on the `ai-legion` build host under `/etc` for now, and device keys are derived
  from the salt plus a device identifier through BIP-85, in the
  `Amperstrand/BIP85KMS` project. The first is a temporary departure from
  `docs/PROVISION-V1.md`, which says to keep the salt offline and SOPS-encrypted.
  What follows is the accompanying plan, not the ruling: the derivation ships as a
  new version, so that units in the field keep their credentials until they are next
  adopted, and so that no device holds the fleet salt. No device holding the fleet
  salt is a target, not a fact today. v1 is the only derivation a device computes
  itself: the `fleet-identity` preset interpolates the salt into the shell that does
  it (`scripts/use_cases/fleet_identity.py`), and that preset is delivered by first
  boot and by SSH alike (`configure_via` defaults to `both`), so the salt reaches
  the device. Rotation and backup of the fleet salt remain open. A planned
  rotation, or a compromise, reopens D3 and D6.
- **How the image bake delivers per-unit credentials once the salt stops travelling
  to the device.** Under the new version the host derives them, and each unit's own
  have to reach it in its image or at adoption. `provision.v1` does this for its
  device key, which is derived host-side and injected with the agent config at
  flash or adoption (`docs/PROVISION-V1.md`). A path that produces a unit without
  its credentials leaves it outside the safe base, which reopens D3.
- **What happens to a unit when provisioning fails.** The deadman reverts the unit
  to the state before the apply, which is the safe base whenever the transition
  started there. A failed transition that starts somewhere else has no such
  guarantee. The first such failure on hardware reopens D2 and the D7 envelope.
- **Per species, that the stock open access point is closed.** The overlay writes no
  wireless configuration, and a first-boot script can run before the radio's
  configuration exists (`scripts/use_cases/fleet_identity.py`). A species whose
  first boot cannot close the stock open access point reopens D3 for that species:
  its units would sit outside the safe base between first boot and adoption.
- **Whether the artifact channel is ready on hardware.** D4 sends packages through
  the bench artifact channel. The one conwrt has today is the `provision.v1`
  artifact store, whose steps `docs/PROVISION-V1.md` records as run in the QEMU
  end-to-end test only; a physical unit and a squashfs image are still owed. If
  that has not happened by S3, the package source of D4 is decided again rather
  than improvised.
