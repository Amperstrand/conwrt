# State Fabric Roadmap (S0–S5)

Status: proposed · Decision: [ADR-0018](../adr/ADR-0018-router-states-and-safe-base.md)
(accepted, owner interview 2026-12-25) · Scope: OpenWrt 25.x only. Items are
dependency-ordered; each names its "done when".

Puts any router into a declared state on demand and returns it to the safe base
afterwards. The decision, the vocabulary and the reasons are in ADR-0018; this file
is the order of work. The S-numbers are this programme's. They are not the S-steps of
`docs/plans/prta-transition-plan.md`, which is the venue migration.

## Where the work is

| Step | What is there today |
|---|---|
| S1 | The ingredients of the safe base, none of them a default: the step kinds `DHCP_DISABLE`, `SSH_KEY`, `PASSWORD` and `LAN_IP_MAC_HASH` in `scripts/profile/plan.py`; the sysupgrade overlay in `scripts/profile/overlay.py`; an open management access point in `scripts/profile/wifi.py` and an encrypted one on `lan` in `scripts/use_cases/fleet_identity.py` |
| S2 | `conwrt profile check` returns a verdict for one profile (`apps/conwrt-cli/src/profile_json.rs`); 67 flash-method entries on 29 models carry `resources_required` and `envelope`, which no run-time code reads |
| S3 | No `conwrt state` verb. `scripts/bench_tollgate.py` drives one bench and the `opkg` path; boot media is a set of per-species runbooks |
| S4 | Unit state recorded in four or more places (ADR-0018, Context) |
| S5 | The COVR-X1860 recovery path and its timings in `models/dlink-covr-x1860-a1.json` |

## S0 — Direction (this step) · first

ADR-0018 and this roadmap, from the owner's interview of 2026-12-25.

Depends on: the interview.

Done when: both files are on `master`, and the D7 interpretation is on record as an
open question for the owner.

## S1 — Safe base as the default, plus its post-flight

Depends on: U2, the probe layer, in [ucode-roadmap.md](ucode-roadmap.md), and the
fleet-keys work in `Amperstrand/BIP85KMS` and conwrt. The post-flight is a read-only
check run on the device that reports the safe-base invariants as one JSON document,
which is the shape U2 builds; this step is its first customer. The root password and
the management key are derived from the fleet salt, and no device holding the salt
is a target of that work (ADR-0018, open questions). Their replacement — per-device
keys from the fleet key service, set at adoption — is proposed in
[ADR-0019](../adr/ADR-0019-per-device-keys.md), whose decisions are the owner's and
are still open; the password and management-key invariants of this step wait on
them. The invariants and the host side can be written while both land. The step
cannot finish before they do.

- The invariants of ADR-0018 D3 become what every path that produces a configured
  unit ends with: the image bake, the sysupgrade overlay, adoption and the provision
  payload.
- One management SSID replaces the two access points: isolated, as the `mgmt_wifi`
  step's is, and encrypted with a derived key, as `fleet-identity`'s is.
- `[password] mode = "key-only"` (`config.example.toml`) leaves a unit with a blank
  root password, outside the safe base: this step either removes the mode or makes
  it an explicit, recorded deviation.
- The post-flight on the device, and the host side that runs it after every
  transition and after every boot.

Done when: on the VM and on one physical species on OpenWrt 25.x, a unit from each
path reads `declared` for every invariant; a unit with one invariant deliberately
broken reads `differs` and names it, on an isolated DUT bay — a unit with an
invariant broken may answer DHCP where it should not (`AGENTS.md`, "Rogue-DHCP
Discipline"); and the image bake and the SSH path render the same configuration for
the invariants.

## S2 — State verdict and per-model transition table, read-only first

Depends on: nothing in this roadmap. It can run beside S1.

- One verdict — `declared`, `differs`, `refused` or `unknown` — for "is this unit in
  state X", on both layers.
- A transition table per model in `models/*.json`: each transition with its class
  (R, C, B or X), its expected time, its preconditions and its recovery ladder.
  `make validate-models` refuses a transition that lacks one of the four. The schema
  absorbs the keys that stand in for parts of that row today, on one flash method
  each — `risk`, `doors_kept`, `rollback` and `backup_required`.
- The mapping from the probe-time classifications (the table in ADR-0018, Context)
  onto the six names of the firmware and boot layer.

Nothing in S2 writes to a device.

Done when: the verdict exists for both layers and has been read correctly from units
known to be in each state it names, and every model's transition table validates.

**What landed (the read-only half, PR #1463).**

- The verdict on both layers, in the four names, in `conwrt profile check --json` under
  `layers.config` and `layers.boot` (`apps/conwrt-cli/src/profile_json.rs`; the boot
  layer's classifier is `crates/conwrt-core/src/boot.rs`, a pure function over read-only
  evidence). The specification — inputs, the condition for each answer, the classes R, C,
  B and X, and the mapping of the eleven probe-time enumerations onto the six names — is
  [STATE-VERDICT.md](../STATE-VERDICT.md). `profile check` asks the boot layer one
  question (is this unit `fresh` for the model, on its pinned release); the other five
  names are the probe layer's to read.
- A transition table in every `models/*.json`: 29 models, 125 rows — one per flash method
  (67) plus `converge` and `apply-role` on every model (58). By class: R 1, C 46, B 7,
  X 71. `make validate-models` refuses a row that lacks its class, expected time,
  preconditions or recovery ladder; a row whose rung names, of the nine door kinds the
  record can show, a door the model's record does not carry; a rung that claims a door
  proven through a method the record does not mark tested; a class B row whose method is
  not marked tested or whose ladder has no proven rung; a config row on a species whose
  record holds fewer than two escape hatches; and a row that is X without a reason the
  table names, or not X with one. A door the record cannot show is a rumor in the table
  (which of the five, and what would ground each: [STATE-VERDICT.md](../STATE-VERDICT.md)).
  The format is in [DEVICE-TRANSITIONS.md](../DEVICE-TRANSITIONS.md) §3.
- The four standing-in keys are absorbed, each fact in one place: `risk`, `doors_kept`
  and `rollback` migrated into their rows; `backup_required` derived, in its one reader,
  from the transition's precondition. `resources_required` and `envelope` stay on the
  flash methods, joined to their row by `via`.
- 35 unknown times and 14 unknown rungs, each an explicit value that names the bench
  read resolving it, each forcing its row to class X. That is why 71 rows are X: every
  `sysupgrade` (no model records the time of the whole transition; until one is timed and
  banked species-level in `tested_hardware`, the row stays X), 45 rows on a method the
  record does not mark tested, 33 with no proven rung, the two config rows on each of six
  species whose record holds one escape hatch, and one known-broken method. Before the
  review of PR #1463 the census read R 1, C 58, B 22, X 44; the bar for B and the hatch
  count are the conservative reading of D1 and D7 and are the owner's to reverse.
- Revised by the follow-up to the second review (PR #1465): the WS-AP3915i's TFTP boot
  of the initramfs is R, not B (a RAM-only boot writes nothing); the LTE5388's stage-2
  `sysupgrade` — the in-RAM system made durable — has its method and row, so every
  species that ends in the in-RAM system has its leg to a durable one. 68 method entries,
  126 rows: R 2, C 46, B 6, X 72. `writes: "nothing"` is refused on a row that ends in
  `fresh` or `stock`; the `via` of an ungrounded door names a vendor or recovery method;
  the x86 VM's serial console (`ttyS0`, the x86 image's default) is recorded as
  conditional — a door only when the VM is started with an interactive serial backend,
  which conwrt's fixture does not do — so it is named and not counted as a hatch.

**What a bench lane owes** (under the envelope; this lane touched no unit). The unit
reads are listed with model, state and door in [STATE-VERDICT.md](../STATE-VERDICT.md),
"What remains": `layers.boot` read `declared` from a unit known `fresh`, `differs`
naming `initramfs` from a unit known to run from RAM, `unknown` from a collector answer
with no root read; `layers.config` read on all four from the COVR-X1860 and the VM; and,
for the tables, the time of a `sysupgrade` per model — timed on a unit and banked
species-level in that model's `tested_hardware`, which the row's `source` then cites —
the method run on hardware where the record does not mark it tested, one door exercised
end to end on each model with no proven rung, the door that answers after a failed write
on each row with an unknown rung, and a second escape hatch recorded for the six species
that hold one. The gate below is not met until those are
banked.

## S3 — The gated transition verb

Depends on: S1, S2, `provision.v1` (`docs/PROVISION-V1.md`).

- `conwrt state <unit> <state>`: plans, and executes when the gates pass.
- The config layer first: converge onto a role delta and back to `safe-base` on the
  COVR-X1860, behind the deadman.
- Boot media behind the same verb: the existing per-species runbook, run unattended
  only when the D7 envelope is complete. Where it is incomplete, each missing item
  is named and the transition is refused for unattended use and offered as an
  owner-timed runbook (ADR-0018, D7).
- A state bundle is the `provision.v1` envelope plus a profile.

Done when: on the COVR-X1860, the verb takes a unit from `safe-base` to a role delta
and back, and the post-flight reads `declared` after each leg; and a transition whose
envelope is incomplete is refused for unattended use, never planned around.

## S4 — Registry unification

Depends on: the owner's word, per lane that holds a copy.

- The bench registry is the only place unit state is written.
- Lifecycle is a closed list, refused by the registry's validator when a value is
  outside it.
- The labgrid seed file, any `lab.yaml` copies and PRTA's inventory are generated
  from the registry.

Done when: a unit's state is written once; every other copy is generated from it;
and a hand edit to a generated copy fails a check.

## S5 — First proof on the COVR-X1860

Depends on: S1, S2, S3.

The proof of ADR-0018 D8: any state to a TollGate DUT; several cold boots converged;
a power-cut soak; one recovery drill.

Done when: each of the four has run on the case-sealed unit and its evidence is
banked.

## Order and gates

| Step | Depends on | Gate |
|---|---|---|
| S0 | the owner interview | ADR-0018 and this roadmap on `master` |
| S1 | U2 of the ucode roadmap; the fleet-keys work in `Amperstrand/BIP85KMS` and conwrt; the rulings of [ADR-0019](../adr/ADR-0019-per-device-keys.md) | post-flight reads `declared` on the VM and on one physical species, from every path; image bake and SSH path render the same configuration |
| S2 | — | every transition table validates; the verdict has been read from a unit in each state it names |
| S3 | S1, S2, `provision.v1` | converge and return on the COVR-X1860 behind the deadman; an incomplete envelope is refused for unattended use and offered as an owner-timed runbook. Unattended on hardware only when the owner has confirmed D7 and the envelope is mechanical |
| S4 | the owner's word, per lane | one writable registry; every other copy generated; a hand edit to a copy fails a check |
| S5 | S1–S3 | the four proofs of D8, each with banked evidence; power cuts owner-performed or witnessed (the COVR-X1860's power is manual — `docs/DEVICE-TRANSITIONS.md` §2); the recovery drill stays attended until D7 is confirmed |

Rollback at every step is the path that exists today: the per-species runbooks,
`scripts/bench_adopt.py` and the bench's bake-per-scenario flash stay in the tree
until the verb has passed its gate on hardware.

## Not in this roadmap

Trusted or measured boot, in any form; Nostr or Blossom pointers on routers; a second
lease system; a new bundle format; anything but OpenWrt 25.x. Also out: test-defined
state (a wallet, a mint pin, a portal session), which stays in PRTA, and code from
branches that exist on one workstation, from which patterns are borrowed and nothing
else.

## Measures

The direction of each: one vocabulary answers "what state is this unit in", one
place is written, every role delta has a real test, and every transition is declared
in data.

| Measure | Today | Where it is read |
|---|---|---|
| State vocabularies | 11 enumerations | the table in ADR-0018, Context |
| Places that record unit state | 4 or more | the bench registry and its copies; `data/inventory.jsonl` |
| Presets with a real test | 28 of 51, by declared `test_status` | `scripts/use_cases/`; the README's generated status block |
| Transitions declared in data, against prose | 67 flash-method entries with resources and envelope, 32 of them with a time, none with a class or a recovery ladder, and none read at run time. Four keys that stand in for a class or a ladder are on one flash method each, as free text or a flag: `risk` and `doors_kept` (`stock-linux-mtd`, `models/zyxel-lte3316-m604.json`), `rollback` (`zte-suf-root-uimage`, `models/zte-mf286d.json`, and once more in the `backup` section of `models/zyxel-lte5388-m804.json`) and `backup_required` (`extreme-rdwr-tftp-initramfs`, `models/extreme-networks-ws-ap3915i.json`). No table declares a config-layer transition | `models/*.json`; `tests/test_transition_annotations.py`; `docs/DEVICE-TRANSITIONS.md` §3 |
