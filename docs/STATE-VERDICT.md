# The state verdict — `declared`, `differs`, `refused` or `unknown`, on both layers

Status: specified and implemented; read from no unit yet · Decision:
[ADR-0018](adr/ADR-0018-router-states-and-safe-base.md) · Roadmap:
[state-fabric-roadmap.md](roadmap/state-fabric-roadmap.md), S2 (read-only)

"Is this unit in state X" has one answer per layer, in four names
(ADR-0018, "The model"):

| Answer | Meaning |
|---|---|
| `declared` | read, and every declared value matches |
| `differs` | read, and at least one declared value does not; the report says which |
| `refused` | not compared, for a reason the report names |
| `unknown` | not read — or not read enough to name the state; the report names the read that is missing |

A fact that was not read is never filled in from another, and never
guessed: it makes the answer `unknown`. Two facts that name two states are
never resolved by preference: the answer is `refused`. `conwrt profile
check`'s v1 object keeps its own fifth word, `error`, for a run that could
not read — the ADR's `unknown`; its `layers` key carries the four names.

## The two layers

- **The config layer** — what the unit is configured to do: `safe-base`
  (ADR-0018 D3, a set of checked invariants) plus role deltas
  (`safe-base` with one delta on top; the caller names the delta). It
  exists only on a unit that runs OpenWrt.
- **The firmware and boot layer** — what the unit boots: `stock`, `fresh`
  (OpenWrt from a pinned image), `initramfs`, `bootloader`, `wedged`,
  `dark`.

Ask the boot layer first. On a unit that is not `fresh` or `initramfs`
there is no config layer to compare, and `conwrt profile check` says so by
refusing (`not_openwrt`).

## The config layer

**Inputs** — one read-only collector run over an authenticated session
(`conwrt_profiles::live::render_collect_script`), parsed by
`LiveState::parse` into `@conwrt begin … @conwrt end`:

| What is read | How | Where it lands |
|---|---|---|
| `uci export <config>` of every config the profile touches | one `@config <name>` block each; a config that is absent is `@config-missing` (a known-empty state), one that cannot be exported is `@config-error` (unreadable: a refusal) | `LiveState::uci` |
| anonymous sections | `@type[index]`, the index counting every section of that type in export order, named ones included — the way uci resolves the reference | `LiveSection::name` |
| `option` against `list` | a scalar stays a scalar, a list collects its items in order; the same key as both is a parse error, never a guess | `LiveValue` |
| `uci changes` — what is staged in `/tmp/.uci` and not committed | the `@changes` block; the values are device data and may be credentials, so the report names each config with a line count and never a value | `LiveState::staged_changes` |
| secret-like options | SHA-256 digests only, compared by digest; never a value, never shown | `LiveState::digests` |
| `DISTRIB_RELEASE`, packages, init scripts, service state, `iw dev` (only for a profile that touches `wireless`) | `@release`, `@packages`, `@init`, `@services`, `@if…` | the fields of the same names |

Anything in the output the parser cannot understand lands in
`LiveState::parse_errors`; a non-empty list is an incomplete state and is
refused, never planned against.

**The answers**, from the compiler's comparison of the profile with the
live state (`conwrt_profiles::compile`):

- `declared` — the device was read, nothing is unresolved, and every
  declared item matches: no drift.
- `differs` — the device was read and at least one declared item is
  `missing`, `different` or `unexpected`; the drift list names each.
- `refused` — not compared, or not compared whole, for a named reason:
  `staged` (uncommitted changes an apply would commit), `board_mismatch`,
  `model_mismatch`, `compile`, `placeholders`, `unresolved` (a secret
  reference nobody could resolve: nothing would be sent), `not_openwrt`.
- `unknown` — the run could not read the device: `transport`, `collector`,
  `release_disagreement` (two reads of the release file disagree).

In the object: `layers.config` is `verdict` reworded (`error` becomes
`unknown`); its `observed` is `null`, because a profile is not one of the
layer's named states — the drift list says what differs.

## The firmware and boot layer

**Inputs** — `conwrt_core::boot::BootEvidence`: what a read-only pass
gathered. Every field is `None` when the fact was not read.

| Fact | Who reads it |
|---|---|
| `authenticated`, `release` (`/etc/openwrt_release`), `release_file_read` | `conwrt profile check` over SSH (`conwrt_local_std::fingerprint`: the identity gate) |
| `root_on_ram` | `conwrt profile check`: two reads of `/proc/mounts` the collector now makes — the filesystem the root is mounted on (`@rootfs`) and whether an overlay is mounted (`@overlay`). `rootfs`, `tmpfs`, `ramfs` are RAM; any other filesystem is backed by a device; an overlay says installed whatever the root is called |
| `power_on`, `frames_seen`, `ping`, `ssh_banner`, `http_answered`, `vendor_ui`, `auth_refused`, `recovery_http`, `console_at_bootloader` | the probe layer (`scripts/router-probe.py`, `conwrt listen`, `bench_discover`) and the serial console (`conwrt-serial`) — evidence the classifiers below already produce |

**Classification** (`conwrt_core::boot::classify`) — each state by the
evidence that names it, and nothing else:

| State | Named by |
|---|---|
| `bootloader` | a bootloader prompt on the console, or a recovery HTTP server answered |
| `stock` | the vendor's firmware identified positively: its user interface answered, or it was identified another way (a vendor banner, a stock credential accepted) |
| `wedged` | a unit that answers and whose management doors do not: auth refused, an SSH banner and no session, or ICMP and nothing else |
| `dark` | power known on, and not one frame in the window |
| `fresh` / `initramfs` | OpenWrt is running (`DISTRIB_ID` is `OpenWrt` or `LEDE`) — then `fresh` when the root is on a device, `initramfs` when it is in RAM |

- Power known **off** is `unknown`: off has no name among the six ("power
  it and read again").
- OpenWrt running and no read of where the root is: `unknown`, naming
  that read. This is the difference between `fresh` and `initramfs`, and
  it is never assumed.
- A shell that answered and whose release file is not OpenWrt's names
  **nothing**: a rescue shell answers the same way as vendor firmware, and
  the record cannot tell them apart from that fact — `unknown`, naming the
  read that is missing.
- Two facts naming two states: `refused`, both named.

**The answers** (`conwrt_core::boot::boot_verdict`, for a declared state
— one of the six, and optionally a pinned release):

- `declared` — read, the state is the declared one, and — when a release
  is pinned — the unit runs it.
- `differs` — read, and the state is another of the six (`observed` names
  it), or the pinned release is not the one running (the reason names
  both).
- `refused` — the evidence contradicts itself.
- `unknown` — not read, not read enough, the unit is off, or the pinned
  release was declared and the running release was not read.

**What `conwrt profile check` asks of the boot layer.** One question: is
this unit `fresh` for the model it was given — OpenWrt, installed, and on
the model's `openwrt.release` when the model has one. The identity gate
has already confirmed OpenWrt over an authenticated session, so the run
holds `authenticated`, `release` and `release_file_read`; what it may not
hold is where the root is, and then the layer is `unknown` and says so.
The serial console and the passive probe are not read by this command;
their facts are the probe layer's to pass to `BootEvidence`.

**Where a layer cannot be read without a write, the answer is `unknown`.**
The bootloader environment is the case in point: on a model with no read
path for it (the WS-AP3915i has no `fw_env.config`; `fw_setenv` does not
work), a declared bootloader state has no read to match against, and no
verdict claims one.

## The classes R, C, B and X

A transition's class is what it writes. ADR-0018 fixes C and B (D7) and
says S2 fixes R and X; the schema states all four
(`schemas/model.schema.json`, `definitions.class`).

| Class | Meaning | Envelope |
|---|---|---|
| `R` | read-only: writes nothing to the unit — a probe, the verdict, a backup, a RAM-only boot | its ladder is empty: there is nothing to recover |
| `C` | config: writes the config layer only | a deadman plus counted escape hatches (D7) |
| `B` | boot media: writes what the next boot depends on | C's, plus a recovery ladder with no empty rung, backups, tested observation channels and auto-reboot watchers killed first (D7) |
| `X` | refused for unattended use: the row is incomplete — an unknown time, an unknown or missing rung — or its method is known-broken | it stays an owner-timed runbook (D7) |

The schema enforces the consequence: an unknown expected time or an
unknown rung forces `X`; a `B` or `C` row needs a non-empty ladder; an
`R` row's ladder is empty. `scripts/transitions_table.py` adds what a
schema cannot see (the join of rows to flash methods, door grounding
against the model's own record, PROVEN only through a method the record
marks tested) and `refusal_reasons`, the one function that says why a row
is `X`. The format is in [DEVICE-TRANSITIONS.md](DEVICE-TRANSITIONS.md)
§3.

## The mapping: the probe-time classifications onto the six names

Eleven enumerations name a router's state today (ADR-0018, Context). None
of them is the six. This is where each value lands; a value that is not a
state of the unit says so.

| Where | Value | The six names | Why |
|---|---|---|---|
| `docs/DEVICE-TRANSITIONS.md` §1 | `off` | — (not a name: `unknown`, "power it and read again") | off is not a firmware or boot state; the layer is read from a running unit |
| | `dark` | `dark` | "powered, zero frames ever" |
| | `uboot`, `recovery` | `bootloader` | a bootloader prompt or a vendor recovery mode: no operating system is running |
| | `stock` | `stock` | |
| | `openwrt-fresh` | `fresh`; config layer: **not** `safe-base` | "OpenWrt, factory defaults" — blank root password, DHCP on: an armed rogue, not the safe base (ADR-0018 D3) |
| | `openwrt-adopted` | `fresh`; config layer: `safe-base` only when every D3 invariant reads `declared` | "keys + password + bench addressing" is four of the invariants, not a verdict |
| | `wedge` | `wedged` | "alive at L2/L3 but no auth/answers" |
| `RouterStates` in `scripts/router-probe.py`; `RouterState` in `crates/conwrt-probe-core/src/state.rs` | `off` | — (`unknown`) | as above |
| | `uboot` | `bootloader` | |
| | `openwrt_booting` | — (`unknown` until it settles) | a boot in flight is not yet a state; read again at the end of the transition's time budget |
| | `openwrt_failsafe` | `fresh`; config layer: factory defaults | failsafe boots the installed image and ignores the overlay: `fresh` on the boot layer; the overlay is intact and returns on the next boot |
| | `openwrt_running` | `fresh` or `initramfs` — `unknown` without the root read | the probe confirms OpenWrt, not where its root is |
| | `glinet_stock`, `linksys_stock` | `stock` | positively identified vendor interfaces |
| | `unknown` | `unknown` | |
| `DeviceState` in `crates/conwrt-core/src/state.rs` | `off`, `unreachable` | — (`unknown`) | `unreachable` is off or dark: the power fact decides, and the passive classifier does not have it |
| | `uboot-recovery` | `bootloader` | |
| | `openwrt` | `fresh` or `initramfs` — `unknown` without the root read | |
| | `ssh-only` | — (`unknown`) | "the OS is unconfirmed" |
| | `stock-vendor` | `stock` when a vendor UI answered; otherwise `unknown` | the passive classifier also returns it for an authenticated board read that is merely not OpenWrt — the weaker fact a rescue shell gives too (above) |
| | `unknown` | `unknown` | contradictory or insufficient |
| `scripts/discover_states.json` (`scripts/conwrt/strategy_states.py`) | `dark`, `methodology-unverified`, `v6-alive`, `v4-candidate`, `banner-up`, `stack-alive`, `shell-candidate` | none | the states of the dark-device discovery ladder are the **prober's** knowledge, not the unit's; each rung's verdict becomes evidence (`frames_seen`, `authenticated`, `ssh_banner`…) for `BootEvidence` |
| `scripts/conwrt/seat.py` | `off` | — (`unknown`) | |
| | `dark` | `dark` when power is known on; otherwise `unknown` | seat's `dark` is "no frames through the port"; without the power fact that is also off |
| | `l2-alive` | `unknown` | frames arrived and carry no boot signature: evidence, not a state |
| | `alive` | `fresh`, `initramfs` or `stock` by what answers | a management door answered |
| | `unprobed` | `unknown` | "the evidence is not in" |
| `next_action` in `scripts/conwrt/bootlisten.py` | `no-frames`, `v6door`, `alias-probe`, `dhcp-adopt`, `vendor-fallback`, `capture-longer` | none | the next **read**, not a state: `no-frames` with power on is `dark`; `vendor-fallback` is a suspicion of `stock`, to be confirmed |
| `State` in `scripts/flash/context.py` | `DETECTING`, `*_UPLOADING`, `*_REBOOTING`, `UBOOT_*` | none | the flash executor's own stage while a transition is in flight. `UBOOT_*`: the unit is in `bootloader`; `*_REBOOTING`: `unknown` until the installed system answers |
| `ConsoleState` in `crates/conwrt-serial/src/rescue.rs` | `Silent` | `unknown` | silence on the console is off or dead; the power fact decides |
| | `UbootPrompt` | `bootloader` | |
| | `Booting` | — (`unknown` until it settles) | |
| | `LinuxAlive` | `fresh`, `initramfs` or `stock` by what the console shows | |
| | `Livelock`, `PreUbootStall` | `wedged` | alive and no door answers; the console is the only observer |
| `DeviceState` in `crates/conwrt-serial/src/recovery.rs` | `Healthy` | a door answers — `fresh`, `initramfs` or `stock` | |
| | `WedgedLivelock` | `wedged` | |
| | `ConsoleWentQuiet`, `Unreachable` | `unknown` | "rebooting, powering up, or a deeper hang"; "observer-side outage or device off" |
| `conwrt profile check` | `declared`, `differs`, `refused` | the verdict's own words (config layer) | |
| | `error` | `unknown` | v1's word for a run that could not read |

Three values map onto nothing and are said to: `off`, a boot in flight,
and the prober's own knowledge. Each of them is `unknown` for the boot
layer, with the missing read named — never a state by preference.

## What remains: the unit reads

The verdict has not been read from a unit in any state it names. S2's
done-when is "read correctly from units known to be in each state it
names"; this lane touches no hardware. The bench lane owes, under the
envelope:

| Layer | State | Model | Door | What is read |
|---|---|---|---|---|
| boot | `fresh` → `declared` | `dlink-covr-x1860-a1` (the D8 species), then one of each flash family | SSH after a recovery flash | `conwrt profile check --json`: `layers.boot` is `declared`, `observed` `fresh`, with the model's pinned release |
| boot | `initramfs` → `differs` | `extreme-networks-ws-ap3915i` (`tftp`, `run boot_net`) | SSH to the initramfs, or the serial console | `observed` `initramfs`, reason "declared fresh; the unit reads initramfs" |
| boot | another release → `differs` | a model whose unit runs a release other than `openwrt.release` | SSH | the reason names both releases |
| boot | `unknown` | any | a collector answer with no `@rootfs`/`@overlay` (a stub suffices; the CLI fixture already answers this way) | the reason names the missing root read |
| boot | `bootloader`, `stock`, `wedged`, `dark` | — | the probe layer and the serial console | these four have no read path in `profile check`; they are the probe layer's to pass as `BootEvidence`, and their first reads are U2's (`docs/roadmap/ucode-roadmap.md`) |
| config | each of the four | the COVR-X1860 and the VM | SSH | `layers.config` against a profile the unit is in, then with one value changed (`differs`), then with a staged change (`refused`) |

For the tables: every `X` row names its resolving read in `resolves_by`
— a timed `sysupgrade` on 26 models, and which door answers after a
failed write on the 14 rows with an unknown rung.
