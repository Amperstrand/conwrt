# The state verdict — `declared`, `differs`, `refused` or `unknown`, on both layers

Status: specified and implemented; read from no unit yet · Decision:
[ADR-0018](adr/ADR-0018-router-states-and-safe-base.md) · Roadmap:
[state-fabric-roadmap.md](roadmap/state-fabric-roadmap.md), S2 (read-only) · Revised by
the independent review of PR #1463 (its rulings are [the owner's to reverse](#the-owners-reversible-choices))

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
| `root_on_ram` | `conwrt profile check`: two reads of `/proc/mounts` the collector now makes — the filesystem the root is mounted on (`@rootfs`) and whether an overlay is mounted (`@overlay`). `rootfs`, `tmpfs`, `ramfs` are RAM; any other filesystem is backed by a device; an overlay says installed whatever the root is called. A `/proc/mounts` that cannot be read leaves **both** facts not read (`@overlay unread`, an empty `@rootfs`): never a false "no overlay" |
| `power_on`, `frames_seen`, `ping`, `ssh_banner`, `http_answered`, `vendor_ui`, `vendor_firmware`, `auth_refused`, `recovery_http`, `console_at_bootloader` | the probe layer (`scripts/router-probe.py`, `conwrt listen`, `bench_discover`) and the serial console (`conwrt-serial`) — evidence the classifiers below already produce |

**Classification** (`conwrt_core::boot::classify`) — each state by the
evidence that names it, and nothing else:

| State | Named by |
|---|---|
| `bootloader` | a bootloader prompt on the console, or a recovery HTTP server answered |
| `stock` | the vendor's firmware identified positively: its user interface answered, or it was identified another way (`vendor_firmware`: a vendor banner, a stock credential accepted) |
| `wedged` | a unit that answers and whose management doors do not — **read, and silent**: auth refused, an SSH banner and no session, or ICMP answered with both the SSH and the HTTP door read silent |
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
- ICMP answered and a management door **not read** names nothing: a door
  that was not read is not a silent one — `unknown`, naming the door.
  (`wedged` does not exclude `stock`: a stock unit that refuses our
  credentials is wedged from the probe's side. The vendor identified —
  `vendor_ui`, `vendor_firmware` — names `stock` and outranks it.)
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

A transition's class is what it writes, and what the record can show about
it. ADR-0018 fixes C and B (D7) and says S2 fixes R and X; the schema
states all four (`schemas/model.schema.json`, `definitions.class`).

| Class | Meaning | What it takes |
|---|---|---|
| `R` | read-only: writes nothing to the unit — a probe, the verdict, a backup, a RAM-only boot | the row says `writes: "nothing"`, the record says its method is RAM-only (`flash_methods.<m>.ram_only: true` — no write resource is not a fact that nothing is written), its method requires no write resource and its destination is not an installed system (`fresh` or `stock`: something was written, whatever the method declares — a RAM-only boot ends in `initramfs`); its ladder is empty, there being nothing to recover; a time |
| `C` | config: writes the config layer only | a deadman's budget, its preconditions stated, and **two escape hatches in the model's record** (`deadman` plus counted escape hatches, D7) |
| `B` | boot media: writes what the next boot depends on | C's, plus a ladder with no unknown or missing rung, backups stated, **a method the record marks tested, and at least one rung proven** (D7: a recovery ladder with no empty rung, tested observation channels) |
| `X` | refused for unattended use — **only with a reason the table names** | an unknown time, an unknown or missing rung, an untested method, no proven rung, too few escape hatches, or a method marked known-broken; it stays an owner-timed runbook (D7) |

A row is class X exactly when `scripts/transitions_table.py::refusal_reasons`
is non-empty for it; `make validate-models` refuses both a row that is X
with no reason and a row that is not X with one. A `proven` rung is proven
only through a flash method of the model that the record marks tested
(`tested_hardware` with `tested: true`; `known_good` is not a test, and an
entry without `tested` is a note). The same evidence yields the same class
on every model: the class is computed from the record, never chosen.

### What moves a row from X to B

In this order, each a bench read banked in the model's own record:

1. A time for the transition — `flash_time_seconds` on the method, or a
   figure timed on a unit and banked species-level in `tested_hardware`,
   which the row's `source` cites (`kind: measured` requires it).
2. A recovery ladder with no unknown rung: a door of this species that
   answers after the write fails.
3. The method marked tested: `tested_hardware.<method>.tested: true`, with
   the date and what was verified.
4. One rung proven through a tested method: a from-flash recovery drill
   that exercised the door, recorded on the method that is the door.

Today six rows clear the bar: the COVR-X1860's `recovery-http`, the
WS-AP3915i's `extreme-rdwr-tftp-initramfs`, the Pi 4B's
`eeprom-update-netboot`, the GS1900-8HP-A1's `oem-http` and
`serial-tftp-openwrt`, and the NR7101's `zycast`. (The WS-AP3915i's `tftp`
was the seventh until the second review's follow-up: from the bootloader's
prompt it is `run boot_net`, a RAM-only boot of the initramfs that writes
nothing — the class table's R, as the Pi's `netboot-rescue` is. A row's
destination alone does not make it one: the NR7101's `zycast` also ends in
`initramfs`, but it writes the kernel to flash and is B on its own
evidence.)

### The five doors the record cannot show

Nine door kinds are grounded — a rung naming one is refused when the
model's own record does not carry it, and is proven only through a tested
method: `serial-console` (a `serial` capability or a method that needs the
console), `tftp` (`tftp-server` required), `recovery-http` (a recovery
address and an upload endpoint, reached by a **button** on a recovery
subnet — a stock web UI's upload endpoint is not one), `multicast`
(`multicast-l2`), `netboot`, `host-media`, `stock-ssh`, `stock-ftp`,
`stock-web-admin` (the resource of the same name). Five are not, and in
the table each of them is a **rumor** (the schema forces `proven: rumor`);
what the record says of one lives in its note:

| Door | What it is | In the table today | What would ground it |
|---|---|---|---|
| `deadman` | the apply's self-revert (docs/PROVISION-V1.md) | a rumor on every config row; proved by the QEMU end-to-end test on the VM alone, a physical unit still owed | a `tested_hardware` entry on the model for a config apply whose deadman reverted on a unit |
| `link-local` | the IPv6 door every OpenWrt unit has from boot (ADR-0018 D3, invariant 6) | a rumor on every config row; AGENTS.md documents it on the AP3915i units, a species-level note and not a test | the same, or a v6 door recorded in the model JSON |
| `vendor-reimage` | the vendor's own image re-sent through the vendor's loader | a rumor, and only with `via` naming the loader's method (`zycast`, `zte-suf-root-uimage`) — the former `rollback` rungs, never read as tested; the method must reach the unit through the vendor's own machinery (below) | the loader's method marked tested |
| `second-slot` | a fallback slot that stays as it was | a rumor, and only with `via` naming the method whose record shows the slot (the LTE3316's `stock-linux-mtd`), which must reach the unit through the vendor's own machinery (below) | that method marked tested |
| `failsafe` | OpenWrt's own failsafe | in no table: no model records a button; the AP3915i has none | a failsafe capability on the model, exercised |

**Through the vendor's own machinery.** The `via` of a `vendor-reimage` or
`second-slot` rung names a method of the model whose `resources_required`
carries a stock door (`stock-ssh`, `stock-ftp`, `stock-web-admin`: the
vendor's running system), the vendor's multicast loader (`multicast-l2`) or
the vendor's bootloader (`recovery-subnet`, `serial-console`: its recovery
server, its TFTP, its console). OpenWrt's own shell (`ssh-service` alone —
`sysupgrade`, `mtd-write`) and a boot medium written on the host are not,
and are refused; until the second review's follow-up membership alone was
the rule (`vendor-reimage` via `sysupgrade` was accepted as a rumor). What
the record cannot show — the slot itself — stays in the rung's note, and
every such rung is a rumor, so no class changes.

### The owner's reversible choices

The review of PR #1463 left these to the owner; the coordinator took the
conservative reading of ADR-0018 D1 and D7 — unattended only when the
envelope is complete, and an unexercised recovery rung is not a rung. Each
is a rule in the schema or the validator, and each is reversible:

1. **B is earned, not declared** — a tested method and a proven rung (B
   fell from 22 rows to 7). The other reading: B means "a complete row",
   and S3's gate does the tested/proven check itself.
2. **A config row needs two escape hatches in the record** (C fell from 58
   to 46: six species hold one). The other reading: the link-local door is
   enough for a config write behind a deadman.
3. **A door the record cannot show is a rumor** — never proven on
   `proven_by` alone.
4. **Zycast's stage 1 ends in `initramfs`** — the NR7101's own
   `zycast.post_flash` says the payload is RAM-only by design; the
   LTE5388's `zycast` is corrected the same way on the family's record (its
   stage-2 `sysupgrade` row, missing then, was added by the follow-up).
   Two more methods end in `initramfs` by their own record: the
   WS-AP3915i's `tftp` (`run boot_net`, a TFTP boot of the initramfs) and
   the Lyra's `wifi-sta-flash` (its record stops at the initramfs write).
5. **`wedged` only from doors that were read and silent.**
6. **A timed `sysupgrade` is banked species-level** in the model's
   `tested_hardware`; until then its row is X.

The format of a row, and every refusal `make validate-models` gives, is in
[DEVICE-TRANSITIONS.md](DEVICE-TRANSITIONS.md) §3.1.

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
| `RouterStates` in `scripts/router-probe.py`; `RouterState` in `crates/conwrt-probe-core/src/state.rs` (the Rust port was removed 2026-12-30 as a dead duplicate of `conwrt-core`'s `DeviceState`) | `off` | — (`unknown`) | as above |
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
| `State` in `scripts/flash/context.py` | see below | | the flash executor's own stage; most are a transition in flight, some are evidence of a unit state |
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

**The flash executor's `State`** (`scripts/flash/context.py`), value by
value. The executor's stage is mostly a transition in flight, which is
`unknown` until the installed system answers (the row's time budget bounds
the wait); where a value is evidence of the unit's state, it is mapped:

| Value | Evidence of | The six names |
|---|---|---|
| `DETECTING`, `WAITING_FOR_POWER_OFF`, `WAITING_FOR_UBOOT`, `PORT_ISOLATION`, `OEM_LOGIN`, `OEM_PREPARE`, `COMPLETE`, `FAILED` | the executor, not the unit | none — read the unit when the stage ends |
| `SYSUPGRADE_UPLOADING`, `EDGEOS_STAGE2_UPLOADING`, `EXTREME_SYSUPGRADE_UPLOADING`, `EDGEOS_STAGE2_FLASHING`, `EXTREME_SYSUPGRADE_FLASHING` | an OpenWrt session receiving an image | `fresh` or `initramfs` by where its root is — `unknown` without the root read |
| `OEM_UPLOADING` | the stock web UI or FTP receiving an image | `stock` |
| `EXTREME_STOCK_PREFLIGHT`, `EXTREME_STOCK_WRITING_UBOOT`, `ZYCAST_WAITING_FOR_DEVICE` | stock firmware being prepared, or a unit not yet in its loader's window | `stock` |
| `UBOOT_UPLOADING`, `UBOOT_FLASHING`, `SERIAL_WAITING_FOR_BOOTMENU`, `SERIAL_UBOOT_INTERACTING`, `ZYCAST_SENDING` | the bootloader: an upload being taken, a prompt being driven, a multicast window being filled | `bootloader` |
| `SYSUPGRADE_REBOOTING`, `SYSUPGRADE_BOOTING`, `EDGEOS_STAGE1_REBOOTING`, `EXTREME_STOCK_REBOOTING`, `OEM_REBOOTING`, `REBOOTING`, `OPENWRT_BOOTING` | a boot in flight | — (`unknown` until it settles) |
| `EDGEOS_STAGE1`, `EDGEOS_PORT_SWAP` | the stock kernel being swapped | `stock` until the reboot that follows |
| `EXTREME_OPENWRT_INITRAMFS_WAITING` | the initramfs being awaited | — (`unknown` until it answers) |
| `EXTREME_OPENWRT_BACKUP`, `EXTREME_BOOTCMD_RESTORE` | a running OpenWrt initramfs (the backup is taken from it) | `initramfs` |

(The review of PR #1463 named three values of this file that are evidence
of a unit state — `EXTREME_TFTP_INITRAMFS_READY`, `FAILSAFE_BROADCAST`,
`SERIAL_LOGIN_PROMPT`. They are members of `Event`, the executor's
observations, and are mapped in the next table. Every member of `State` is
above; every member of `Event` below.)

**The flash executor's `Event`** (`scripts/flash/context.py`), its
observations of the unit. These are the facts the probe layer would hand
to `BootEvidence`; each is mapped, or said to be the executor's own
progress:

| Value | Evidence of | The six names, or the `BootEvidence` fact |
|---|---|---|
| `LINK_UP`, `LINK_DOWN` | the local link | `power_on`: link down is off or unplugged (`unknown`); link up is powered, and with `NO_PACKETS_FOR_N_SECONDS` that is `dark` |
| `NO_PACKETS_FOR_N_SECONDS` | silence on the wire | with power known on, `dark`; otherwise `unknown` |
| `ICMPV6_FROM_ROUTER` | the unit's IPv6 stack answering | the link-local door is alive (`frames_seen`); no name by itself |
| `UBOOT_HTTP`, `UBOOT_ARP_192_168_1_2`, `SERIAL_UBOOT_BANNER`, `SERIAL_UBOOT_READY`, `ZYCAST_MULTICAST_DETECTED` | a bootloader: its recovery server, its soft MAC in ARP, its banner or prompt on the console, its multicast window | `bootloader` |
| `SSH_UP` | an SSH server answered | a door answered — `fresh`, `initramfs` or `stock` by what the session reads (`ssh_banner`) |
| `SERIAL_KERNEL_START`, `SERIAL_PROCD_PREINIT`, `SERIAL_PROCD_INIT` | a boot in flight; procd is OpenWrt's init | — (`unknown` until it settles) |
| `SERIAL_LOGIN_PROMPT` | a login prompt on the console | a system is up — `fresh`, `initramfs` or `stock` by the banner; the prompt alone is `unknown` |
| `FAILSAFE_BROADCAST` | the unit broadcasts OpenWrt's failsafe | `fresh` on the boot layer; the config layer is factory defaults while it runs |
| `EXTREME_TFTP_INITRAMFS_READY` | the unit has TFTP-booted the initramfs | `initramfs` |
| `UPLOAD_COMPLETE`, `FLASH_TRIGGERED`, `SERIAL_COMMAND_DONE`, `SERIAL_ALL_DONE`, `ZYCAST_SENDING_DONE`, `EDGEOS_PORT_SWAP_DONE`, `EXTREME_UBOOT_ENV_SAVED`, `EXTREME_BACKUP_COMPLETE`, `EXTREME_BOOTCMD_RESTORED` | the executor's own progress through a stage | none — read the unit when the stage ends |

## What remains: the unit reads

The verdict has not been read from a unit in any state it names. S2's
done-when is "read correctly from units known to be in each state it
names"; this lane touches no hardware. The bench lane owes, under the
envelope:

| Layer | State | Model | Door | What is read |
|---|---|---|---|---|
| boot | `fresh` → `declared` | `dlink-covr-x1860-a1` (the D8 species), then one of each flash family | SSH after a recovery flash | `conwrt profile check --json`: `layers.boot` is `declared`, `observed` `fresh`, with the model's pinned release |
| boot | `initramfs` → `differs` | `extreme-networks-ws-ap3915i` (`tftp`, `run boot_net`), or `zyxel-nr7101` after a stage-1 `zycast` | SSH to the initramfs, or the serial console | `observed` `initramfs`, reason "declared fresh; the unit reads initramfs" |
| boot | another release → `differs` | a model whose unit runs a release other than `openwrt.release` | SSH | the reason names both releases |
| boot | `unknown` | any | a collector answer with no `@rootfs`/`@overlay`, or `@overlay unread` (a stub suffices; the CLI fixture already answers this way) | the reason names the missing root read |
| boot | `bootloader`, `stock`, `wedged`, `dark` | — | the probe layer and the serial console | these four have no read path in `profile check`; they are the probe layer's to pass as `BootEvidence`, and their first reads are U2's (`docs/roadmap/ucode-roadmap.md`). For `wedged`: every management door read, and silent |
| config | each of the four | the COVR-X1860 and the VM | SSH | `layers.config` against a profile the unit is in, then with one value changed (`differs`), then with a staged change (`refused`) |

For the tables, each X names its resolving read in `resolves_by` or its
note. In summary:

- **A timed `sysupgrade` on each of 27 models.** The figure — from the last
  byte uploaded to the first SSH answer of the installed system — is timed
  on a unit and banked **species-level in the model's `tested_hardware`**
  (`sysupgrade: {tested: true, date, …}`); the row then carries it with
  `kind: measured` and a `source` that cites `tested_hardware`. The
  specimen detail stays in the private bench registry. The NR7101's record
  already holds `boot_time_seconds: 60`, the boot after the flash; the
  write itself is untimed. The 27th is the LTE5388, whose stage-2 leg (the
  in-RAM system made durable) had no row until the second review's
  follow-up: the leg is documented in its own record — run on a unit on
  2026-12-13, `docs/zycast/lte5388-m804-report.md` — and the release
  publishes the image (`zyxel_lte5398-m904-squashfs-sysupgrade.bin`, its
  kernel member re-headered for this model); what the bench lane owes is to
  bank that run in `tested_hardware` and time one.
- **The method run on hardware** where the record does not mark it tested
  (45 rows), and **one door exercised end to end** on each model with no
  proven rung (33 rows): a from-flash recovery drill, recorded on the
  method that is the door.
- **Which door answers after a failed write** on the 14 rows with an
  unknown rung — among them the case-sealed MF286D and COVR-X1860, and
  every model whose only method is `sysupgrade`.
- **A second escape hatch** recorded and exercised for the six species that
  hold one (the GL-AR150, the MX4200, both WHW03, the EX5700, the VM): a
  serial console, a bootloader network door, or a boot medium written on
  the host. Until then their config transitions are refused for unattended
  use. The VM's record now names its console — `ttyS0`, 115200 8N1, the
  x86 image's default (`console=ttyS0,115200n8` and a login shell on
  `ttyS0` in its `inittab`; the sources are in the model) — as
  **conditional**: a door only when the VM is started with an interactive
  serial backend, which conwrt's own fixture does not do (`-serial file:`,
  a log nobody can type into). A conditional console is not counted as a
  hatch. It becomes the second one when the fixture starts the VM with an
  interactive console and a lane has logged in through it after a failed
  config write; `serial_console.conditional` is then set to `false`, and
  the two rows are C.
