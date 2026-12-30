# Device Transitions — unifying conwrt under the labgrid resource/strategy pattern

Design note (2026-09-22). Status: PROPOSAL — read, critique, then implement in
phases (end of file). Premise: **conwrt is a state-transition engine**. Every
thing it does — flash, adopt, recover, configure — takes a device from one
state to another, using whatever interfaces (resources) that device exposes.
labgrid models exactly this shape: resources × drivers × strategies × places.
The bench already speaks labgrid (power); this doc generalizes the pattern to
the whole framework, including the case where **the resource is a human**.

## 1. State vocabulary (one namespace for conwrt + labgrid + PRTA)

| State | Meaning | Detected by |
|---|---|---|
| `off` | no power | link down, PoE draw ~0 |
| `dark` | powered, zero frames ever | bench_discover ladder (the ONLY serial-gated class) |
| `uboot` | bootloader prompt/recovery | pcap boot signatures, router-probe |
| `recovery` | vendor recovery mode (e.g. D-Link HTTP) | model signature (subnet + HTTP probe) |
| `stock` | vendor firmware | fingerprint / model heuristics |
| `openwrt-fresh` | OpenWrt, factory defaults | board_name + no keys/password |
| `openwrt-adopted` | OpenWrt + keys + password + bench/static addressing | bench_adopt verify stage |
| `wedge` | alive at L2/L3 but no auth/answers | auth-dead classifier, ICMP-filter ladder |

`router_probe.py` already emits off/uboot/openwrt; this table extends it and
matches labgrid `Status` semantics (off / bootloader / shell).

## 2. Resource classes — including the human

Every DUT exposes a subset. A **place** (bench or desk) is the named set:

| Class | Bench form | Desk form (x1860 case) | labgrid resource/driver |
|---|---|---|---|
| Power control | PoE via conwrt_poe | **the human** unplugs/plugs | `NetworkPowerPort` / **`ManualPowerDriver`** |
| Physical switch | — (reset button, if reachable) | **the human** holds reset | **`ManualSwitchDriver`** |
| Console | FT232R serial (#62 era) | same | `SerialPort` + `SerialDriver` |
| Network | per-VLAN statics + v6 link-local | subnet attach on the Mac iface | `NetworkService` + `SSHDriver` |
| Boot observer | pcap capture on the switch | tcpdump on the Mac | (custom driver — conwrt's monitor) |
| Human channel | operator at the bench | `say` voice prompts / terminal prompt | manual drivers block until confirmed |

Key point: **conwrt's macOS `say` voice guidance is already a manual driver** —
"hold the reset button…" is a ManualSwitchDriver step with a voice UI. Making
this explicit means every transition can declare its resource requirements and
REFUSE to run when the place lacks them — the failsafe becomes structural,
not prose.

## 3. Transition table (per flash method)

The `Requires` column of the README's method table, formalized. A method is
runnable on a place iff every listed resource is present AND the envelope
precondition (recovery path before the risky step — AGENTS.md discipline)
holds:

| Method | From → To | Resources required | Envelope precondition |
|---|---|---|---|
| `sysupgrade` | openwrt* → openwrt-fresh | NetworkService | board_name == model profile |
| `recovery-http` | any → openwrt-fresh | **manual power + manual switch** + subnet attach | factory image type verified |
| `tftp-boot` | uboot/flash-failed → openwrt-fresh(RAM) | power + TFTP server armed | bootcmd fallback tail verified |
| `tftp-lifeline` | flash-boot-failed → openwrt-adopted | PoE + TFTP armed | (is the recovery path itself) |
| `adopt` (firstboot) | openwrt* → openwrt-fresh → adopted | NetworkService (v6 LL) | **R1 envelope: password + keys + lifeline + recorder** |
| `serial-base64/xmodem` | any → any | SerialPort | Factory/calibration dumped FIRST |
| `zycast` | stock(zloader) → openwrt | power + multicast L2 | kill-sender plan after flash |
| `extreme-rdwr-tftp` | stock → openwrt | stock NetworkService + TFTP | CFG blocks backed up, CFG2 pristine |
| `configure` | openwrt-* → openwrt-adopted(+profile) | NetworkService | dry-run plan shown, `uci changes` clean |
| `discover` (dark ladder) | dark → any | passive observer + v6 probe host | positive control on a known-good host first |

New rule this table implies (generalizing tonight's lessons): **a transition
without its envelope precondition is not runnable — refuse, like bench_adopt's
`reset_allowed` gate, but derived from declared requirements instead of
hand-maintained flags.**

### 3.1 The table in data: `transitions` in `models/*.json`

Landed with roadmap S2 ([ADR-0018](adr/ADR-0018-router-states-and-safe-base.md),
"Transitions as data, per model"). Every model carries a `transitions` array:
one row per flash method — the row's `via` names the method, so the method's
`resources_required` and `envelope` (still where §3 and
`tests/test_transition_annotations.py` put them) are that row's resource and
envelope preconditions — plus the two config-layer rows, `converge`
(`any → safe-base`) and `apply-role` (`safe-base → role`). The classes R, C,
B and X are defined in [STATE-VERDICT.md](STATE-VERDICT.md).

```json
{
  "id": "any-to-fresh.recovery-http",
  "layer": "boot",
  "from": ["any"], "to": "fresh",
  "via": "recovery-http",
  "class": "B",
  "expected_time": {"seconds": 1500, "kind": "upper-bound",
                    "source": "models/dlink-covr-x1860-a1.json: flash_methods.recovery-http.flash_time_seconds, taken as the bound on the wait: tested_hardware.recovery-http notes about 90 s for the stock image's boot, AGENTS.md (D-Link Recovery Flashing) 15 to 20 minutes or more on the dual-image path"},
  "preconditions": {"backups": false, "notes": [
    "the recovery HTTP stack serves exactly one request: detection goes ARP-only and the POST is that request (one_request_recovery)",
    "the dual-image boot takes 15 to 20 minutes or more; do not call the flash failed before about 25 minutes of silence (AGENTS.md, D-Link Recovery Flashing)"
  ]},
  "recovery_ladder": [
    {"door": "recovery-http", "via": "recovery-http", "proven": "proven",
     "source": "tested_hardware.recovery-http: falls back to U-Boot recovery after a failed flash (not bricked)",
     "note": "the door survives its own failure"}
  ]
}
```

A row carries all nine keys (`writes` is a tenth, on an R row). `make
validate-models` refuses:

- a row without its **class**, **expected time**, **preconditions** or
  **recovery ladder**;
- an `expected_time` that is not `{seconds, kind, source}` (kind `measured`,
  `declared` or `upper-bound`) or the explicit `{unknown: true, resolves_by}`:
  a `source` or `resolves_by` that is a placeholder (TODO, TBD, a question
  mark), and a `measured` time whose `source` does not cite `tested_hardware`;
- a recovery rung that is not a known door (`door`, `proven`, `source`) or
  the explicit `{door: "unknown", resolves_by}`;
- **a row with an unknown time or an unknown rung whose class is not `X`**, a
  `B` or `C` row with an empty ladder, and an `R` row with a rung (nothing to
  recover) or without `writes: "nothing"` (its proof); `writes` on any other
  class; and `writes: "nothing"` on a row whose method requires a write
  resource (`bootenv-write`, `usb-storage`, `sd-card`, `usb-data-link`),
  **whose destination is `fresh` or `stock`** — an installed system was
  written whatever the method declares (the second review of PR #1463 found `R`
  accepted on `recovery-http`, which declares no write resource) — **or whose
  method the record does not mark RAM-only** (`flash_methods.<m>.ram_only:
  true`; `false` where the record says the method writes): no write resource
  is not a fact that nothing is written — the NR7101's `zycast` and the
  Lyra's `wifi-sta-flash` declare none and flash a RAM-only image into
  Kernel+Kernel2. A RAM-only boot ends in `initramfs`;
- **a class X row with no reason the table names**, and a row that is not X
  although it has one. The reasons: an unknown time, an unknown or missing
  rung, an untested method, no proven rung, too few escape hatches (a config
  row on a species whose record holds fewer than two), a known-broken envelope;
- **a class B row whose method is not marked tested** in the model's
  `tested_hardware` (`tested: true`; `known_good` is not a test), **or whose
  ladder has no proven rung**. B is earned — see "What moves a row from X to
  B" in [STATE-VERDICT.md](STATE-VERDICT.md);
- a flash method without exactly one row, a missing `converge` or
  `apply-role` row, a boot-layer row whose `via` is no flash method, a class
  on the wrong layer (C on boot, B on config), a config row with no
  precondition `notes`, a boot row without `backups`;
- `from` with `any` beside other states, and `to: "any"`: a destination is a
  state of the row's layer, never `any`;
- a rung of a kind the record can show — `serial-console`, `tftp`,
  `recovery-http` (a recovery address and an upload endpoint reached by a
  button on a recovery subnet: a stock web UI's upload endpoint is not one),
  `multicast`, `netboot`, `host-media`, `stock-ssh`, `stock-ftp`,
  `stock-web-admin` — when the model's own record does not carry it (never
  through prose: the MF286D's "no-serial entry" grounds no serial door), or
  whose `via` names a method that is not that kind of door;
- a rung claiming `proven` through a method the record does not mark tested
  — by `via`, or by `proven_by` where the rung names no `via`: `proven_by`
  must name a flash method of this model that shows that door and that the
  record marks tested. `proven` with neither is refused;
- **a door the record cannot show, proven**: `vendor-reimage`,
  `second-slot`, `deadman`, `link-local` and `failsafe` are rumors in the
  table, and `vendor-reimage` and `second-slot` must name `via` the method
  that is the door (the vendor's loader; the method whose record shows the
  slot) — a method of the model that reaches the unit through the vendor's
  own machinery, by what it requires: a stock door (`stock-ssh`,
  `stock-ftp`, `stock-web-admin`), the vendor's multicast loader
  (`multicast-l2`) or the vendor's bootloader (`recovery-subnet`,
  `serial-console`). Membership alone is not enough: `via: sysupgrade`
  (OpenWrt's own shell) or a boot medium written on the host is refused.
  What would ground each is in STATE-VERDICT.md.

When adding a flash method: add its row in the same change, with the four
parts. An honest `{unknown: true, resolves_by: "…"}` for a time or a rung is
right when the record does not know — and it makes the row class X until a
bench read resolves it. `proven` means exercised end to end under the
identity that will use it; everything else in the record is `rumor`
([DEVICE-ONBOARDING-PLAYBOOK.md](DEVICE-ONBOARDING-PLAYBOOK.md), P2). A
boot-layer row states `backups`: whether a bank of what the write touches
must exist first (P1). A precondition names only doors the model has: the
adoption note on `converge` cites a TFTP lifeline only where the model has a
TFTP door.

A method whose first stage runs from RAM ends in `initramfs`, not `fresh`:
the NR7101's `zycast` (`post_flash`: "STAGE-1 IS RAM-ONLY BY DESIGN"), the
LTE5388's `zycast` (RAM-only by the family's record), the WS-AP3915i's
`tftp` (`run boot_net` — a RAM-only boot, class R), the Lyra's
`wifi-sta-flash`, and on the Pi `netboot-rescue` (class R) and
`rpiboot-usb`. Each of the six states the fact in its record (`ram_only`):
true for the two that write nothing, false for the four that write. The
species' route to a durable `fresh` is then its
`sysupgrade` row with `from: ["fresh", "initramfs"]` — and every species
with a row that ends in the in-RAM system has one (the LTE5388's was
missing until the second review's follow-up, N4: the leg is documented in
its own record, and the release publishes the image).

`scripts/transitions_table.py` is the reader: `refusal_reasons(model, row)`
says why a row is X, `backup_required(model, method)` is what
`scripts/flash/device_profile.py` now reads for the flag `backup_required`
that stood on one flash method, and `census` counts the tables.

## 4. Worked example — the x1860 desk rig (human as infrastructure)

Local labgrid target (no coordinator needed — labgrid supports in-process
targets from YAML; the desk case stays zero-infra):

```yaml
## targets/x1860-desk.yaml — D-Link COVR-X1860 A1, operator-driven
targets:
  main:
    resources:
      ManualPowerPort: {}
      ManualSwitchPort: {}
      NetworkService:
        address: 192.168.0.1     ## recovery subnet (no SSH yet — observer only)
        username: root
    drivers:
      ManualPowerDriver:
        message: "Power the x1860 OFF, then press Enter"
      ManualSwitchDriver:
        message: "Hold RESET, power ON, release when LED blinks fast, then Enter"
```

The `recovery-http` transition on this rig = ManualPowerDriver.step(off) →
ManualSwitchDriver.step(hold-reset) → wait for model's HTTP signature →
conwrt upload+verify (existing code) → NetworkService becomes real SSH after
first boot → `adopt`. Every human step blocks until confirmed; nothing races
the operator; the session log records who-did-what-when (inventory material).

## 5. Two labgrid modes, one pattern

- **Bench (remote)**: coordinator + exporter + places (what we run today:
  ap-lan2..8). Locking, multi-agent, PRTA interop.
- **Desk (local)**: in-process target from YAML, zero infrastructure. The
  x1860, the lab 24E, any kitchen-table flash. Same strategies, same resource
  vocabulary — `conwrt flash` can drive either.

## 6. Migration phases

- **P0 (this doc)** — shared vocabulary + transition table. Review and amend.
- **P1 — mechanical**: add `resources_required` + `envelope` fields to
  `models/*.json` flash-method entries (schema-gated, `make validate-models`);
  write the desk YAML for one manual rig (x1860) + one PoE rig (ap-lan4) as
  reference; map `say` prompts onto manual-driver semantics in
  `scripts/conwrt.py` (prompt + blocking confirm), no engine rewrite.
- **P2 — integration**: a `conwrt.strategy` module exposing each method as a
  transition runnable against a labgrid Target (local or remote); bench tests
  (PRTA + ours) acquire places and call transitions; envelope preconditions
  enforced in code (machine-checked AGENTS rules).
- **P3 — optional**: exporter for desk rigs when the Mac is on the bench
  network, so PRTA can see "desk-x1860" as a place too.

## 7. What we deliberately do NOT do

- No rewrite of the pcap event engine, the flash executors, or bench_switch /
  bench_adopt — they are battle-tested; they become the driver/step layer.
- No coordinator dependency for desk flows (local targets only).
- No new lock protocol — labgrid place acquire + the flocks we already run.
- Human-channel steps stay OPTIONAL: an unattended bench place with PoE never
  blocks on a human; a desk place without PoE always knows it must ask.
