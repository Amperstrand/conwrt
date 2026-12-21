# Prompts index

Numbered series = reusable mission briefs. `CONTEXT-*` files are shared
reference material the prompts assume. Serial/step series predate the RE
series; RE entries distill the ZTE MF286D campaign (2026-11).

## Context files (read first)

- [CONTEXT-footguns.md](CONTEXT-footguns.md) — bench/RE footguns, each
  paid for: firewall masking, IP-alias traps, runt frames, cold-boot
  delays, derived client identities, single-threaded web servers,
  checksum-first downloads, tmpfs purges, two-repo discipline, and the
  zycast set (24–29): sibling assumptions, signed packages, model-id byte
  order, silence after a stream, drifting tables, short fingerprints.
- [CONTEXT-re-methods.md](CONTEXT-re-methods.md) — technique notes:
  handler-table walking, sink-string triage, PIC literal-pool xrefs,
  qemu-user execution, known-plaintext delta RE, observable ladders,
  vendor package triage (Zyxel zytrx generations).

## Serial console missions (device-peripheral lane)

| Prompt | Use when |
|---|---|
| serial-01-connect-and-identify | first serial contact with a device |
| serial-02-bootloader-explore | enumerating bootloader prompts/commands |
| serial-03-backup | read-only flash backup over serial |
| serial-04-flash / serial-06-flash | flashing over serial |
| serial-05-configure | post-flash configuration over serial |

## Device discovery missions

step-01..04 (identify → fingerprint → plan capture → analyze) for the
generic bring-up flow.

## Reverse-engineering missions (re-01..re-06)

| Prompt | Use when | Origin |
|---|---|---|
| [re-01-firmware-inventory](re-01-firmware-inventory.md) | new router lands; fast structured understanding before live probing | MF286D |
| [re-02-injection-sink-hunting](re-02-injection-sink-hunting.md) | finding exec sinks in embedded web servers (budgets, gates, handler tables) | MF286D |
| [re-03-live-lab-discipline](re-03-live-lab-discipline.md) | probing a live device without bricking your session | MF286D (incl. the single-threaded-server wedge) |
| [re-04-bootloader-reflash-lab](re-04-bootloader-reflash-lab.md) | running vendor TFTP/recovery reflash flows safely | MF286D no-serial install |
| [re-05-firmware-delta-analysis](re-05-firmware-delta-analysis.md) | vendor OTA delta acquisition + format cracking (known-plaintext method) | MF286D B07→B14 ladder |
| [re-06-variant-and-modem-research](re-06-variant-and-modem-research.md) | two-SoC products, carrier variants, feature enablement (voice/remote-SIM) | MF286D phone lines |

## Zycast missions (Zyxel multicast flash lane)

Reference: `docs/zycast/device-status.md` (per model: what is tested, what is
hypothesized, the next step) and `docs/zycast/issues/006-image-format-generations.md`.

| Prompt | Use when | Origin |
|---|---|---|
| [zycast-01-offline-evidence](zycast-01-offline-evidence.md) | a Zyxel model's profile is unverified or derived, its bootloader family or model id is unknown: read the vendor package and the bootloader dump, offline and read-only | 2026-12 known-unknowns session (NR7102, NR7103, NR5101 packages) |
| [zycast-02-first-transfer](zycast-02-first-transfer.md) | the first zycast flash of a model on the bench: preconditions, rehearsal, the send, the verdict table | LTE5388-M804, 2026-12-13 |

Conventions: every prompt is species-agnostic (no payloads, no unit
identifiers — those stay in the private research repos); each ends with
deliverables. When a prompt succeeds or fails on new hardware, append the
lesson to the matching CONTEXT file rather than forking the prompt.

## Other mission briefs (pre-existing, now cataloged)

| Prompt | Use when |
|---|---|
| bench-forensics-01-dark-device | a device on a bench port is silent/unresponsive — dark-device triage |
| bench-forensics-02-session-archaeology | mining past agent sessions/logs for a device's history |
| night-queue-20261029 | long unattended software-only queues (pattern for any such night run) |
| nr7101-batch-flash | batch flash + inventory + burn-in of multiple units |
| recovery-01-flash-via-rig | token-lean recovery flashing through the bench rig |

## Issue triage

| Prompt | Use when |
|---|---|
| [issue-sweep-unit](issue-sweep-unit.md) | one bounded unit per issue in a ledger-driven sweep: a verdict with evidence (merged PR or commit), never a close on age; the driver is `scripts/issue_sweep.sh` |

(If a new prompt is added, add its row here and its transferable lessons
to a CONTEXT file — the INDEX is the catalog, the CONTEXT files are the
memory.)

| [re-07-bootloader-decode](re-07-bootloader-decode.md) | a banked bootloader image and the question "how does this device actually boot / which recovery doors exist / what does the receiver parse" — banked-image RE without hardware | LTE3316 |
