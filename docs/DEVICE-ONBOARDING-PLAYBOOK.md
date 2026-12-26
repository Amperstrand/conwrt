# Device Onboarding Playbook — safe bring-up patterns from the NR7102 and NR7103 campaigns

Status: distilled 2026-12-18 from the nr7102/nr7103 research campaigns (evidence lives in the
private bench repo; this document is species-level — no unit identifiers, no bench addresses).
Where it sits: **after** discovery (`prompts/step-01`–`step-04`, read-only), **beside**
`docs/process.md` §4.5 (adoption), **before** any flash prompt (`prompts/serial-03/04`,
`prompts/recovery-*`, `docs/zycast.md`). It is the pattern layer under `AGENTS.md` (the binding
rules) — never a substitute for them. Operational form: `prompts/step-05-bank-and-qualify.md`.
Campaign status and remaining milestones: `docs/NR7102-NR7103-PORTING-STATUS.md`.

---

## 0. The one-paragraph version

**Bank before you touch. Map every recovery door before you risk anything. Rehearse writes in
rising risk — read-only re-verification, dry-run, RAM-only, inactive slot — one attempt per
stage, each judged against a verdict registered BEFORE the attempt. A different agent reviews
before every live session. The owner's decision log is the only source of "unattended is
allowed". Evidence is banked with hash manifests; anything public is identifier-free.**

**A first-booted port is below conwrt's floor by construction.** A rehearsal
image reports no stable release (a git-describe string, `SNAPSHOT`), and the
minimum supported OpenWrt release — 25.12.7 (`docs/version-pins-ssot.md`) —
refuses what it cannot order. Every conwrt planner (`apply`, `profile run`,
`plan`, `flow`) will refuse the unit until it is on a stable release at or
above the minimum; during bring-up the door is
`CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1` (it proceeds, with a warning naming the
reason). Bring-up writes are rehearsal-ladder steps, not conwrt plans.

## 1. The lifecycle and its gates

| # | Stage | Gate (must pass before the next stage) | What it prevents | Case |
|---|---|---|---|---|
| 1 | Discovery (read-only) | steps 01–04 complete, findings.json | misidentification | both |
| 2 | Adoption | inventory + SSH key + random-IP check (process.md §4.5) | lockout after reset | CF-WR632AX |
| 3 | **Banking** | full partition backup, **two verified copies**, manifest + verification report | unrecoverable loss | NR7103 |
| 4 | **Recovery map** | every door enumerated, each proven or marked unproven; **an empty rung = STOP** | no-second-door bricks | NR7103 preloader |
| 5 | Offline qualification | build/study/boot-test without hardware (QEMU where possible) | wasted hardware risk | NR7103 route 1 |
| 6 | Rehearsal ladder | dry-runs then RAM-only stages, one attempt each, pre-registered verdicts | bricking on attempt #1 | NR7102 S-ladder |
| 7 | Live sessions | written risk assessment + review that says safe + tripwire baselines | silent state drift | NR7102 |
| 8 | Boot-slot trial | **owner-timed** (never agent-timed) | losing the last good door | NR7103 |
| 9 | Promotion | species record (`models/*.json`) from validated facts only | unverified assumptions | all |

## 2. The patterns (adapt, do not adopt blindly — verify each on the new species)

**P1 — Bank first, before anything that writes.** A verified bank of every boot-deciding
partition (plus `Factory`/`data` where present) exists before the first state-touching command.
Two copies, each re-readable (`sha256sum -c` clean), one on a different machine or volume.
State the bank's scope gaps PLAINLY (what was peeked, not dumped; what was never banked and
why) — a bank whose gaps are unstated is a false safety net. When the bank moves, texts that
name its old path get dated notes, never silent rewrites.

**P2 — The recovery ladder is a deliverable, not an assumption.** Enumerate every door:
serial, TFTP, vendor recovery HTTP, reset button, second slot, BootROM/download mode, EDL.
For each: preconditions, what proves it works, and whether it was PROVEN (end-to-end, under
the identity that will use it) or is a RUMOR (vendor doc, forum post). A risky operation whose
ladder has an empty rung between "the operation" and "unrecoverable" is not idiot-proof — it
does not run. Beware dual-copy boot chains: the recovery window may exist only in the copy
that is NOT running (NR7103: the download-mode window lives in the older preloader copy; the
running copy has no such door).

**P3 — Reproduce offline before you touch hardware.** Build the image, boot it under QEMU
(architecture-specific where available), run the procedure's gates against fixtures, and
record what simulation proves and what it cannot. Offline reproduction catches format,
sizing and logic faults at zero hardware risk — but say explicitly that it does not prove
timing, watchdog windows, or silicon behavior.

**P4 — The rehearsal ladder: risk-ordered, one attempt per rung.** Read-only re-verification →
dry-run (`--dry-run` variants, nothing pushed) → RAM-only execution (kernel/userspace in RAM,
NOTHING persisted, boot unchanged) → write into an inactive slot → owner-timed boot trial.
Each rung's expected output is registered before the attempt; the next rung only runs after
the current one is JUDGED (not just observed). A session that meets any deviation stops —
no retries, no improvisation; recovery analysis first.

**P5 — One attempt, pre-registered verdict.** Every stage runs at most once per evaluation.
The verdict instrument (checker of record) is fixed before the attempt, and its judgment —
not a human's fresh reading — gates progression. A second attempt requires an evaluation
write-up and, for risk-bearing stages, an owner row.

**P6 — Two-way checker validation.** A checker must MATCH every known-good real-payload
transcript AND DEVIATE on every mutant (altered counts, duplicated/removed lines, stale
literals). Regenerate this proof whenever the checker or its input data changes. A checker
that has only ever passed correct input has not been tested — the NR7102 campaign shipped one
that false-DEVIATED on a CORRECT transcript (a stale `1 page(s)` literal vs the payload's real
page count); the pre-registered STOP held, but the fault was a missing two-way proof.

**P7 — Composition testing: cross-block flows.** Individually validated fragments fail when
composed: a variable produced in one block and consumed by a later one (an env file that
declares 3 of 4 variables; a path expected at a host that never received it). Test the
COMPOSED procedure: static gates over variable definition-vs-use across blocks, plus an
empty-environment run of each block as it stands. Do not add manual review layers for this —
the check is mechanical.

**P8 — Binary-of-record discipline.** Every artifact's sha256 is pinned at every hop it
travels (built → stored → staged → uploaded), each hop re-verifying on arrival. Superseded
revisions are preserved whole (binaries + their sources + build log + manifest), never
overwritten. A NEW binary does not inherit hardware validation: the cheap early gates
re-run on it before any new stage (the "K5" rule). Never blur "offline candidate" and
"hardware-validated".

**P9 — Review by a different agent, and open findings block instruments.** Every live session
is preceded by a written risk assessment and a review by an agent that did not author the
procedure. Reviews re-locate every prior finding at the CURRENT text before verdicting —
an open finding naming an instrument (checker, tool, script) blocks any text that names that
instrument as the checker of record, at assembly time and at the fit-commit gate.

**P10 — Tripwires.** Before and after every stage: hash baselines of the partitions that must
not change, read back and compared (`MATCH`/`SAME`), plus the specific "did not touch" checks
(`data` partition unchanged, no unexpected files). Failures stop the session.

**P11 — Unattended operation comes only from the owner's decision log.** Each risk-bearing
stage gets its own dated row: what may run unattended, under which conditions. The launch
message carries those conditions verbatim. Anything not covered by a row is attendance-gated
by default; any deviation or unrecognized output stops the session regardless.

**P12 — Evidence discipline.** Bank evidence with manifests (`INDEX.md` + `SHA256SUMS`),
commit per milestone, and keep the public layer identifier-free (no MACs, IPs, serials,
credentials — see `docs/redaction.md`). Private banks (key material, factory dumps) live
outside the repo on defined storage, with their own manifests.

**P13 — Measure the session cost; propose levers.** Time each session's phases (transfer,
verification, waiting on slow doors). Where a phase dominates, propose the lever (a faster
transfer path, a read-only probe of the stock's applets) with its own risk class and a short
reviewed procedure — to the owner, before adopting it.

## 3. Case study A — NR7102: RAM-boot rehearsal on a door-locked stock unit

Species: Zyxel NR7102-class EN7565 CPE; no serial console; stock root reachable only through a
TCP "door" at kilobyte/s speeds; a hardware watchdog bounds every boot window.

What the campaign did (the patterns in action): a RAM-boot rehearsal ladder (stage 0 gates →
dry-runs → S2 → S3b → S4-0, the first RAM boot of an OpenWrt kernel on the unit, 2026-12-18 →
S4-1 pending) driven by a launcher whose every revision lives whole under `superseded/`
(revision 12's set joined them at the revision-14 install — binaries, sources, build log,
manifest); the launcher+image pairing of record pinned by
sha256 at three hops; every live stage behind a written risk assessment, a review by a
different agent, tripwire baselines on all partitions, and one attempt; the owner's decision
log holds the attendance waivers stage by stage.

What the gates caught (the value): a composition failure at the fit-commit (an env file
declared 3 of 4 variables the push block consumed — the session stopped at the dry-run gate,
unit untouched, attempt not consumed); a checker-of-record false-DEVIATE on a CORRECT
transcript (stale page-count literal — stopped at the pre-registered gate, no misjudged
launch); a review finding known for hours that no round carried forward (the lesson behind
P9's "open findings block instruments"). Three faults, zero wasted hardware attempts — the
STOPs did their job.

## 4. Case study B — NR7103: bank-first, dual-slot, preloader doors

Species: MT6890-class unit; dual-slot boot; no serial; root obtained by research (banked
evidence, not vendor cooperation).

What the campaign did: a full bank of the boot-deciding partitions with two verified copies
and an honest scope statement (large `user_data` banked as a peek; RPMB never banked, role
unestablished); the boot chain decoded from the bank (preloader dual copies: a 2024 build
serving the running slot, a 2022 build serving the other — the BootROM download window exists
ONLY in the 2022 copy, so a torn running preloader is "the one true brick"); the OpenWrt
userland built and boot-tested offline under QEMU BEFORE any hardware session (route 1: stock
kernel + OpenWrt userspace first); the write path targets the INACTIVE slot only, and the
boot-slot trial is explicitly the owner's to time.

The pattern to adapt: the recovery ladder was derived from the bank's own bytes, not from
vendor documentation; the riskiest irreversible operation (slot write) sits at the END of the
ladder behind read-only re-verification, a stock-image rehearsal, and a RAM evaluation —
each one attempt, each judged before the next.

## 5. What this playbook does NOT replace

`AGENTS.md` (binding safety rules — decode-before-probe, never force sysupgrade, MAC/serial
gates, escape-hatch discipline); `docs/DARK-DEVICE-PLAYBOOK.md` (finding units that emit
nothing); `prompts/serial-*` (console work); `prompts/brick-risk-audit.md` (the pre-flash
audit); `docs/zycast.md` and `docs/DLINK-RECOVERY-FLASH-RUNBOOK.md` (device-specific flash
paths); `docs/gotchas.md` (the accumulated lessons); `docs/redaction.md` (public-layer
hygiene); the private bench repo's rules for anything on real hardware; and
`docs/lessons/2026-12-21-lte3316-serial-free.md` (the serial-free campaign post-mortem —
the L1–L6 rules and the pre-flight that would have caught this brick on day one).

## 6. The onboarding gate checklist (copy into a new campaign)

- [ ] Discovery findings complete (steps 01–04); species identified, specimen adopted (§4.5)
- [ ] **Serial-free feasibility probed (L2, 2026-12-21 lesson)**: ARP-probe a
      healthy power-on *before any write* — reply ⇒ the bootloader's network
      runs automatically; silence ⇒ wire serial NOW while the unit is healthy
      (a console first proven on a bricked unit is a rumor)
- [ ] Boot main decoded: the automatic path's call list, from the entry
      function — which doors are automatic vs serial-menu-gated
- [ ] Bank: full, two verified copies, manifest + verification report, scope gaps stated
- [ ] Recovery ladder: every door listed, each PROVEN or marked RUMOR; no empty rung before any risky op
- [ ] Offline qualification: image built and (where possible) QEMU-booted; what simulation cannot prove stated
- [ ] Rehearsal ladder written: rungs risk-ordered, dry-run first, RAM-only before any persistence
- [ ] First image is non-hangable: initramfs, new drivers as modules, no GPIO hogs — a fallback that only covers validation failures is not a fallback (L1)
- [ ] Verdict instruments: checker of record fixed, two-way validated (P6), no open findings against it (P9)
- [ ] Composition: cross-block variable flows gated (P7); empty-environment block runs clean
- [ ] Binary-of-record: hashes pinned at every hop; superseded/ plan; K5 re-runs planned
- [ ] Tripwires: partition baselines defined; "must not change" list written
- [ ] Reviews: a different agent reviewed the procedure and said safe; risk assessment written
- [ ] Owner rows: attendance/unattended decided per stage in the decision log; boot-slot trial owner-timed
- [ ] Evidence: manifest format, banking cadence, identifier scan before anything public
