# NR7102 / NR7103 OpenWrt porting — campaign status, roadmap, and the safety/backup method

Status snapshot: **2026-12-22** (checked with `date -u`). This is the public, species-level
status surface; the live record (coordinator state, decision log, evidence, per-stage
reports) lives in the private bench repository. Pattern background:
`docs/DEVICE-ONBOARDING-PLAYBOOK.md` (the same campaign's distilled patterns, P1–P13).
Species records land in `models/` at promotion — the sibling `zyxel-nr7101.json` is the
promoted example of that final step.

---

**The floor, for the conwrt side of these ports:** a rehearsal image
(`nr7102-R0-*.bin`, a first-booted route-1 userland) reports no stable
release, and the minimum supported OpenWrt release — 25.12.7
(`docs/version-pins-ssot.md`) — refuses what it cannot order. `conwrt apply`,
`profile run`, `plan` and `flow` refuse such a unit until it is on a stable
release; during bring-up the door is `CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1`
(it proceeds, with a warning naming the reason). The rehearsal ladder's own
checkers are not conwrt plans and are unaffected.

## 1. Where each port stands

*Updated 2026-12-19: §7 carries the S4-0 freeze outcome and the approved reset-hypothesis experiments (NR7102), and the native-RAM feasibility with its QEMU rehearsal (NR7103); the table below is the 2026-12-18 picture.*

| Device | Demonstrated so far | State today | Next milestone |
|---|---|---|---|
| **NR7102** (EN7565-class CPE; no serial; stock root via a TCP door; hardware watchdog bounds every boot window) | stock root; full bank; the RAM-boot rehearsal ladder through **S4-0 — the first RAM boot of an OpenWrt kernel on the unit (2026-12-18, one attempt)**; every launcher revision preserved whole under `superseded/`; checkers of record with two-way validation; the review chain; per-stage unattended waivers | unit closed on its post-S3b boot (nothing of the session left on it or the staging host); launcher **revision 14 installed** as the binary of record; **revision-14 qualification COMPLETE: S2 (14:07:39 UTC) and S3b (15:32:39 UTC, the park + reset-test, the stock returned on a new boot in ~16.4 s) both PASSED by the letter — K5 closed** | **M3**: S4-1 (rung 2) — runbook + brief drafted and reviewed **GO-CONDITIONAL** (six conditions); the image built, defect-caught-by-review, fixed and re-reviewed **GO-CONDITIONAL**; the fix round diff-checked; the rampersist probe stopped fail-closed on a launcher fork defect (the attempt not consumed) — **the launcher fixed (revision 15 installed) and the probe re-run owner-gated**; S4-0-on-rev14 ran: **the freeze outcome** (the launch perfect, the stock not returning by itself, the designed PoE recovery intact) — **the ladder's live steps await the owner's decision** |
| **NR7103** (MT6890-class, dual-slot; no usable serial; root obtained by a researched path, nothing flashed) | root; full bank with **two verified copies** and plainly-stated scope gaps; the boot chain decoded from the bank (preloader dual copies — see §4); the route-1 OpenWrt userland **built offline and boot-tested under QEMU** before any hardware session; the whole procedure chain written, risk-assessed, and reviewed | unit on stock; **route-1 step (i) the read-only re-verification PASSED (2026-12-18: the unit byte-exactly the banked reference state — the record S0, the GPT, all 39 rows); step (ii) the stock-image rehearsal PASSED (the FIRST write: the banked image re-written into the inactive slot, byte-identical end state, the A/B record never opened); step (iii) the RAM (chroot) evaluation PASSED on its second attempt (the first stopped on a four-line procedure-text defect — the userland ran on the stock 4.19 kernel, the DHCP/RA discipline proven absent-and-baked-in, zero write)** | **R4**: the OpenWrt write into the inactive slot (behind the owner's hearing of (ii)+(iii)) |

## 2. Milestones to working OpenWrt

### NR7102 — the RAM-boot rehearsal ladder (each rung: runbook written → reviewed by a different agent → ONE live attempt, judged by a pre-registered checker)

- **M1 — DONE (2026-12-18):** S4-0, the first RAM boot of the OpenWrt kernel on the unit, via launcher revision 12 and the pairing of record (launcher + image + DTB, hashes pinned at every hop).
- **M2 — DONE (2026-12-18):** revision-14 qualification complete — the documents review delivered (GO-CONDITIONAL; 128/131 literals MATCH); **S2 PASSED by the letter (14:07:39 UTC, one attempt); S3b PASSED by the letter (15:32:39 UTC, one attempt: the park + reset-test, the 66-line live template complete, the stock returned on a NEW boot — `door ready` on the first attempt, reset-to-door ≈ 16.4 s; tripwire ten MATCHES before / ten SAME after, no crash record, `/data` unchanged, the unit closed clean). K5 is closed on revision 14.**
- **M3:** S4-1 — the kernel's earliest markers in RAM (the decompressor, the device tree,
  `prom_init`). The rung-2 runbook + operator brief are DRAFTED (m023) and independently
  reviewed **GO-CONDITIONAL** (m024, 2026-12-18): the observation channel is a RAM rendezvous
  (kernel-side marker writes at PA 0x0c400000 + the door's `/dev/mem` read-back — the clock
  alone cannot separate this rung from S4-0, netconsole registers too late, and the launcher
  cannot see post-jump). Six launch-message conditions stand before any session: the OQ
  dispositions (recorded, per the review), the R-0″ image (`ramboot_stop_at=2` + the marker
  writes) built and reviewed under a non-colliding bank name, the rampersist probe run once
  BEFORE the rung, the S1–S3 fix round diff-checked with the offline tests re-derived green,
  S4-0-on-rev14's §G row 1 with its measured reset timing, and the GO row quoting the review
  with the owner-fixed attendance. The fix round and the image build are DONE and banked
  (2026-12-18 evening): the fix round applied S1–S7 with two re-derived offline tests
  (the composition stand-in — fixed text PASS, pre-fix text FAIL exactly on S1 — and the
  §E harness, 16/16 including the step-4 read-back-failure case; both re-run by the
  coordinator), and the R-0″ image (`nr7102-R0-a5f3208-HDR2.bin`, stop_at=2 + the §B
  marker records at PA 0x0c400000 through the kseg1 alias; write-set audited to exactly
  192 single-byte stores, no flash code; gates 11/11 + 19/19) is banked 19-files-OK under
  the non-colliding name `rehearsal-s4-2-stop2-mem192`, with the decode script of record
  (positive control 3/3 WELL-FORMED) and OQ-5 confirmed (checkpoint 1's feed at/after
  marker 3). The image's adversarial review then **NO-GO'd that build** (IA1: the three
  marker records all wrote to one page slot — caught from the disassembly before any
  session, the unit never touched; §3 item 4), and the diff-check closed the fix round
  CONDITIONAL-closed (every hunk backed; its one finding, DC1, closed by the coordinator
  from the decision log). The IA1 fix round landed (one line, the r2 rebuild under a new
  bank name) and its re-review returned **GO-CONDITIONAL** (binary-side green everywhere;
  the §B values pinned). The rampersist probe then **stopped fail-closed at its own
  designed refusal** — a launcher fork-path defect (the pagemap fd inherited across the
  fork), found at zero cost (nothing stamped, the attempt not consumed, the unit
  untouched); **the fix is launcher revision 15, built, reviewed GO-CONDITIONAL, and
  INSTALLED** — the probe re-runs as a new session when the owner speaks. **S4-0 on
  revision 14 ran (2026-12-19 01:04Z): the launch was template-perfect, but the stock
  never returned by itself — the designed PoE recovery brought the unit back intact (all
  partitions unchanged, no crash record); T_max was not measured.** The owner has heard
  this; the ladder's live steps await their decision. **The follow-up analysis
  (`re/freeze-analysis-20261219.md` + `re/reset-path-read-20261219.md`) reframed the
  question: the prior rung's 48.7 s "consistent with" reading was probably the
  rehearsal kernel's own panic reset, not the watchdog — the freeze was the first clean
  test of the designed exit and it is negative (nothing disarmed the watchdog; no
  unprepared expiry reset is documented in the banked source). The decisive experiment
  is a one-line sub-threshold probe (a < 3 s watchdog window, the proven regime) —
  decisive both ways; the owner's decision packet (the outcome, the analysis, the
  annex, the ready stack) is complete and banked.** The fast-path transfer (the owner's
  adoption of the proven > 389× lever) is authored in the session texts and cleared by
  its review. **Since §10 (2026-12-20): the pull form is proven live, and the RAM rendezvous
  did not survive a warm return — the marker page read back as a diagnostic fill — so this
  rung's instrument is an open design decision again.**
- **M4:** the later rungs — the kernel to userspace init in RAM; the RAM-persistence probe (rehearsed offline, re-pointed for revision 14; **not run — and §10 found two kseg1-written RAM regions that did not survive a warm return: what survives, and how it is read back, is the open question**).
- **M5:** the flash-write qualification — the reviewed procedure that writes OpenWrt persistently. **This rung, like every flash write on this device, is owner-gated by the lane's stop-list.**
- **M6:** the first persistent OpenWrt boot, with the stock preserved as the fallback path.
- **M7:** promotion — the species record in `models/`, the patches, and the upstreaming work (the EN7565 upstream research is banked).

### NR7103 — route 1 (stock kernel + OpenWrt userland, written into the INACTIVE slot)

- **R1 — DONE (2026-12-18):** the read-only re-verification — every gate green, the unit
  byte-exactly the banked reference state (the A/B record S0, the GPT, 37/39 partition rows
  MATCH + the 2 expected mounted-rw drifts; no write of any kind).
- **R1.5 — DONE (2026-12-18):** the stock-image rehearsal — **the first write of the campaign**:
  the banked stock image re-written into the INACTIVE `rootfs_b` (128 MiB in 9.15 s), read back
  twice (the tool's and the unit's own hash) — **byte-identical end state, the A/B record never
  opened, the unit on slot A throughout, no reboot.** The write class is exercised on hardware
  with zero content change.
- **R3 — DONE (2026-12-18):** the RAM (chroot) evaluation of the OpenWrt userland under the
  running kernel — complete on its second attempt (the first stopped at its own pre-registered
  gate on a four-line procedure-text defect; the fix was banked and the re-run went green):
  the userland ran on the stock 4.19 kernel for the first time (the daemons' bounded exits), the
  DHCP/RA discipline proven absent at runtime and baked into the image's uci-defaults, the
  generated config clean, zero write to flash, the A/B record still S0. One honest NOTE: the
  loop-mount diagnostic failed with EINVAL, so "the stock kernel can mount our squashfs" stays
  unproven (the write does not depend on it).
- **R4:** the OpenWrt write into the inactive slot — **owner-gated: waits for the owner's hearing
  of (ii)+(iii)** (the image d6b663cc…; the rollback form is the banked stock image; the
  procedure and risk assessment reviewed and accepted).
- **R5:** the boot-slot trial — **owner-timed, never agent-timed**: the irreducible risk is the boot-area switch itself (not recoverable by power cycle; the only hardware door is a BootROM download window that exists solely in the older preloader copy — see §4).
- **R6:** from route 1 to the full port (the feasibility study and community-port research are banked).

## 3. Progress review — what the discipline caught

Three real faults were caught by pre-registered gates with **zero wasted hardware attempts**
(the unit's partitions verified unchanged at every stage):

1. **A composition failure at the fit-commit** — an env file declared 3 of the 4 variables a
   later block consumed; the session stopped at the dry-run gate, the unit untouched, the
   attempt not consumed.
2. **A checker-of-record false-DEVIATE on a CORRECT transcript** — a stale page-count literal
   (the checker expected `1 page(s)`; the payload's real page list prints `2`). The
   pre-registered STOP held; no launch was misjudged. The fix (round 5) tied the expected
   count to the payload and added the cross-check.
3. **A known review finding not carried forward** — a finding written hours earlier ("this
   checker will DEVIATE on a correct S4-0 transcript") was carried by no document of the
   following rounds. The lesson became the "open findings block instruments named as checker
   of record" rule (playbook P9) and a recommended automated gate.
4. **An image defect that would have burned the rung's only attempt** (2026-12-18) — the S4-1
   image's three kernel-side marker records all wrote to the same page slot (the slot offset
   missing from the store destination), so even a perfect boot would have decoded as "the
   observation channel failed" BY CONSTRUCTION. The adversarial image review caught it from
   the disassembly (NO-GO; every gate, hash and provenance check green — the defect was in
   the one claim no offline gate covered) before any session ran; the unit was never touched.
   A one-line fix, a rebuild under a new bank name, and a re-review followed.

## 4. The safety and backup steps, as practiced

- **The stop-list** (owner-gated, never dispatched unattended without a decision-log row):
  any flash write on the NR7102; the stock's firmware receiver; a second attempt of any
  stage without an evaluation; the NR7103 boot-slot trial.
- **Written risk assessment + a review by a different agent** before every live session; the
  review must re-locate prior findings at the current text and must say safe.
- **One attempt per stage, pre-registered verdicts** — the judgment instrument is fixed
  before the attempt; deviations STOP the session; no retries without an evaluation.
- **Tripwires** — partition-hash baselines read before and after every stage and compared
  (`MATCH`/`SAME`), plus the explicit must-not-change list; the bank's own fitness is
  re-proven before a campaign's first rung (R1 exists for this reason).
- **The bank** — the full backup of every boot-deciding partition BEFORE any state-touching
  work: two copies on different machines/volumes, each with `sha256sum -c` clean and its own
  verification report; scope gaps stated plainly (NR7103: the large `user_data` partition is
  banked as a peek; RPMB never banked, role unestablished — **no boot-deciding partition is
  absent**). Banks move only with verify-then-remove tooling, and every text naming the old
  path gets a dated note, never a silent rewrite.
- **The dual-copy boot-chain analysis** (NR7103, from the bank's own bytes): a 2024 preloader
  copy serves the running slot; a 2022 copy serves the other — the BootROM download window
  exists ONLY in the 2022 copy, so a torn running preloader is "the one true brick" class.
  The recovery ladder is derived from evidence like this, not from vendor documentation.
- **The decision log** — the owner's rows (attendance waivers, NO-GO classes) are the only
  source of "unattended is allowed"; launch messages carry the row's conditions verbatim.
- **Evidence discipline** — manifests (`INDEX.md` + `SHA256SUMS`) at every milestone, a
  commit per milestone, and an identifier scan before anything public (this document
  included).

## 5. The tooling the campaign used

| Tool | What it does | What it proved | Where |
|---|---|---|---|
| `move-with-manifest.sh` | Archival moves: copy → verify EVERY file by sha256 AT the destination → only then remove the source; writes `INDEX.md` + `SHA256SUMS` at the destination; refuses non-empty targets | ~7,200 files moved across hosts in the 2026-12-18 storage consolidation with zero unverified deletions | private bench repo (methodology branch) |
| `runbook-flow` prototype | Layer 1: static composition gates (cross-block variable/env-file flows, artifact references by sha256, placeholders, `bash -n`, a checker-of-record gate against an open-findings registry). Layer 2: execution against a recording stub with fail-closed fault injection; journal, evidence manifest, report, replay | 83 tests; independently reproduced on a second host; its Layer-1 target class is exactly the composition failure that stopped the live session (§3.1) | private bench repo (methodology branch) |
| `evidence-index.py` | Compact evidence indexes and diffs over banked evidence | token/lookup efficiency for large evidence trees | private bench repo (methodology branch) |
| Checkers of record (per revision) | Transcript judgment: MATCH on known-good, DEVIATE on mutants; fixture and mutant generators beside each checker | the §3.2 fault was found and closed by exactly this two-way discipline | the lane's test tree |
| The tripwire | Partition-hash baselines with expected-directory manifests; read-only pulls compared before/after each stage | partitions verified unchanged at every stage of both campaigns | the lane's runbook tooling |
| Pairing-of-record pinning | Launcher/trampoline/image identity (sha256, sizes, DTB offset) pinned at every hop — build host → staging host → unit — and re-verified on arrival | no artifact identity drift across 14 launcher revisions and every session | the lane's runbook gates |
| The coordinator pattern | A coordinator-of-record session holding a regenerate-whole STATE file; hourly checkpoints; mission files with hard boundaries; at most one second-lane worker beside an operator; TUI session hygiene (`close-idle-tui.sh`) | 20+ agent sessions across two hosts with no cross-lane state leakage and no orphaned panes | this campaign's process (documented here as the pattern) |

## 5.5 The transfer-throughput lever (proven 2026-12-18)

Every live session's slowest phase was the door push (~2.7 KB/s: the 7.9 MB payload ≈ 48 min). The
offline census found the stock's userspace carries a full `curl` plus busybox `wget`/`nc`/`tftp`
applets; the reviewed probe session (read-only checks + ONE RAM-only 1 MB test transfer,
tripwire-bracketed) settled all three unknowns on the unit: the applets run, the unit can open
outbound TCP to the staging host, and **the measured rate is > 1 MB/s — > 389× the door's rate**
(the whole 1 MB test file inside one unit-clock second, a conservative floor; verification by
size + md5 + the launcher's own sha256). Adopting the fast-path transfer (the unit PULLS the
payload) in future runbooks is an owner decision on this proven lever, via its own reviewed
procedure.

## 6. Reading order for a new campaign

`AGENTS.md` (binding rules) → `docs/DEVICE-ONBOARDING-PLAYBOOK.md` (the patterns, P1–P13,
with this campaign's case studies) → this document (where the campaign stands and what
remains) → `prompts/step-05-bank-and-qualify.md` (the operational bridge) → the device
specific runbooks in the private bench repo when operating on real hardware.

## 5.6 The methodology workstream (complete and merged, 2026-12-19)

The owner's §3–§8 methodology charter is delivered and **merged into the bench repo**: the
review-process retrospective with a machine-readable taxonomy of 857 findings across 26 lane
documents (vm-01); the automation-tools comparison — 30 requirements anchored in this lane's own
implementations, 33 tools, the verdict *extend pytest, keep the runbook format's safety
semantics, labgrid+flock for ownership* (vm-02); an executable runbook prototype (83 tests) that
detects exactly the composition class which stopped a live session (vm-03); the
simulation-coverage matrix — 150 cells distinguishing what offline harnesses prove from the
silicon-only facts, with the fork-path defect (found only on hardware) closed offline since
(vm-04); the storage/efficiency report and a verified reaping plan — ~339 GB reclaimable, ~354 GB
owner-gated, ai-legion urgent at 99% (vm-05 + vm-07); and the cross-device reuse matrix with the
per-family generalization ledger — the "same-board sibling" assumption refuted, family facts to
enter new profiles as hypothesis only (vm-06). The A–H deliverable map of the owner's brief §10
is complete.

## 7. 2026-12-19 — the freeze, the reset-hypothesis experiments, and the NR7103 native-RAM route

**NR7102 — the S4-0 freeze (2026-12-19, 01:04 UTC, one attempt).** The launch was template-perfect: the dry
run's hard gate green, the live transcript matching the checker of record to the last line before the drop
(the park in 10 ms; the wire ended after the other three VPEs were parked). **The stock did not come back by
itself.** The unit was recovered by the runbook's last rung — one PoE cycle — and closed clean. So the first
RAM boot of an OpenWrt kernel on this unit ended in a freeze, and the earlier revision-12 return, read at the
time as "the hardware watchdog expired and reset", is **no longer a proven warm exit**.

**What the analysis changed.** Re-reading the kernel's reset path against the freeze produced a different
attribution: that return was most likely a *panic reset* — on this SoC the kernel's `panic()` path is a single
store to the reset-control register — rather than the watchdog expiring. The hypothesis had never been
tested directly. The decision package the owner approved on 2026-12-19 is therefore **two one-attempt
experiments inside the same S4-0 envelope**, each behind its own adversarial review and GO row:

1. **The deliberate-panic probe** — an image whose kernel panics deliberately at the first checkpoint, so
   that the reset path is exercised on purpose. The reading is the clock: a return before any watchdog
   window means the register resets; a return inside the watchdog band is inconclusive (pre-registered, not
   interpreted); no return is the freeze again, with the PoE rung as exercised.
2. **The sub-threshold probe** — a one-instruction fork of the launcher's trampoline (launcher revision 16)
   that loads the watchdog below its threshold for the first time, at a longer interval than the stock
   firmware's own prepared arm. Its review states the caveat plainly: whether the window is truly
   sub-threshold depends on a bus clock that has never been read on the unit.

**What the review chain caught — the most useful result of the day.** The first panic-probe image was
returned **NO-GO**: its command-line token never parsed, because the kernel's number parser read past the
space into the next token and returned an error. The deliberate panic would never have fired, and the
session would have re-run the freeze and been read as a refuted hypothesis. The reviewer proved it three
independent ways by executing the image's own code; nothing had touched the unit. The rework added a parse
helper and a new build gate that *executes* the parse on the linked command line, with a negative control
that fails on the defective image; the re-review returned GO-CONDITIONAL, its conditions on the launch text
and the record. The lesson is now a lane rule: **no candidate reaches a reviewer before its own gates —
including one that executes the new code on the built bytes, with negative controls — have been run.**

Launcher revision 16 was built, reviewed (GO-CONDITIONAL) and conditioned in parallel; it is not installed.
The deliberate-panic session was dispatched on 2026-12-19; its result is recorded in the private decision
log and will be summarized here in the next update.

**NR7103 — the native-RAM route, rehearsed.** The feasibility study closed the clean paths one by one from
banked bytes: the stock kernel has `CONFIG_KEXEC` unset and it cannot be supplied as a module; the
NR7102-style userspace launcher has no write primitive on arm64; the BootROM download window sits behind a
forbidden persistent boot-selection change; the chroot cannot hand over without kexec. The one genuinely
non-persistent route is **a kexec-class handover implemented as an unsigned kernel module** — the vendor
kernel accepts unsigned, version-matched modules. Its **QEMU dress rehearsal passed** on a stock-class 4.19
kernel: the module loads without a signature, resolves the unexported reset symbols by name at run time
under KASLR, parks the other CPUs, turns the MMU off through its own trampoline, and jumps into the OpenWrt
6.6 kernel, which boots to a root shell with SSH listening. The rehearsal caught four real module bugs
offline. It has **not** run on hardware. The design review — the lane's decode-before-probe gate: the load
path, the handover sequence against the kernel's own kexec code, the failure model, and the
persistent-state question — is the next step; any device session needs the owner's explicit go, and a
permanent install is outside the current directive.

**How far a permanent install is — stated plainly.** Neither OpenWrt has run to a working system on its
hardware yet. The NR7102's bootloader falls back only on an *invalid* image (a valid image that hangs early
is unrecoverable without a serial console whose pads are not yet located); the NR7103's
three-failed-starts slot switch is decoded but has never been observed live. A ranked list of what most
reduces the brick risk on these two devices — a proven second door first; verified backups with a restore
drill; a full RAM boot with a management door before any image sits in a bootable slot; staging only into
the non-booting slot; a counted trial boot; a hang that must cause a reset; a read-back after every write
— is banked beside this report in the bench repository.

## 8. 2026-12-20 — the deliberate-panic probe: POSITIVE — a designed warm exit exists

The first of the two approved experiments ran on 2026-12-19 at 23:43 UTC, one attempt, inside the S4-0 envelope
and in the push form the earlier session had used. The RAM-booted kernel reached its first checkpoint, parked
the other three cores in 10 ms, panicked deliberately, and the panic path's single store to the SoC's
reset-control register reset the unit: **the stock system was back 17.7 s after the drop — before any watchdog
window.** In the review's pre-registered words: *a reset before any watchdog window — the register resets:
H1's link, and a designed warm exit exists.* The transcript matched the checker of record line for line, the
dry run had passed its hard gate beforehand, and all ten boot-critical partitions were identical before and
after; the unit closed clean on the boot its own reset produced, with no power cycle. The session took
2 h 03 min in total, against the earlier frozen session's 2 h 31 min.

**What it shows, and what it does not.** The store resets this SoC, and a deliberate panic at a checkpoint is
a designed way to hand a unit back to stock from a RAM-booted OpenWrt kernel — on ONE observation (± 1.5 s).
It does not show that the earlier revision-12 return was the same mechanism (still the best fit), anything
about the hardware watchdog's own arm, or the stock firmware's prepared reset. The reading also carried a
pre-registered ambiguity — a refused launch can return at about the same time — and the rule settled it in
advance: in that band the transcript decides, and it showed the park and no refusal.

**A second result beside it.** This was the installed launcher revision 15's first time on hardware; its
launch stages and the park were template-perfect, exactly as its review's written disposition had predicted
from the source identity with the silicon-proven revision 14.

**What it changes.** The earlier freeze was an exit problem, not a boot problem: the kernel boots and parks
correctly; what was missing was a way back. That way now exists and is demonstrated. The watchdog's own
behaviour — the backstop for a hang *before* the checkpoint — remains the open question, and it is exactly
what the second approved experiment (the sub-threshold watchdog reload, launcher revision 16) measures.
Revision 16 is built, reviewed, conditioned and installed as the host-side binary of record; its session
follows behind its own GO row.

## 9. 2026-12-20 — the sub-threshold probe: POSITIVE — the pair complete, two designed warm exits

The second approved experiment ran on 2026-12-20 at 04:39 UTC, one attempt, inside the same envelope and
again in the push form, with launcher revision 16 — the build whose trampoline differs from every earlier
revision by one instruction: the watchdog is loaded with a short countdown (about 0.7–2 s across the
candidate clock band) instead of the stock's long one. **The stock system was back 15.7 s after the drop —
where the fork predicted, not in the stock's own long-reload band (33–39 s).** In the review's
pre-registered words: *the reset came from the sub-threshold expiry — the fork's mechanism works on silicon.*
The transcript matched the checker of record line for line, the dry run had passed, the unit's own checksum
of the launcher (read on the unit before the launch) confirmed the forked binary, and all ten boot-critical
partitions were identical before and after; the unit closed clean with no power cycle.

**What it shows, and what it does not.** On one observation: the trampoline's watchdog reload takes on this
silicon and its expiry resets. It does not show the bus clock itself — the review's caveat is bound to the
reading (*the window is sub-threshold if and only if the unit's bus clock exceeds 66.7 MHz — never read on
the unit; the window sits in a gap, not the stock's proven regime*), so a clock inside the candidate band is
an inference from the timing, not a measurement; nor the stock firmware's prepared reset arm; nor whether
the watchdog's threshold stage is edge- or level-triggered (a positive is decisive regardless of that).

**The pair together.** Three RAM boots on this unit have now been template-perfect — the kernel boots, parks
the other three cores in about 10 ms, and reaches its checkpoint — and there are **two demonstrated ways to
hand the unit back to stock from inside the RAM-booted kernel**: a deliberate panic (17.7 s) and the
trampoline's short watchdog reload (15.7 s). **The earlier freeze was an exit-design fact, not a boot
problem:** the pre-fork reload's long countdown crosses the watchdog threshold; the short one does not.

**What remains before the next rung.** The next live steps are owner decisions, each behind its own review
and GO row: a longer RAM boot using the demonstrated deliberate reset as its exit; the RAM-persistence
re-run on the new launcher; and two short qualification sessions last run on the older launcher. On the
NR7103, the module-handover design's first two offline conditions closed under emulation — the vendor's
module layout recovered from the stock bytes, the silent no-init load reproduced and fixed, the reset and
the jump to the 6.6 kernel with its door both passing — and nothing has run on that unit.

## 10. 2026-12-20 — the early-console probe: POSITIVE (the kernel's own early-console path works on silicon); the fed image's first run back in-band — the fourth return by a designed exit; neither RAM instrument survived
Two further one-attempt sessions ran on 2026-12-20, both in the pull form (§5.5), now proven live end to end.
In emulation — never on the unit — the lane had found that its kernel, as then built, faults in timer
initialization, and that the "stop at the first checkpoint" images stop only the watchdog feed, not the kernel;
so, on its reading, §7's frozen kernel ran on and hung before that fault (amending §9's "not a boot problem"),
the first suspect being its earliest serial output — a UART poll 29 instructions after that checkpoint. **B1**
runs the kernel's own early-console path, then panics deliberately on that spot; **S2** is the "fed" image (the
timer fix, a watchdog feed and a RAM trace at every stage), built to always come back.

**B1 — POSITIVE (18:04 UTC, launcher revision 15). The stock system was back 17.7 s after the drop — the centre
of the band the review pre-registered (16.6–25.1 s).** In its words: *the UART output path works on silicon AND
the designed exit works there … nothing past the site is shown.* On ONE observation the kernel's early-console
path works on this silicon and the designed panic at the site resets the SoC — the third return by a designed
exit; the transcript matched the checker of record and ruled out a refused launch; ten boot-critical partitions
were identical before and after. **The markers did not survive:** the read-back returned 0 of 3 — a diagnostic
fill, not the records. The kernel's RAM log, the only way to tell the site's panic from a fatal exception's,
was conditional on the markers and was not read: that residual (the review's SB1) is unadjudicated.

**S2 — an in-band return (21:11 UTC, launcher revision 16). Back 18.7 s after the drop (17.9 s on the raw
uptime reading), in the pre-registered band of 17.4–21.1 s** — the fourth return by a designed exit; the
transcript and the ten partitions as in B1; no power cycle was needed in either session. **The RAM trace did
not survive:** the header read back as a diagnostic fill, not the image's magic. Both outcomes were
pre-registered before the launch; the negative one was taken as written (one read, no retry): *record the
negative (it is evidence), fall back to the clock+transcript bands.* **Where the kernel stopped is
unresolved:** the clock names neither the place nor the exit that returned it, and the raw reading does not
fully exclude a stop in the decompressor. **So the RAM-logging leg is dead for this reset class:** two
instruments 16 pages apart, written through the same uncached kseg1 alias, lost to the same fill.

**What it changes.** The exit design is proven (a RAM boot with no deliberate stop has run once and come back
by itself); naming where the kernel stops is not. **The next instrument must leave the unit by the network
before the reset or sit in a region that survives it; the design is the owner's next decision.** Both attempts
are spent: any live step needs a new review, a new GO row and the owner's word.

**Two discipline notes.** (1) *A gate can be unmatchable on the unit — and still work.* B1's first dispatch
stopped fail-closed at its pull identity gate: the unit's BusyBox `ls` colorizes filenames, so a pattern
written for a bare name cannot match the right answer. The launch was never typed, the pulled file removed and
verified gone, the attempt not consumed; a fix of two glob characters passed live at the next dispatch. (2) *A
pre-registered negative branch fires as written* — the negative was recorded as evidence, nothing
reinterpreted.

## 11. 2026-12-26 — the build half, offline: the lost rehearsal repository re-created, and the fed image rebuilt byte for byte
No unit was touched in this session. Its subject was the build: the repository behind the RAM-boot rehearsal
lived only on one disk and was lost in a cleanup on 2026-12-24, which left the rehearsal tree without a history
and blocked every further image (the time-coded ladder of §10's "next instrument" needs a commit to build from).

**The repository was re-created, and the image of record came back byte for byte.** The pushed base plus the
difference still on disk — 15 files: the eight rehearsal kernel patches, four target files, three first-boot
files — gives a new commit with new hashes and the same content. Rebuilt through it with the lane's own build
scripts, the "fed" image of §10 reproduces exactly (`dec845bd…e22c`, kernel, device tree, initramfs and the
unstripped kernel file included), in two independent runs from two different new commits — **once three values
derived from git are pinned**: the revision string, the build date and the base-files release counter.

**Three things any rebuild must know.** (1) *The image carries its repository's identity.* The commit's short
hash, its commit time and its distance from the base are written into the version files, the package database,
every initramfs timestamp and the kernel banner; a repository with new hashes cannot reproduce an old image
without pinning them. Pinned, the unpinned rebuild differs in exactly those places — 7 of 1,069 initramfs files,
1 of 67 packages — and in nothing else. (2) *Environment variables do not pin them.* The build system honours
`REVISION` and `SOURCE_DATE_EPOCH` from the environment only in recursive makes and recomputes both from git at
the top level; the pins have to travel as make command-line variables (`MAKEFLAGS`). A branch must also not be
given an upstream: the revision string names the merge-base with it when one exists. (3) *A build tree cannot
be copied to another path and rebuilt there.* Host tools record absolute paths in their stamps, so a relocated
copy rebuilds them all — and, on the build machine in its present state, fails at the package tool: a
from-scratch build is at risk there until that is understood. The tools staged on 2026-12-15 are what the image
reproduces with; they are to be preserved.

**What it changes, and what not.** Repeatability — gate E0 — is shown, in isolation. It is not yet applied to
the tree of record: that is the coordinator's and the owner's decision (re-create the repository in place, or
wait for the owner's restore of the lost history from an off-host backup). Nothing moved on E1–E3; the next
instrument is still unbuilt, and its build is now a matter of minutes once that decision is taken.

**A source audit on the side.** Upstream OpenWrt has no EN7580 subtarget in its main branch; the draft pull
request that adds one carries no board description for this model. The timer initialisation fix the rehearsal
found in emulation — an out-of-bounds write in the EN7580 clock-event driver on a single-processor kernel — is
still absent from the kernel source the port builds from. The port's vehicle is a main-lineage snapshot: newer
than the 25.12 release line by ancestry, but not a release.
