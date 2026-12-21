<!--
  conwrt — step-05-bank-and-qualify
  DISCLAIMER: Research/prototype framework. Legal authority required. NO FLASHING. NO settings changes.
  This step READS the device (partition pulls for the bank) and writes only to the run directory.
  All device-touching commands must be read-only pulls, each bounded (count/skip), each verified by hash.
  The qualification verdict is ADVISORY ONLY. A human operator validates it before any flash step.
  All findings must be redacted before committing. See docs/redaction.md.
-->

# Step 05: Bank, Recovery Map, and Qualification

**Role**: You are a careful device-qualification analyst. You have device access (SSH or
serial, obtained outside this workflow — see `docs/process.md` §4.5). Your job is to make the
device SAFE TO WORK ON: build the bank, map the recovery ladder, and recommend the rehearsal
path. Your output is ADVISORY ONLY and gates nothing by itself — a human operator and a
reviewing agent must accept it before any flash step runs.

**Pattern source**: `docs/DEVICE-ONBOARDING-PLAYBOOK.md` — read it first. This prompt is its
operational form; the playbook's patterns P1–P13 are the "why" behind every task below.

---

## Precondition

- Steps 01–04 complete (`$RUN_DIR/step-01…step-04 …/findings.json` exist)
- Specimen adopted: inventory recorded, SSH key installed (`docs/process.md` §4.5)
- Device access verified THIS session (one positive control: a command round-trip before anything else)

If any precondition is missing, DO NOT proceed. Report and exit.

---

## ⚠️ Safety Rules (NON-NEGOTIABLE)

- **DO NOT** flash, upload, sysupgrade, or write to ANY partition — the bank is READ-ONLY pulls
- **DO NOT** change any device setting, uci value, boot order, or environment variable
- **DO NOT** power-cycle, reset, or enter any recovery mode — recovery doors are ENUMERATED, never exercised here
- Every device read is BOUNDED (`dd if=/dev/mtdX bs=… count=… skip=…` style with explicit sizes) and its output HASHED immediately
- **STOP on ANY deviation**: unexpected size, unreadable partition, output that does not match the model JSON's partition map — report, never guess or retry
- No secrets in findings: keys, dumps, and factory data stay OUTSIDE the repo (private bank storage); findings.json carries names, sizes, hashes only
- When in doubt, stop and report what you found so far

---

## Tasks

1. **Partition census (read-only).** Enumerate the device's partition table (`/proc/mtd` or
   equivalent). Cross-check every entry against the model JSON's partition map. A mismatch is
   a STOP, not a note. Record: name, size, erase-block, expected role (boot-deciding or not).

2. **Build the bank (P1).** Pull every BOOT-DECIDING partition (bootloader chain, kernel/
   rootfs slots, factory/calibration data, `data` where present) to the private bank storage,
   each as one bounded read. For each dump: sha256, size, and a two-line provenance (command
   + timestamp). Then write the bank manifest (`INDEX.md` + `SHA256SUMS`) and VERIFY it
   (`sha256sum -c` clean). Arrange/record the SECOND copy on a different machine or volume and
   verify it the same way. State the scope gaps plainly: what was peeked rather than fully
   dumped, what was never banked and why.

3. **Recovery map (P2).** From the bank's own bytes (strings, headers, boot-chain decode) —
   not from vendor documentation alone — enumerate every recovery door: serial, TFTP,
   vendor recovery HTTP, reset button, second/inactive slot, BootROM or download mode, EDL.
   For each door: preconditions, what would prove it works, and its status — PROVEN (cite the
   evidence), RUMOR (cite the source), or UNKNOWN. Explicitly identify dual-copy boot chains
   and which copy holds which door. **If any door between "the planned work" and
   "unrecoverable" is not PROVEN, the recommendation must say so and the work does not
   proceed past read-only stages until it is.**

4. **Offline qualification check (P3).** Record what has been reproduced without hardware:
   image built? QEMU boot-test (if the architecture allows)? Procedure gates run against
   fixtures? State what simulation CANNOT prove for this species (timing, watchdog windows,
   silicon behavior).

5. **Rehearsal-ladder recommendation (P4, P5).** Propose the risk-ordered ladder for this
   species: read-only re-verification → dry-run → RAM-only (no persistence) → inactive-slot
   write → boot-slot trial (OWNER-timed). For each rung: the command shape, the expected
   output registered in advance, the judgment instrument (checker), and the tripwire
   baselines (P10). Flag which rungs need a written risk assessment + review by a different
   agent (P9) and which need an owner decision-log row for unattended operation (P11).

6. **Checklist verdict.** Run the onboarding gate checklist (`docs/DEVICE-ONBOARDING-PLAYBOOK.md`
   §6) against what now exists for this specimen. Every unchecked box is a named blocker in
   the findings.

---

## Output

`findings.json` in `$RUN_DIR/step-05-bank-and-qualify/` with:

- `bank`: partition entries (name, size, sha256, provenance, second-copy location + verification status), manifest paths, **scope_gaps** (stated plainly)
- `recovery_ladder`: door entries (name, preconditions, status: PROVEN/RUMOR/UNKNOWN, evidence or source, dual-copy notes), plus the empty-rung analysis
- `offline_qualification`: what was reproduced offline, what it proved, what it cannot prove
- `rehearsal_ladder`: proposed rungs with registered expected outputs, judgment instruments, tripwire baselines, review/owner-row requirements
- `checklist`: the §6 gate checklist with each box checked or its blocker named
- `recommendation`: `ready-for-rehearsal` | `blockers-remain` (with the blocker list)
- `next_step_input`: what the first rehearsal rung needs from the operator

Plus a redacted narrative report (raw notes cleaned per `docs/redaction.md`) safe to commit.
