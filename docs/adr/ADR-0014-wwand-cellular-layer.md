# ADR 0014: wwand is the NR7101 cellular layer — upstream, not the fork

Status: accepted
Date: 2026-12-09
Supersedes: the "wwand from our fork" recommendation in
[NR7101-CELLULAR-GUIDE](../nr7101/NR7101-CELLULAR-GUIDE.md) §0 (2026-11-04)
Relates to: [PINNED-STACK](../nr7101/PINNED-STACK.md),
[NR7101-ZERO-TO-DATA](../nr7101/NR7101-ZERO-TO-DATA.md), conwrt#1052, conwrt#1056

## Context

The NR7101 needs a cellular layer. Two candidate shapes exist:

1. **wwand** — a native QMI/MBIM/NCM connection manager for OpenWrt that owns the
   modem, the PDP context lifecycle, the SIM/eUICC, and the recovery ladder.
2. **Hand-rolled ECM** — what conwrt#1052 shipped: put the modem in ECM
   composition, run DHCP on `usb0`, add it to the WAN zone, and assert traffic.

The hand-rolled ECM path works and is merged. It was also expensive to get
right, and its cost is the evidence for this decision: an eSIM install that
needed a bespoke host relay, manual APDU-transport selection (`at_csim` vs
`at`), hex-case handling, logical-channel opening and closing by hand, a
`6999` channel wedge that looked like dead hardware, and a QMI bearer that
dropped after ~5 s because nothing held the WDS client. Every one of those is
a problem wwand already solves.

The decision point is narrower than "wwand or not": **which wwand**. A
2026-11-04 recipe in the guide says "wwand from our fork"
(`Amperstrand/wwand@feat/nr7101-rg502q`). A 2026-12-01 note directly above it
says "Superseded — pin upstream, not the fork." Both statements are live in
`master` in the same document. That contradiction is the doc-drift failure
class this project's own eSIM lessons warn about, and it is what this ADR
settles.

## Decision

**wwand is the cellular layer for the NR7101, adopted from upstream
`ddimension/wwand`, pinned by artifact — not from the Amperstrand fork.**

### Evidence for "upstream, not the fork"

| Claim | How it was verified | Result |
|---|---|---|
| The fork carries no commits of its own | `gh api repos/Amperstrand/wwand/compare/ddimension:main...main` | `ahead: 0, behind: 9` — the fork is a **pin, not a divergence** |
| The fork's one patch is upstream | `docs/nr7101/PINNED-STACK.md` §"The wwand question"; `modem_init_qmi.uc` treats `GET_VERSION_INFO` as best-effort | Landed in evolved form |
| Upstream is alive | same compare call | 9 commits ahead of the fork |
| Our modem is first-class | `atport.uc` carries `2c7c:0800`; `atcmd.uc`/`atcmd_parse.uc` carry RG502Q-EA fixes verified on hardware | Supported |
| The pinned artifact is real and fetchable | downloaded it and hashed it (2026-12-09) | `e2bc145a…162c`, **340,614 bytes — byte-identical** to PINNED-STACK |
| The abstraction covers our pain | `esim_bridge.uc` spawns lpac over `LPAC_APDU=stdio` so wwand owns the APDU channel | Exactly the class we hand-rolled around |

Adopting the fork would add divergence for zero benefit. **"Use the fork" and
"use upstream" are the same artifact; only one of them has to be maintained.**

### Evidence for "wwand, not hand-rolled ECM"

wwand absorbs, as first-class code, the specific defects this project hit:

- **APDU transport auto-selection** — MBIM UICC → QMI UIM → AT → QMI Send APDU
  with the channel opened by hand (`sim.uc`). We hand-picked `at_csim` and
  wrote a relay because we had no such chain.
- **`61xx` chaining and `6Cxx` resend** (`apdu_complete`) — we never
  implemented these and would have had to.
- **The eSIM write path** — some eUICC/modem combinations refuse ES10c writes
  over the QMI channel with `undefinedError 127`, so writes route through lpac.
  This is the `6985` class we spent the most time on.
- **The doors we had to discover by probing** — `wwandctl sims` (card↔seat
  map), `slot <n>` (daemon-managed seat switch), `reset` (GPIO modem reset).
- **A recovery ladder** — opmode → modem reset → board power-cycle/reset-GPIO
  → reboot, plus a zero-rx watchdog. We had none of this.
- **A held context** — the daemon owns the PDP lifecycle, which is exactly why
  our QMI bearer died after 5 s and why ECM was needed at all.
- **NR7101 is a board profile** with modem power/reset GPIOs and status LEDs;
  cell-locking, remote SIM and eSIM-over-AT have been run on this exact unit.

### What is explicitly NOT decided here

This ADR decides the **cellular layer only**. It does not decide:

- **Multi-WAN bonding.** MPTCP bonding (as on the MT6000) needs a remote
  de-aggregation server, a proxy (xray-core with `tcpMPTCP`), per-uplink policy
  routing and TPROXY steering. Those are separate decisions with their own
  prerequisites; see the bonding note under Consequences.
- **The ECM role's fate.** conwrt#1052 stays. It is the path that works today,
  and it becomes the documented fallback if wwand does not bring up on a unit.

## Consequences

**Positive**

- One abstraction for modem, SIM, eSIM, datapath and recovery, maintained
  upstream rather than by us.
- The eSIM flow becomes `wwandctl` calls instead of a bespoke relay plus manual
  APDU work.
- QMI becomes viable again, so ECM is no longer the only path and no longer a
  permanent architectural commitment.
- Pinned by artifact with a verified sha256, so a working run is reproducible.

**Negative / costs**

- **Flash.** The unit has ~4.3 MB free at overlay 70%; wwand needs ~2 MB. Space
  must be reclaimed first — the hand-built lpac trees (`/opt/converge-r3`
  6.3 MB, `/usr/lib/lpac` 6.0 MB) are superseded by the packaged `wwand-lpac`
  and are the obvious reclaim.
- **A daemon we do not own** enters the boot path. Pin it, and keep the ECM
  role as the documented way back.
- **Pre-release pin.** The pinned `1.10.0_pre35-r1` is a `main`-channel
  pre-release, not a stable release. `stable` currently serves `1.9.0-r1`. For
  adoption on a unit that must stay up, prefer **`stable`** unless a specific
  `main`-channel fix is required — and if it is, say which fix and why.
- **The pin documents a moving index.** As of 2026-12-09 the `main` channel
  serves `1.10.0_pre61-r1`; the pinned `pre35` artifact remains fetchable but
  is no longer in `index.json`, so it must be downloaded by exact URL and
  hash-checked, never by package name. Recorded because a pin that silently
  falls out of an index is a pin that fails on the next fresh install.

**Reversible.** The trigger to reopen: if wwand cannot hold a data session on
the NR7101 across two cold boots, or if a stable-channel wwand regression
blocks the eSIM flow, fall back to the merged ECM role and revisit.

## Alternatives considered

1. **Keep hand-rolled ECM only.** Rejected as the sole path: it works, but it
   permanently owns the eSIM/APDU/recovery problem set, and it forecloses QMI
   and multi-context.
2. **Adopt `Amperstrand/wwand` (the fork).** Rejected: 0 commits not upstream.
   Adds divergence for no benefit and creates a second thing to maintain.
3. **Use `quectel-CM` or ModemManager.** Rejected: `quectel-CM` is what the
   vendor ships for the NR7101 and is why the version-query quirk went
   unnoticed; ModemManager + libqmi + glib costs 15–30 MB RSS versus ~5 MB.
4. **Write our own manager.** Rejected: this session is the evidence of what
   that costs.

## Open questions

1. **Which channel to adopt — `stable` (1.9.0-r1) or a pinned `main`
   pre-release?** Recommend `stable` for a unit expected to stay up; a
   `main`-channel pin should name the fix it exists for. **Answered
   2026-12-09:** `stable` `1.9.0-r1` is installed and running; no `main`-channel
   fix was required for adoption — see
   [NR7101-WWAND-ADOPTION](../nr7101/NR7101-WWAND-ADOPTION.md).
2. **Does the packaged `wwand-lpac` replace the pinned `Amperstrand/lpac`
   build** in PINNED-STACK, or do the two coexist? They serve different callers
   (wwand's bridge vs our role) and that needs one answer before the next
   install.
3. **Bonding prerequisites for the NR7101**, none of which are satisfied yet:
   the radio is **2.4 GHz-only** (`mt7603e`, Band 1, no 24xx channels), there is
   **one modem and one active SIM** (`+QUIMSLOT: 2`), and there is **no
   de-aggregation server**. A 2.4 GHz STA uplink is therefore a *resilience*
   leg, not a throughput leg — predicted, and cheap to falsify by measuring the
   STA standalone before building anything on it.
