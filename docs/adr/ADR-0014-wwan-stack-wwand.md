# ADR 0014: WWAN stack — adopt upstream wwand, retire the Amperstrand fork

- **Status:** accepted (2026-12-09). **Reversible** — see *Triggers to reopen*.
- **Supersedes:** the "recommended stack" instruction in
  `docs/nr7101/NR7101-CELLULAR-GUIDE.md` §0 and §0.1 as they stand today
  (they contradict each other; see Context).
- **Related:** `docs/nr7101/PINNED-STACK.md` (the pin and its hashes),
  `ansible/roles/nr7101_ecm/` (the ECM fallback this keeps live).

## Context

The NR7101 (Quectel RG502Q-EA, OpenWrt 25.12.4, `ramips/mt7621`) reaches
cellular data today through **ECM** — `cdc_ether`, `usb0`, a DHCP WAN
interface and firewall NAT. That path is proven and merged. It is also thin:
it gives one bearer, no SIM/seat management, no eSIM control surface, and
no recovery doors beyond what we hand-rolled.

`wwand` is a ucode WWAN connection manager that sits at exactly that layer:
native QMI/MBIM/NCM behind one contract, netifd-owned context lifecycle,
SIM/eSIM/PIN management, and `wwandctl` doors (`sims`, `slot`, `reset`,
watchdogs). The question was whether conwrt should standardise on it, and if
so on **which artifact** — upstream or our fork.

The repo currently contradicts itself, which is the immediate defect:

- `docs/nr7101/NR7101-CELLULAR-GUIDE.md` §0: *"wwand from our fork … wwand is
  the default."*
- `docs/nr7101/NR7101-CELLULAR-GUIDE.md` §0.1, immediately above it:
  *"Superseded 2026-12-01 — pin upstream, not the fork."*

Per this repo's own eSIM lesson #1 ("documentation drift is a failure root
cause"), a replicator following §0 would adopt a superseded artifact. That
alone justifies a decision record.

### Evidence gathered (2026-12-09, verified, not assumed)

| Claim | Evidence |
|---|---|
| Upstream is active, not a dead project being kept alive by a fork | 9 commits on `ddimension/wwand` `main` **ahead** of `Amperstrand/wwand` `main` |
| The fork carries no functional divergence | `git rev-list --count up/main..origin/main` → **0** on the fork's `main` |
| The fork's one functional patch is already upstream, in evolved form | `modem_init_qmi.uc` treats `GET_VERSION_INFO` as best-effort and names our exact firmware string `RG502QEAACR13A03M4G_ZYXEL` citing `ddimension/wwand#82` |
| Our modem is supported upstream | `2c7c:0800` at `src-ucode/atport.uc:203`; RG502Q-EA-specific parsing fixes in `atcmd.uc` / `atcmd_parse.uc` |
| The published feed artifact matches our recorded pin | `wwand-1.10.0_pre35-r1.apk` sha256 `e2bc145a…` — byte-identical to `PINNED-STACK.md` |
| The arch we need is published | `mipsel_24kc` present under `main/openwrt-25.12/` on the ddimension feed |
| It fits on the unit | `wwand` 340 KB + `wwand-qmi` 44 KB + `wwand-esim` 25 KB against 4.3 MB free overlay |
| The eSIM abstraction is the real win | `esim_bridge.uc` spawns `lpac` over `LPAC_APDU=stdio`, so wwand owns the APDU channel; the comment records *why* — some eUICC/modem combos refuse ES10c writes over QMI with `undefinedError 127` |

### What wwand does **not** do

- It does not perform SM-DP+ downloads itself. `lpac` still does that; wwand
  provides the APDU transport and routes management writes through lpac.
  **wwand does not replace lpac.**
- It is not a throughput upgrade. Our own table records ECM at 57.1 Mbit/s
  versus wwand at 45.7 Mbit/s. The case is **capability and abstraction**,
  not speed.

## Decision

1. **Adopt upstream `ddimension/wwand`** as the strategic WWAN stack for
   conwrt-supported cellular devices. **Do not adopt the Amperstrand fork** —
   it has zero commits not upstream, and pinning it would add divergence for
   no benefit.
2. **Pin by hash, not by name.** `wwand-1.10.0_pre35-r1` at sha256
   `e2bc145a…` as recorded in `PINNED-STACK.md`; any version bump re-verifies
   the closure and updates that file.
3. **Keep ECM as the documented fallback**, with the merged
   `ansible/roles/nr7101_ecm/` role as its implementation. This is what makes
   the decision reversible rather than a one-way door.
4. **Do not migrate a working unit's data path until it can carry traffic.**
   A WWAN stack cannot be validated against a spent data plan. Migration is
   gated on a plan with real allowance, and validated with actual traffic —
   not with `wwandctl status`.
5. **Resolve the doc contradiction now** (this ADR supersedes §0); the §0
   text stays as a dated bench record with a pointer here.

## Consequences

**Positive**

- One stack for modem, SIM and eSIM instead of hand-rolled AT sequencing.
- The `6985`-class wedges and stale-logical-channel recoveries get a
  maintained ladder (`slot`, `reset`, watchdogs) instead of our local scripts.
- Upstream is where the fixes land, so we stop carrying a fork we do not
  maintain.

**Negative**

- New runtime dependency (ucode daemon) in a path that is currently a
  5-line `proto dhcp` config. ECM's simplicity is real and is why it stays.
- wwand is ~17 Mbit/s slower than ECM on our own measurement, so adopting it
  costs peak throughput. Accepted: reliability and control are the goals.
- We inherit upstream's release cadence and must re-verify the pin.

**Neutral**

- `lpac` remains the eSIM provisioning path either way.

## Alternatives considered

- **Stay on ECM only.** Rejected as a *strategic* end state, not as a
  fallback. ECM cannot manage seats, SIMs, or eSIM state, and every such
  operation remains hand-rolled. Retained as alternative #3 above.
- **Adopt the Amperstrand fork.** Rejected: zero divergence from upstream, so
  it buys nothing and costs tracking.
- **Vendor wwand into conwrt.** Rejected for now — it is a substantial ucode
  daemon under active upstream development; vendoring would mean maintaining
  it. Revisit only if upstream stalls.

## Triggers to reopen

This decision is **reversible**. Reopen it if any of the following holds:

1. **Upstream stalls** — no commits for ~6 months, or a needed fix sits
   unmerged with no maintainer response. Then revisit the fork or vendoring.
2. **The pin stops resolving** — the feed drops `mipsel_24kc`, or a version
   bump fails the closure check.
3. **A live migration fails on hardware** in a way upstream will not fix.
4. **A data plan is never obtained** — then this stays an accepted-but-blocked
   decision and ECM remains the operative stack indefinitely.

## Open questions

- Is a data plan available at all? The unit's current plan is spent
  (1006.9 MB of 1000 MB). Without a working plan this ADR cannot be exited.
- Should wwand become the *recommended* on-ramp for new units, or the
  alternative to ECM? That is a policy call for the operator — tracked as
  issue #1042 and not decided here.
