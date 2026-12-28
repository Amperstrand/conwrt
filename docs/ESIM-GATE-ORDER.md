# eSIM provisioning gate order — what transfers between modems, and what does not

Status: species-level reference. The gates themselves are executable in
`tools/nadanada/nr7101-esim-gates.sh` (NR7101 names, model-agnostic order);
this document states the order as a contract so a second model does not
rediscover it by spending an activation code.

The card-in-a-desktop-reader path is a different route with its own tool and
its own refusals: `conwrt esim-card`, described in
[ESIM-CARD-WRITER.md](ESIM-CARD-WRITER.md).

## Why this file exists

Every gate in that script is a mistake that was paid for at least once. What
was paid for is the **order**, not the commands: the commands are per-modem
(port names, slot numbering, reset doors) and copying them to another model
is how a working recipe becomes a broken one. A documented gate that nobody
runs is the same as no gate at all, so the order lives here as a list that a
test pins against the script's own `run_all`.

## The order

Each stage returns pass or fail; `run_all` stops at the first failure, because
a transport that cannot read must never be asked to install.

| # | Gate (script function) | Proves | Cost if skipped |
|---|---|---|---|
| 0 | `gate_artifact` | the binary is the one you expect (sha256 when supplied) | an unverified binary is a variable that looks like a constant |
| 0b | `gate_closure` | every shared object resolves — `ldd` clean **and** the loader preloads the HTTP driver with empty output | two published bundles could not load on a clean unit; `lpac version` passes with the driver dead |
| 1 | `gate_at_port` | the APDU port has exactly one reader (by fd, from `/proc`) | a second reader takes the replies; 4 of 8 sessions lost one, and a lost reply to channel-open left the card answering `6A81` |
| 1b | `gate_transport` | backend is `at_csim` (not the demo `at`), APDU hex case is explicit, and `chip info` returns `code:0` | `LPAC_APDU=at` is upstream's demo backend and is not the proven carrier |
| 2 | `gate_card_readable` | `profile list` returns `code:0` — **an empty card is a pass**, not a transport failure | the gate once required the word `iccid`, so it aborted on every fresh eUICC |
| 2b | `gate_notifications` | the pending-notification queue is readable | an undrained queue before an install means a previous operation left PIRs behind |
| 2c | `gate_imei` | the IMEI is obtainable for `-i` (warn only) | the check-digit nibble path goes unexercised; not a failure |
| 3 | `gate_cold_repower` (after `gate_slot_identity`) | the slot is proven to be the eUICC (`ISD-R` SELECT → `9000`, any channel it opened closed before the verdict), then a power-off is proven to have removed the card and a power-on proven to bring it back ready | a wrong slot number toggles the **other** card; `6985` on the first STORE DATA survives reads, so "profile list works" is not evidence the load will |

`gate_diagnostics` is deliberately **not** in `run_all`: it reads the
provisioner's host environment, which a unit-side run cannot see.

## The pre-flight verdict (host-side, the one pre-flight surface)

`preflight` is also outside `run_all`, and also host-side: it execs python3
with `scripts/esim/preflight.py`, which gathers the facts over ssh and hands
them to the verdict module `scripts/esim/download_gate.py` (conwrt#1355: the
felixfelix runbook and stand-alone CLI folded into this one subcommand —
`nr7101-esim-gates.sh` is the surface, the library is the implementation).
It aggregates what the unit-side gates prove individually, plus what only the
host can measure:

| Gate (verdict name) | Proves | Cost if skipped |
|---|---|---|
| `backend` + `diagnostics` | the download's APDU backend is `at_csim`/`UPPER` and both lpac trace switches are on in the driving shell | the paid step runs blind or on the demo carrier |
| `bundle` | binary runs AND the driver's closure resolves (`ldd` clean) — never resting on the musl `LD_PRELOAD` non-failure | two published bundles answered `lpac version` with the driver dead |
| `verb:--uim-power-off/-on` | the card-reset verbs exist in the INSTALLED uqmi (its `--help`, recognised by shape — a transport error cannot satisfy it) | `--uim-switch-slot` was never a uqmi verb; a checklist naming it is a silent nothing |
| `cold_reset` + `cold_reset_evidence` | the card was observed GONE between off and on, from a record bound to this unit, this boot, this attempt, every step rc=0 | "ready" proves nothing without the gone observation; a shape-only or stale record authorized a download on the wrong unit |
| `http_path` | router WAN **or** a declared host-side relay with a reachable SM-DP+ (bare GET — nothing consumed) | two live attempts died at `es9p_initiate_authentication` reading as a network fault |

Run it where the download is driven from:
`sh tools/nadanada/nr7101-esim-gates.sh preflight --host <unit> ...`
(`make esim-preflight HOST=<unit>`). With `--collect-cold-reset` it re-powers
the eUICC first — uqmi under the gates' holder scan, in front of every call,
no override — writing the attempt-scoped record the verdict then consumes, so
READY always rests on evidence minted in the same run. `BLOCKED` means: do
not spend an activation code. `tools/nadanada/nadanada-provision-lpac.sh`
runs this as Phase 4b, immediately before its download phase.

## Two namespaces, not one

On a modem where AT numbers the **physical** slot and QMI numbers the
**logical** one, these are different numbers for the same card. A gate that
mixes them is not a near miss — it toggles the other slot. The mapping is a
property of the modem firmware, not of eSIM. Discover it read-only (select
the `ISD-R` AID on the candidate slot and require `9000`); do not infer it
from what the other model printed.

## Remote-card lending is not in this order

Local eUICC provisioning uses the AT APDU path. QMI UIM Remote applies only
to lending a card from another device, and is not a prerequisite here: adding
it to a local install is work that buys nothing.

## What a second model must establish before a paid attempt

For any modem other than the RG502Q-EA these values are **unknown until
measured**, and none of them may be copied from the NR7101:

- modem identity and firmware (read from the modem, not from a datasheet);
- the AT APDU port, and the QMI control device if the model uses QMI;
- slot numbering, and the physical↔logical mapping if one exists;
- whether an `lpac` build for that arch and libc loads at all (gate 0b), and
  its `LPAC_DRIVER_HOME` (the directory containing `driver/`, not the root);
- the eUICC's presence and AID, proven by a read (gate 3).

### GL-E750 (EM060K-GL) — the worked example

Recorded in `recipes/glinet/e750/notes.md` and `felixfelix-bot/e750-repair`:
cellular data historically proven; a later capture records the removable
eUICC as blank; no `lpac`, no APDU read, no profile list, no install exists in
that repository. Therefore, before spending anything on that unit, gates 1–3
must be run and pass **on that unit**; the NR7101's port names, slot numbers
and reset doors are not inputs. Controller-assisted reachability to the
SM-DP+ and a meter policy enforced before data flows are separate
prerequisites, not gates in this script.

## Provenance

Order and wording follow `tools/nadanada/nr7101-esim-gates.sh` and
`docs/NR7101-ESIM-PLAYBOOK.md`. Two corrections that came out of the
consultant review of 2026-12-15 are recorded here rather than in the
narratives: local eUICC provisioning does not require QMI UIM Remote, and an
`lpac` AT timeout under an unqualified runtime environment is not evidence
that the APDU channel is broken.
