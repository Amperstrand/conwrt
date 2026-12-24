# Proposed issue updates (draft — NOT posted)

External/human gate: these texts are prepared for the owner to review and
post (or for an internal PR description). Nothing here has been submitted
to GitHub.

## conwrt#1297 — multi-WAN backend selection + integration

> Status update (2026-12-24, campaign branch `multiwan/feat`):
>
> * Implemented `conwrt multiwan` (backend-neutral model → UCI render →
>   idempotent apply with backups + managed-section manifest → runtime
>   policy switch → machine-readable status/diagnostics → rollback).
>   Supported backends: official mwan3, dl12345/mwan3 (nft), mwan4 renderer
>   (upstream 0.1.1-r4 currently fails to install interface rules).
> * QEMU black-box comparative harness in `conwrt-bench` (`tools/multiwan/`)
>   covers the scenario list from this issue and produces JSON results.
> * Provisional ADR: production backend = dl12345/mwan3 3.6.12
>   (`backend = "mwan3-nft"`), fallback = official feed mwan3, mwan4 on
>   watch. Full evidence: `docs/adr/ADR-0016-multiwan-backend.md`, `RESEARCH.md`,
>   `BENCHMARKS.md`, `TOLLGATE-COMPATIBILITY.md`.
> * Uplink economics/accounting layer progressed separately on
>   `uplink-resource/feat` (conwrt-uplink crate + `conwrt uplink` CLI).
>
> Branches are pushed; PRs will link here. No auto-merge.

## conwrt-bench#206 — backend-independent multi-WAN test rig

> Status update (2026-12-24, branch `multiwan/tests`):
>
> * `tools/multiwan/` now contains the QEMU harness described in this
>   issue: OpenWrt 25.12.7 x86_64 VM, 3 WAN slirp uplinks + spare NIC,
>   Conwrt-driven backend install/apply, guest-side fault injection
>   (link down/up, nft blackhole/loss, DNS, reloads, service stop/start,
>   reboot), probe/status pollers with `/proc/uptime` timestamps, and
>   machine-readable JSON results (detection vs routing convergence,
>   probe loss, latency percentiles, path distribution, process RSS/CPU).
> * 16 scenarios per backend + `summarize.py` comparison output; unit
>   tests for the measurement math.
> * First comparative runs (official mwan3 vs dl12345/mwan3) are in
>   `tools/multiwan/results/`; mwan4 run documents the upstream defect.
>   Physical HIL plan lives in conwrt `docs/multiwan/PHYSICAL-TEST-PLAN.md`.

## amperstrand-ops#164 — campaign coordination

> Status update (2026-12-24): lanes/branches
>
> * conwrt `multiwan/feat` — integration + docs (ADR, research, TollGate,
>   physical plan, redundant-functionality list).
> * conwrt-bench `multiwan/tests` — harness + results.
> * conwrt `uplink-resource/feat` — conwrt-uplink crate + CLI slice
>   (descriptor/accounting/collector/policy) committed and pushed.
> * MT3000 dual-uplink physical pass completed earlier in the campaign;
>   production state restored (`hot_standby`, both uplinks online).
> * Remaining before closeout: BENCHMARKS.md with final numbers, draft PRs
>   (no auto-merge), issue comment texts pending owner review.

## PR descriptions (draft skeletons)

**conwrt PR: multi-WAN backend integration + ADR**
> Adds `conwrt multiwan` (backend-neutral model/render/apply/status/policy/
> rollback), the ADR choosing dl12345/mwan3 as production backend with the
> official feed as fallback, research notes, TollGate compatibility
> assessment, redundant-functionality list, physical HIL plan and future
> multipath integration notes. 27 unit tests. QEMU comparative results are
> in conwrt-bench `multiwan/tests`.

**conwrt-bench PR: multi-WAN benchmark harness + results**
> Adds `tools/multiwan/` QEMU harness and per-backend JSON results, plus a
> comparison summary. See conwrt `docs/multiwan/` for the ADR and docs that
> consume these numbers.
