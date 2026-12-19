# PR1182 integration report — 2026-12-15

Merged upstream master `a55b4f3a5523b843c984b46f5e21334dfec79c41` into
`pr/nr7101-failover-run9` from `220bd83e440d4ac6cfa916f9c1cb76661855ace3`.
No router operations, deployment, force push, rebase or merge to master.

## Conflict decisions

- REPORT.md (disjoint histories): preserve upstream repository-wide report
  byte-for-byte; relocate this branch's prior task report below. Historical
  claims below are superseded by this integration section where they differ.
- Zone guard jump-filter and parser/caller hunks (superseded): upstream's
  `want_jump`, `devices_in`, `zone_parent`, `applied_devices` implement the same
  rule-scoped parent union and fail-closed read/parse propagation, with less
  duplication. Retain upstream implementation, not a second helper. All parent
  read failure, empty response, negation, unresolved-set and device tests pass.
  Retain upstream's listed `_6`/`_4` companion DROP expansion.
- Radio task comment/body/wait/result hunks (combined intent): retain scoped
  ifup, no radio cycle for an associated unaddressed leg, command failure
  propagation, retries and exact-line changed detection from this branch.
  ALSO retain upstream's netifd `@.up` requirement: association, IPv4 address
  AND logical interface up are now required at both success exits. Upstream
  alone could mask ifup failure and cycle an associated radio; branch alone
  could accept an addressed interface netifd still reported down.
- All unrelated upstream role fixes survive: foreign-section pruning, stale
  state removal, package/policy idempotence, live pbr gate, opt-in stale snapshot
  retraction, and enable/reboot assertions.
- Auto-merged fixture conflict: removed the obsolete empty-parent early return
  that masked upstream's real dispatch fixture. Bare child regression now
  exercises the actual jump site. Shared-device companion test now starts with
  converged config; unchanged leak rejection and exclusion assertions remain.
  A separate regression pins listed-companion config-stale rejection without
  mutation, preserving the upstream configuration gate rather than bypassing it.

## Verification

- Five targeted failover files: **167 passed** (daemon, role, zone guard,
  radio ifup, parent dispatch). Initial integrated run: 4 failed / 161 passed;
  failures exposed the netifd condition, obsolete fixture short circuit and
  changed companion configuration prerequisite described above.
- New netifd-down behavioral case: RED 1 failed / 8 passed before adding the
  netifd condition to the post-ifup success path; GREEN in final suite.
- Broad `python3 -m pytest -q -k nr7101`: **516 passed, 18 skipped,
  8821 deselected**, 6 existing unknown-mark warnings. Not a full repository run.
- `make failover-check`: playbook/role parse passes, nothing contacted.
- Guard `sh -n`, `shellcheck -e SC2016`, and `git diff --check`: pass.
  SC2016 is intentional literal AWK `$0`; no shell coverage percentage claimed.

## Scope and remaining gates

Upstream now removes listed `<drop>_6`/`<drop>_4` companion names; the old
"no companion discovery" claim below no longer describes the integrated tree.
This is name-based config expansion, not proof of complete IPv6 isolation.
Unresolved DROP device lookup still skips the device check; unknown/different
l3 devices and paths outside the inspected child/parent remain unproven.
Shared resolved `wwand0` admission is rejected in offline tests, not evidence
of an active DHCPv6 leak. Available prior live sample excludes `wwand0` from
WAN dispatch; logical WiFi `wwan` is not cellular `wwan0`.
PBR IPv6 disabled is not firewall IPv6 isolation. No IPv6 forward-path,
conntrack, hardware/software offload, packet forwarding, post-converge
connectivity or reboot acceptance was performed. Independent review, CI and
operator-authorized live acceptance remain gates; PR1182 stays draft.

---

## Historical branch report (pre-integration)

# PR1182 implementation and proof correction — 2026-12-15

Draft PR: https://github.com/Amperstrand/conwrt/pull/1182
Branch: pr/nr7101-failover-run9. No router operations or deployment performed.

## Shipped corrections

- `f48f8e83`: healthy radio recovery is unchanged (exact stdout line, not
  substring); associated but unaddressed WiFi `wwan` uses scoped ifup without
  cycling radio; ifup and ubus failures propagate. Replaced three text assertions
  and unused/broken helpers with eight executed task-body behavioral cases.
- `cb31a11a`: matching dispatch parent must be readable and supported. Errors
  propagate through the caller rather than being ignored or masked by sort.
  Four negative tests prove that valid child membership cannot conceal parent
  read failure, empty output, negation, or unresolved named sets.
- The original parent test file had FIVE tests, not six. The original radio
  file had THREE text tests, not executed behavioral stubs. Earlier claims to
  the contrary are withdrawn.

## Executed evidence

- Radio RED: 4 failed / 4 passed, pytest exit 1; GREEN: 8 passed, exit 0.
- Parent RED: 4 failed / 5 passed, exit 1; parent + legacy guard GREEN:
  36 passed, exit 0. Legacy child-only fixtures now explicitly serve a readable
  empty parent; assertions were not relaxed.
- Full current nr7101 selection: 463 passed, 18 skipped, 8498 deselected,
  6 pre-existing unknown-mark warnings; pytest exit 0.
- `make failover-check`: playbook/role parse OK, no host contacted.
- Guard `sh -n` and `shellcheck -e SC2016`: pass. SC2016 is intentional literal
  AWK `$0`; unfiltered shellcheck reports that informational warning.
- Shell/YAML implementation coverage is not measured by Python coverage.
  kcov is unavailable here; no >=80% shell coverage claim is made.

## Follow-up evidence at baseline `807dcdce` — 2026-12-15

- Added five behavioral cases to `test_nr7101_zone_guard_parent_dispatch.py`.
  A DHCPv6 companion in zone configuration sharing `wwand0` is rejected when
  that device is admitted through the srcnat parent (rc 1, `leak:wwan0`);
  excluded-device control passes (rc 0). Three malformed/unresolved/empty
  companion-device ADD cases reject (rc 1). All assert no UCI/fw4 mutations.
- Production guard unchanged: this closes a test-evidence gap, not a new bug.
  DROP resolution remains limited: missing devices may be skipped and UCI `@`
  references are not recursively resolved. The primary's resolved device is
  what makes the same-device rejection meaningful.
- Executed `python3 -m pytest -q tests/test_nr7101_zone_guard_parent_dispatch.py
  tests/test_nr7101_failover_zone_guard.py tests/test_nr7101_failover_radio_ifup.py`:
  **49 passed, rc 0** (5.12s); `git diff --check`: rc 0.
- Parent session supplied a fresh read-only hardware sample: primary up on
  `wwand0`; DHCPv6 companion down/pending, UCI `@wwan0`, device `wwand0`, no
  current cellular IPv6 address/prefix. WAN networks `wan wan6 wwan` exclude
  both cellular logical names. Sampled srcnat/forward parents dispatch only
  `wan` and `phy0-sta0`, not `wwand0`. This is not an active-leak observation.
  No hardware commands were issued by this follow-up worker.
- Updated `docs/nr7101/N2-FAILOVER-FOLLOWUP.md` with measured state and residual
  IPv6 routing/forwarding, selected-chain, unresolved-device, conntrack and
  offload limits. No live dual-stack acceptance or post-converge proof claimed.

### Why PR1182 has no CI checks

At head `807dcdce64cb159b766372990a1fd07ada14fe0e`, GitHub reports OPEN/DRAFT,
`mergeable=CONFLICTING`, `mergeStateStatus=DIRTY`, empty check rollup, zero
check-runs and zero exact-head Actions runs. Combined status is `pending` with
zero statuses, not a running test. `ci.yml` has unfiltered `pull_request` and
no job-level draft guard; its push trigger is master-only. Other PR workflows
have path filters; device-matrix is push/master-only; vpn-drift is schedule/manual.
Draft status is not the reason the unrestricted PR lane is absent.

`git merge-tree --write-tree HEAD origin/master` against master
`a55b4f3a5523b843c984b46f5e21334dfec79c41` returned rc 1, confirming conflicts
in `REPORT.md`, `ansible/roles/nr7101_failover/files/nr7101-zone-guard` and
`ansible/roles/nr7101_failover/tasks/main.yml`. No merge was applied. The
conflicting merge ref explains why pull_request workflows are not created.
Upstream has successful pull_request runs today (e.g. run `49636124174`);
workflow registrations report active. Actions policy inspection returned 403,
so no account-policy claim is made. Neither repo's public Actions page showed
the disabled banner. No workflow edits, dispatch, ready toggle or merge used.

Next acceptance blockers: reconcile the production conflicts with current
master in a separately scoped integration pass, obtain actual PR CI, then
operator-authorized live failover/dual-stack verification. Keep this PR draft.

## Earlier DHCPv6 hypothesis (superseded by the follow-up evidence above)

The role only constructs `--drop` from configured metered leg names
(tasks/main.yml:308,325); there is no companion discovery. The guard resolves
those names via ubus l3_device then UCI device (files/nr7101-zone-guard:86–90),
and checks the resulting device against the selected child plus matching parent.
Thus if `wwan0_6` re-admits the SAME `wwand0` into that inspected dispatch,
the existing device-level leak check should reject it even without knowing the
companion name. A different l3 device or an IPv6 forwarding path outside the
selected srcnat chain is not proven excluded. PBR IPv6 is disabled by the role
(tasks/main.yml:268); that is not firewall IPv6 isolation.

WiFi logical `wwan` is NOT metered `wwan0`. Do not delete `wwan0_6` or alter
IPv6 policy based on the truncated historical report.

Remaining evidence: sanitized read-only `ubus network.interface dump` (primary
and companion l3_device, dynamic flag and zone data), committed firewall zone
network/device lists, `fw4 print`, and `nft -j list ruleset` capturing IPv4 AND
IPv6 forward/srcnat dispatch. Establish actual companion ownership and whether
it shares `wwand0`, then reproduce that shape offline before selecting a scoped
fix. No live evidence collected in this pass. Packet forwarding, conntrack,
offload and post-converge connectivity remain unverified; PR stays draft.
