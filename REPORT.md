# N2 — NR7101 uplink failover (pbr + two-level health probe)

Branch: `pr/nr7101-failover` · PR: https://github.com/Amperstrand/conwrt/pull/1096
Base: `origin/master` 47ac916a · Head: `cea3de87`
Status: **offline work complete; NOT deployed, NOT merged.**

Second pass (2026-12-10, after the read-only safety review). The review's
findings were taken as hypotheses and each was reproduced or bounded before
anything was changed. Nothing here was run on a unit: no router operation, no
converge, no daemon reload, no purchase, no flash, no reboot, no host network
change.

## Commits (all pushed to `fork`, verified by `git ls-remote`)

| SHA | Subject |
|---|---|
| f03aa9bb | feat(nr7101): uplink failover with a two-level health probe (salvaged from the interrupted run) |
| a1b61a7a | fix(nr7101): follow the route to wwan0, and make --syntax-check parse the role |
| 0aae5871 | fix(nr7101): reach is undefined on a point-to-point leg, not a ping to 0.0.0.0 |
| 668bfe89 → 2b023a48 | docs report + its revert (net zero; tree identical to 0aae5871) |
| `cea3de87` | fix(nr7101): fail closed on the forwarding zone and prove per-leg egress |

## Live unit state at the review (read-only probes, 2026-12-10)

Not re-probed in this pass — no live calls were made. Carried forward from the
recovery run:

| Item | Observed |
|---|---|
| #1082 fix | **live**: `cellgw` gone, `wwan0.defaultroute='1'` |
| cellular route | `default dev wwand0 proto static scope link metric 30` — p2p, **no `via`** |
| netifd `wwan0` nexthop | `0.0.0.0` |
| STA route | `default via 10.2.0.1 dev phy0-sta0 metric 20` |
| pbr | **still `cellgw`** in `config.uplink_interface` and `policy.nr7101_lan.interface` |
| `/etc/config/nr7101_failover` | **absent** |
| `nr7101-failover` daemon | binary/init present, **not running** |
| forwarding zone | `wan wan6 wwan wwan0` |

## What this pass changed

### B3 — the forwarding zone was fire-and-forget, and never read back

Reproduced on the controller against HEAD's task body, with stub `uci`/`fw4`
(see `tests/test_nr7101_failover_zone_guard.py`):

```
=== OLD CODE, fw4 reload FAILS (rc=1), committed config already desired ===
written
OLD exit_code=0
fw4 calls: reload
```

A failed reload, and a committed-but-unapplied zone, both produced a green
result. Now `ansible/roles/nr7101_failover/files/nr7101-zone-guard` owns write +
reload + read-back:

- reload failure is a task failure (`FAIL:reload-failed: ...`), never `|| true`;
- the **config diff** decides the commit, the **live ruleset** decides the
  reload — so a run that committed the zone and died before reloading is
  repaired by the next run instead of read as `changed=0, fine`;
- after reloading it reads `srcnat_<zone>` / `forward_<zone>` back and fails on
  `leak:` (dropped leg still forwarding) or `missing:` (added leg absent);
- `--check-only` is the same assertion read-only, run again by the role after
  the converge;
- `changed` is reported as ONE token (`changed=1` when the config was written
  **or** the ruleset was reloaded). The role binds `changed_when` to it, so a
  zone write that reloaded is no longer reported unchanged (D2).

### B3 scope — what the zone read-back does NOT prove

The guard is a **fail-closed proxy**, not a proof of forwarding isolation:

- it inspects only the one chain it resolves (`srcnat_<zone>`, else
  `forward_<zone>`); a leg matched in `dstnat`, a `pbr_*` chain, or another
  zone's srcnat is invisible here;
- absence of a leg does **not** terminate existing traffic: `fw4 reload` does
  not flush conntrack, and established conntrack / flow-offload entries keep
  forwarding. The guard deliberately never flushes conntrack or touches
  offload — that would cut live management sessions on a single-path unit.

So a green read-back means "the configured membership is correct", not "the
metered leg is not carrying bytes". That distinction is the remaining functional
gap, and it needs a packet-level check (conntrack, counter delta) run with a
management path that survives it.

### D1/D3 — read-only really is read-only; parsing does not guess

- `--check-only` computes the diff **without staging**: it issues no
  `add_list`/`del_list`/`commit` at all, so a failed check leaves no
  `/tmp/.uci` debris for a later `uci commit` to absorb, and any pre-existing
  staged edit is left byte-identical. (Reproduced before the fix: a stale-commit
  check took the store from `'wan wan6 wwan wwan0'` to `'wan wan6 wwan'`.)
- applied membership is read from `nft -j list chain` and parsed structurally,
  not grepped. A first-match text regex kept only the first member of
  `oifname { "a", "b" }` (dropping a leaked metered leg), matched device-shaped
  strings inside `comment "..."`, and could not tell `oifname !=` from `oifname
  ==`. Negated matches, named-set references, unreadable right-hand sides, and
  an `nft` without `-j` now all FAIL CLOSED (`unsupported-ruleset` / exit 3)
  instead of returning a green guess.

### O2 — the two-path gate could not be satisfied, and could be fooled

`tasks/verify.yml` required `reach=yes` on two legs. On this unit the cellular
leg is point-to-point: its reach is **undefined**, so the gate could never pass
however well the line worked. Meanwhile `healthy=yes` was weaker than it looked:
`ping -I <dev>` was treated as if it established the egress.

Two corrections, and one honest limitation:

- **`ping -I <dev>` is not relied on for the door.** iputils binds the device
  for TX; BusyBox may read a device name as a hostname. Which binary ships on
  this image is NOT established here, so neither behaviour is adopted as fact.
- `leg_healthy` additionally requires `ip route get <target> oif <dev>` to name
  the leg's own device — a probe that would leave by another door is rejected.
- **That lookup is a route answer, not a packet observation.** It shows the
  kernel *would* choose this device (and can name a device that is DOWN or has
  no IPv4), so `egress=own` narrows `healthy=yes` without proving the passing
  probe travelled the device. Real proof would be a counter delta (`ip -s
  link`), conntrack, or `traceroute -i`; none is implemented. This is the
  forward-path proof gate that remains open.
- `--status` gains `egress=own|other` and `p2p=yes|no`;
- the gate requires **two** legs with `egress=own` plus a selection level
  (`own_path>=2`), which a healthy p2p leg satisfies and a borrowed-egress
  probe does not. The two-leg requirement itself is unchanged;
- the restore direction additionally requires the kernel's route for the probe
  target to name the restored leg (same lookup caveat).

### B1/B2 — bounded, and pinned by tests

The eligible list is itself the policy: with `allow_metered_lan=false` the
metered leg is never written to `main.leg`, so the daemon cannot probe or
select it. Pinned by `test_daemon_never_selects_a_leg_outside_the_configured_list`.
A later privileged write of an extra leg into `main.leg` is a configuration
change by an operator with root — not a daemon defect, and not treated as one
here. The outage transition is pinned by
`test_no_healthy_leg_never_tears_anything_down`: no pbr reload, no policy
rewrite, management access preserved. No all-down behaviour was added.

The reviewer's claim that the reach probe used `ping -I` without pinning the
destination was checked against the file and **not** repeated as a finding: the
reach probe already pins both (`ping -I <dev> <leg's own gateway>`).

### B4 — the rollback artifact exists; it was below the review's search depth

A depth-4 search from `/home/c08r4d0r` missed it. Located at

```
~/.hermes/profiles/manager/cache/scratch/nr7101/nr7101-pre-failover.tgz
sha256 b98873122db9ec3c06205bb54e046ddd7825e1f30dac778c082b2016ad150d1d
1937 bytes, 2026-12-10 18:35Z
```

Contents (uid 0, modes preserved): `network`, `network.uci`, `wireless`,
`wireless.uci`, `dhcp.uci`, `pbr.uci`, `firewall.uci`. Extracted to a scratch
directory and each file read: all seven are non-empty and structurally complete
(`network` 60 lines, `firewall.uci` 124, `network.uci` 61, `pbr.uci` 23,
`wireless` 24, `wireless.uci` 25, `dhcp.uci` 44). Per-file sha256 was recorded
locally with the extraction; the digests and the uci bodies stay private — this
repo is species-level, so no specimen detail goes in here.

**Verified: present, checksummed, structurally intact. Unproven: restore into
place on the unit** (that needs the unit, and this pass made no live calls).
Treat it as *verified artifact, restore untested*.

## Test output (real, this machine, 2026-12-10)

```
$ python3 -m pytest tests/test_nr7101_failover_daemon.py \
      tests/test_nr7101_failover_role.py tests/test_nr7101_failover_zone_guard.py -q
91 passed in 7.10s          # daemon 20, role 45, zone-guard 26
```

Zone-guard suite alone after the D1/D2/D3 round: **26 passed** (was 14).
The 12 new cases are behavioural: `--check-only` issues zero mutating uci verbs
and leaves staged edits byte-identical; `changed_when` is evaluated against the
REAL stdout of the rendered guard invocation (config write, reload-only, and
converged); brace-set members are all read; a device name inside `comment` is
not a match; negated / named-set / non-JSON `nft` forms fail closed.

Earlier round (unchanged): `tests/ -k nr7101` 303 passed, 2 skipped;
`make failover-check` OK; `shellcheck -s sh -S warning` clean; `sh -n` rc 0.

RED proof for this round (new cases run against the pre-fix guard, 2026-12-10):

```
10 failed, 16 passed
test_check_only_issues_no_mutating_uci_verb_on_a_stale_commit
test_check_only_does_not_disturb_preexisting_staged_edits
test_changed_when_matches_the_guard_stdout_it_reads
test_changed_when_is_false_when_only_the_reload_happened
test_changed_when_is_false_on_a_converged_unit
test_brace_set_members_are_all_read
test_brace_set_members_are_all_read_on_the_check_only_path
test_negated_ifname_match_fails_closed
test_ifname_referencing_a_named_set_fails_closed
test_nft_without_json_support_fails_closed
```

Two of the six intermediate failures were harness defects, not guard defects,
and were fixed in the harness rather than by weakening a guard assertion: the
world-render needed every role default the task does not read, and three
"leak" cases ran against a self-healing stub where a successful reload
legitimately repaired the chain (`fw4_leave_stale` now models the real failure
shape — a reload that returns 0 and changes nothing).

## Remaining gates before any deploy

1. Restore-test the rollback tarball: land it in a scratch location on the unit
   and diff the seven files before any converge.
2. Sole-writer confirmation and a before/after management-channel check on the
   unit — the converge runs `fw4 reload`, which is the step that can strand you.
3. Converge with `nr7101_failover_allow_metered_lan=false` and read back that
   `srcnat_wan` carries `phy0-sta0` and not `wwand0`. Read that as membership,
   not as forwarding isolation (see B3 scope) and not as conntrack invalidation.
4. `make failover-verify` needs two legs with `egress=own`. Today only the STA
   leg carries traffic; the cellular leg's internet half is a data-plan
   question (SIM bundle exhausted, no purchase authorized).
5. **Forward-path proof (open).** `egress=own` is a route lookup, not a packet
   observation, and `ping -I` semantics on the unit's actual binary are
   unestablished. Proving the passing probe left the leg needs a counter delta
   / conntrack / `traceroute -i` check, run on the unit with a management path
   that survives it.
6. **Conntrack / flow-offload (open).** Nothing here purges established flows,
   deliberately (purging cuts live management). Whether a metered leg keeps
   carrying in-flight traffic after a green read-back has not been measured on
   the unit.
7. **`nft -j` capability on the target is unverified** — the guard fails closed
   if absent, but no live capture of `nft -j list chain inet fw4 srcnat_wan`
   from this fw4 release is attached, so whether that release ever emits a
   brace-set (the D3 shape) is still unknown from evidence.
8. Merge stays with the operator. No approval was requested and none was given.


---

# 2026-12-15 — conwrt#1212 (foreign pbr sections) and conwrt#1211 (stale state)

Branch: `pr/nr7101-failover-1211-1212` · Base: `origin/master` 0deb3438
Worktree: `/home/c08r4d0r/worktrees/nr7101-failover-1211-1212`
Status: **offline work complete; NOT run against a unit, NOT merged.**

No router was contacted. No wireless key was read, written, printed or
committed; no `wifi` command appears anywhere.

## Commits

| SHA | Subject |
|---|---|
| `f6227fc118f5a0b1543391833535ccc082e121f0` | fix(nr7101_failover): prune foreign pbr policy/include sections on converge |
| `ec81b517eced39ea5e96b1416ad19d832e26b77c` | fix(nr7101_failover): report a disagreeing state file as stale, not as the selection |

## TDD: what failed first

Tests were added to the two existing files rather than a new one, so the
mandated command exercises them. The RED run was taken before any
implementation:

```
$ python3 -m pytest tests/test_nr7101_failover_daemon.py \
    tests/test_nr7101_failover_role.py tests/test_nr7101_failover_zone_guard.py -q
...
7 failed, 126 passed in 10.41s
```

The FIRST assertion to fail — and the one that reproduces #1212 exactly — is
`test_foreign_policy_and_include_sections_are_deleted`:

```
E  AssertionError: foreign policy survived:
E    {'config': 'pbr', 'nr7101_lan': 'policy', 'pbrprobe': 'policy', 'inc1': 'include'}
E  assert 'pbrprobe' not in {...}
```

The #1211 half failed with the live shape too:

```
E  AssertionError: the state file names a leg the policy does not: it must be
E    reported as stale, never printed as the active leg. Got:
E      selected=wwan
E      state=active=wwan0 mode=link
E      mode=link
```

and the role half:

```
E  AssertionError: the converge moved the policy leg and left a state file
E    naming the old one; --status then reports two different active legs
```

Seven red: 5 for #1212 (delete, keep-own, opt-out, changed_when, default) and
3 for #1211 — note the overlap count because `test_an_interface_that_does_not_move_keeps_the_state_file`
was green by accident (nothing deleted the file yet), which is what a negative
control should do.

## #1212 — a converge that owns only its section is not a converge

`ansible/roles/nr7101_failover/tasks/main.yml`, policy task:

- before: compared nine `pbr.config` scalars plus `pbr.<policy>` and stopped;
  any other section was invisible, so the task reported `unchanged` on a unit
  whose live rules pointed at the metered leg;
- now: `uci show pbr` is enumerated, and every section of type `policy` or
  `include` whose name is not `nr7101_failover_policy` is queued for deletion.
  The type is read **before** the delete (uci cannot answer afterwards) and the
  name/type pair is carried as one word `name=type`, so word splitting is safe;
- deletions run **before** `uci commit pbr`, so the owned policy and the
  removals land in one revision and the single reload behind the task rebuilds
  from a file with no foreign section in it;
- each removal prints `pruned-foreign:<section>(<type>)` — the task output says
  what it deleted;
- a foreign section forces a `changed` result (`[ -z "$foreign" ]` in the
  unchanged gate), because the live `goto pbr_mark_0x030000` /
  `ip rule 29998` those sections produced only disappear on the reload behind a
  changed result;
- `nr7101_failover_prune_foreign_pbr` (default **true**) guards the whole block,
  so an operator can turn it off. With it off the task prints nothing about
  foreign sections and deletes nothing.

Scope is those two types on purpose: `config` is the role's, and pbr's other
tables (`nftset`, whatever a later release adds) are not something this role can
judge — deleting them would be guessing.

Tests (in `tests/test_nr7101_failover_role.py`, executing the real rendered task
against a section-aware uci stub):

- `test_foreign_policy_and_include_sections_are_deleted` — the measured shape
  (foreign `policy` + foreign `include`), asserts both are gone, the owned one
  survives, both `pruned-foreign:` lines appear and exactly one `commit pbr`;
- `test_the_owned_policy_is_never_pruned` — `pbr.nr7101_lan` not in the delete
  list and its `interface`/`src_addr`/`name` intact;
- `test_prune_can_be_turned_off_by_the_operator` — opt-out leaves both sections,
  prints nothing, deletes nothing;
- `test_a_foreign_section_makes_a_converged_unit_change` — `unchanged` absent,
  and the task's own `changed_when` evaluated over the real stdout is true;
- `test_a_clean_unit_reports_unchanged_and_commits_nothing` — idempotence holds
  and nothing is committed;
- `test_prune_is_on_by_default`.

## #1211 — the state file is memory, not truth

`files/nr7101-failover`, `status()`:

- the file's `active` is compared with `current()` (the live policy value);
- agree → printed exactly as before (`state=active=wwan mode=net`), so the
  marker means something;
- differ → `state=stale(active=<file>, live=<policy>)` and `mode=stale`. The
  file's leg is never printed as the active leg and its mode is never printed
  as if it described the node;
- no policy leg at all → also stale (`live=none`), because a policy with no
  interface does not agree with any record.

`tasks/main.yml`, policy task: `was` captures the interface **before** the
eligible-set correction, and if it differs from the value being written the
state file is removed and `state-cleared` is printed. The next daemon tick is
then authoritative; until it happens `--status` says `mode=unknown` instead of
naming a leg nobody selected.

Tests:

- `test_status_reports_a_disagreeing_state_file_as_stale` (daemon suite) — pins
  the measured disagreement and additionally forbids any `state=active=` line
  and any `mode=link` line in that output;
- `test_status_prints_the_state_file_when_it_agrees_with_the_selection` — the
  agree case, including `"stale" not in out`;
- `test_status_calls_the_state_stale_when_the_policy_names_no_leg`;
- `test_rewriting_the_policy_interface_drops_the_stale_state_file`;
- `test_an_interface_that_does_not_move_keeps_the_state_file`.

## Docs

Same commits as the code:

- `ansible/roles/nr7101_failover/README.md` — stale-state paragraph under
  Verification, and the section-level pbr ownership note under the N3 guard;
- `docs/nr7101/FAILOVER-PBR.md` — new "Owning only your own section is not
  owning pbr" and "The state file is memory, not truth" sections, both with the
  measured output, plus two rows in the defects table.

## Verification

```
$ python3 -m pytest tests/test_nr7101_failover_daemon.py \
    tests/test_nr7101_failover_role.py tests/test_nr7101_failover_zone_guard.py -q
133 passed in 9.73s
```

Per file: daemon 33, role 70, zone-guard 30.

Also run: `ansible-playbook -i ansible/inventory/nr7101.yml
ansible/playbooks/nr7101-failover.yml --syntax-check` (clean — this caught a
real break during development), `sh -n` on both shipped scripts (clean).

## Limits of this evidence

- The prune is proven against a uci **stub**, not a real `uci`. The stub models
  section semantics (`get pbr.<sec>` → type, `delete` drops the section and its
  options, `show` lists sections); a real unit could differ in quoting.
- No `pbr reload` was observed to remove a live `goto pbr_mark_0x030000` rule.
  That is the mechanism the code relies on, and it is argued from pbr's design,
  not measured in this pass.
- The stale marker is a reporting fix. It does not make the selection correct;
  it stops `--status` from claiming two active legs at once.

---

# Third pass — conwrt#1214 (the live chain, not the config)

Branch `pr/nr7101-failover-1211-1212`, extended from `9e0a5490`. PR
https://github.com/Amperstrand/conwrt/pull/1213 → `Amperstrand/conwrt:master`.
Code and tests only: the playbook was not run, the unit was not contacted, and
the wireless PSK was not read, written, printed or committed.

## What was measured on the live unit before this pass

`uci show pbr` after the #1212 prune held only `config pbr 'config'` and
`config policy 'nr7101_lan'` — correct. The live chain did not:

```
nft list chain inet fw4 pbr_prerouting
  iifname "br-lan" ... goto pbr_mark_0x020000 comment "NR7101 LAN failover"
  iifname "br-lan" ... goto pbr_mark_0x030000 comment "pbrprobe"
```

Root causes: (1) `/usr/share/nftables.d/ruleset-post/30-pbr.nft` holds the pbr
rules inlined rather than including `/var/run/pbr.nft`, and fw4 re-applies that
snapshot on every reload; (2) with no uplink up pbr refuses to rebuild
(`WARNING: Uplink/WAN interface is still down, going back to boot mode.`), so
`/var/run/pbr.nft` does not exist and neither `pbr reload` nor
`firewall reload` alone retracts the rule. Filed as conwrt#1214.

## Commits

| SHA | Subject |
|---|---|
| `adf269dd` | fix(nr7101_failover): prune every non-config pbr section, anonymous included |
| `f94c9993` | feat(nr7101_failover): gate the converge on the LIVE pbr chain, not on uci |
| `0c509487` | feat(nr7101_failover): opt-in retraction of stale rules from the pbr snapshot |

## First failing assertion per item (tests were written first)

Each item's test was added and run before the code changed. The first assertion
to fail, verbatim:

**1. Prune coverage** — `test_anonymous_and_other_non_config_sections_are_pruned`

```
assert "@pbrprobe[0]" not in sections
E  AssertionError: anonymous policy survived:
   {'config': 'pbr', 'nr7101_lan': 'policy', '@pbrprobe[0]': 'pbrprobe',
    '@dns_policy[0]': 'dns_policy', '@nftset[0]': 'nftset'}
```

The listing awk found the sections (the `pruned-foreign:` lines printed), but
the uci **stub** could not delete them: `grep -v "^$sec="` reads `[0]` as a
bracket expression. Real uci matches the section identifier literally, so the
stub was wrong, not the task; its `delete` now uses `grep -F`. Recorded here
because a stub that cannot express the measured shape is a false green.

**2. Live-ruleset gate** — `test_live_chain_gate_goes_red_on_a_foreign_policy_comment`

```
AssertionError: the live-ruleset gate is missing: a uci assertion is not
evidence (conwrt#1214)
E  assert False
E   +  where False = is_file()
E   +    where is_file = PosixPath('.../files/nr7101-pbr-ruleset').is_file
```

Then, once the program existed, the wiring assertion failed next:

```
assert "nr7101-pbr-ruleset --check" in body
E  AssertionError: the converge does not run the live-chain gate
```

**3. Opt-in retraction** — `test_flush_retracts_only_the_foreign_rule_and_emits_the_backup`

```
AssertionError: stale-rules:survived(pbrprobe)
  snapshot-backup:/tmp/.../backups/nft-snapshot-1797335707.bak
  FAIL:the foreign comments are still live after the snapshot edit and a
  firewall reload
assert 1 == 0
```

That one is the interesting red: it proved the awk edit had landed (the backup
existed, the snapshot was rewritten) while the reload stub still re-applied a
**copy** of the old snapshot it kept under a second path. The stub modelled
"fw4 re-applies something else" faithfully enough to catch the test harness
diverging from the code path under test; the stub now re-applies the snapshot
the program actually edited.

Missing-snapshot direction, first run:

```
AssertionError: stale-rules:no-snapshot(/tmp/.../30-pbr.nft)
  FAIL:foreign comments are live (pbrprobe) but there is no generated snapshot
assert 1 == 0
```
(exit 1 is correct there; the test asserts it. It went red first on the same
file-missing path as item 2's program, which is the expected first failure.)

## What is now proven, and how

- **Prune** (`adf269dd`): the real task body, rendered with Jinja and executed
  against the section-semantics uci stub. Deletes `pbr.@pbrprobe[0]`,
  `pbr.@dns_policy[0]`, `pbr.@nftset[0]` and named foreign `policy`/`include`
  sections, reports each as `pruned-foreign:<sec>(<type>)`, keeps `config`
  (matched by NAME — uci reports its type as `pbr`) and the owned policy, and
  forces `changed` so the reload behind it runs.
- **Gate** (`f94c9993`): `/usr/sbin/nr7101-pbr-ruleset --check` executed against
  an nft stub. RED on `tests/fixtures/nr7101/pbr_prerouting.foreign.txt` (the
  measured chain), naming `pbrprobe` and the snapshot path; GREEN on
  `...owned.txt`; RED with the nft exit status on an unreadable chain. Both
  directions, so the gate can go red — the point of the item.
- **Retraction** (`0c509487`): `--flush-stale` on a temp copy of
  `tests/fixtures/nr7101/30-pbr.nft` (one owned, one foreign rule). Asserts the
  owned line is byte-identical, exactly one line disappeared, the backup equals
  the pre-edit snapshot, `stale-rules:retracted(pbrprobe)` and
  `snapshot-backup:` printed, fw4 reloaded exactly once, and the re-read chain
  clean. Missing snapshot: non-zero, `stale-rules:no-snapshot`, no reload
  attempted, snapshot untouched. Clean chain: no rewrite, no reload, no backup.

## Test tail

```
$ python3 -m pytest tests/test_nr7101_failover_daemon.py \
    tests/test_nr7101_failover_role.py \
    tests/test_nr7101_failover_zone_guard.py -q
........................................................................ [ 50%]
.......................................................................  [100%]
143 passed in 10.31s
```

Per file: daemon 33, role 80, zone-guard 30. Also clean:
`ansible-playbook ... --syntax-check`, `sh -n` and `shellcheck -s sh` on
`nr7101-pbr-ruleset`.

## Limits of this evidence

- The gate reads a **stub** chain. It proves the parsing, the ownership rule and
  both exit directions, not that a real `nft list chain` renders a comment the
  way the fixture does. `nft` writes `comment "..."` with no escaping for the
  names this role uses; a name containing a quote would be cut by the extractor
  and would FAIL the gate, which is the safe direction.
- The retraction is proven against a snapshot **copy**. `/etc/init.d/firewall
  reload` is a stub that re-applies the snapshot; whether a real fw4 does exactly
  that on this OpenWrt build is the mechanism #1214 recorded from the live unit,
  not something this pass re-measured.
- `--flush-stale` edits a generated file. Nothing here proves pbr will not
  rewrite it again on the next netifd event — it will, which is why the flag is
  opt-in and the gate runs regardless.
- Not done, by instruction: no converge, no unit contact, no merge.

---

# conwrt#1229 — the gate waits for the daemon's recorded mode

Commit: `32c120cd` · Branch: `pr/nr7101-gate-wait-1229` (pushed to `fork`)
PR: https://github.com/Amperstrand/conwrt/pull/1230

## What changed

`ansible/roles/nr7101_failover/tasks/verify.yml` — both wait loops in the
both-directions gate:

- "Wait for the daemon to move to the fallback leg": requires
  `selected=<fallback>` **and** a recorded `mode=` in `net|reach|link`.
- "Wait for the daemon to move back": requires `selected=<trusted>` **and**
  `mode=net`.
- Both time out reporting the last observed `selected=` and `mode=`
  (`did-not-move expected=... observed=... mode=...`, likewise `-back`).
- Every existing assertion is untouched and remains as strict as before.

The race: `--status` prints `selected=` live from uci, while `apply()` commits
uci before `pbr reload`, `table_fail_closed` and `state_record`; a loop that
stopped at `selected=` could hand the next task `mode=stale` and fail a healthy
failover (measured 192.168.1.1, 2026-12-18 05:36:22 UTC).

`docs/nr7101/FAILOVER-PBR.md`: the gate contract now states the wait condition
for both directions, and the defect table carries a #1229 row.

## Tests (hardware-free)

6 new regressions in `tests/test_nr7101_failover_role.py` render and execute the
real wait task bodies against a stub `nr7101-failover --status` that replays the
stale-then-settled window and counts polls:

`test_move_wait_does_not_accept_selected_before_the_mode_is_recorded`,
`test_move_wait_accepts_each_real_level`,
`test_move_wait_reports_the_last_selected_and_mode_on_timeout`,
`test_restore_wait_requires_mode_net_not_just_selected`,
`test_restore_wait_times_out_with_the_last_observed_selected_and_mode`,
`test_both_wait_loops_read_the_recorded_mode`.

All six were observed FAILING against the pre-fix `verify.yml` (5 failed / 1
passed: the `net|reach|link` acceptance case passed by construction because the
old loop accepted any mode for the right `selected=`).

```
python3 -m pytest tests/test_nr7101_failover_role.py \
  tests/test_nr7101_failover_daemon.py tests/test_nr7101_failover_zone_guard.py -q
162 passed in 18.07s

python3 -m pytest tests/test_nr7101_*.py tests/test_nr7101_failover_*.py -q
407 passed in 63.35s

ansible-playbook -i ansible/inventory/nr7101.yml \
  ansible/playbooks/nr7101-failover.yml --syntax-check
playbook: ansible/playbooks/nr7101-failover.yml   (rc=0)
```

cred-gate ran on commit: clean (30 literals checked, mode=staged).

## Blocked / not verified

- The whole `tests/` directory was NOT run to completion: it exceeded 180 s as
  a foreground run and >7 min in the background and was killed. Every
  `test_nr7101_*` file (407 tests) and the three named lane suites are green.
- No hardware contact (unit 192.168.1.1 untouched, per instruction): the wait
  loops were exercised only against a stub `--status` replaying the measured
  window, not live against the daemon.
# REPORT: planner UCI-edit qualification (PR #1093 continuation)

Branch `fix/nr7101-route-owner-1082`, worktree
`/home/c08r4d0r/worktrees/nr7101-route-owner-1082`. No merge performed.

## Delivered

- `tests/test_route_owner_uci_qualification.py` — 11 tests, env-gated on
  `CONWRT_UCI_ROOTFS`. Runs the real planner's rendered `uci` lines against
  the shipped uci of an extracted OpenWrt 25.12.6 rootfs, over synthetic
  network/firewall configs in an isolated directory. Skipped cleanly with the
  gate unset (no `sudo`, no rootfs needed for a normal contributor run).
- `docs/nr7101/ROUTE-OWNER-UCI-QUALIFICATION.md` — scope, evidence table,
  the three uci behaviours that shaped the harness, red-run record, and the
  explicit list of what is NOT proven.

## Executed tests

```text
CONWRT_UCI_ROOTFS=<rootfs> python3 -m pytest tests/test_route_owner_uci_qualification.py -q
11 passed in 2.61s                                   exit 0

python3 -m pytest tests/test_route_owner_uci_qualification.py -q
11 skipped in 0.08s                                  exit 0  (gate off by design)

python3 -m pytest tests/test_plan_route_owner.py tests/test_route_ownership_check.py -q
84 passed in 0.63s                                   exit 0  (no regression)
```

Collection is real, not vacuous: with the gate on, all 11 execute against the
chroot (verified by the three red runs that preceded green). No test was
skipped in the qualified run.

## Findings (harness-level, all real uci properties)

1. `-t` changes the SAVE path only; uncommitted state is still READ from the
   global `/tmp/.uci`. Stale debris there merged into the sandbox view. Fixed
   by clearing only `/tmp/.uci/{network,firewall}` per sandbox.
2. `-P` is not an isolation fix: with it, `uci commit` returns 0 but writes
   into the `-P` tree and leaves the config file untouched. Reverted; the
   commit-persistence test is what caught it.
3. `.index`/`.anonymous` are position metadata, so deleting sections
   renumbers survivors and a raw dict comparison reports a false change.
   Content comparison now skips `.`-prefixed keys.

No production code changed. The planner, the transaction, and the live
`LocalBackend` refusal are untouched.

## Constraints observed

No router access, no daemon reload, no mounts, no host network change, no
SIM, no flash, no purchases. Configs live under `/tmp/ro1093/<case>/` inside
the disposable rootfs; `/etc/config` was never written. No delegation.

## Remaining gates

- Independent cold review of this qualification and the transaction
  prototype.
- Operator-authorized live qualification: two access paths, exclusive writer,
  rollback under SSH loss, management recheck, reboot persistence, repeat
  no-op, wwand/PDP + competing-process evidence, funded-SIM traffic,
  QMI/QMAP proof.
- Deployment prerequisite: python3 availability on target (the planner is a
  host-side tool; its output is shell).

None of the above is claimed as done.
