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
