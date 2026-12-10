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
  the converge.

### O2 — the two-path gate could not be satisfied, and could be fooled

`tasks/verify.yml` required `reach=yes` on two legs. On this unit the cellular
leg is point-to-point: its reach is **undefined**, so the gate could never pass
however well the line worked. Meanwhile `healthy=yes` was weaker than it looked:
`ping -I <dev>` binds the source address, not the egress, so a probe aimed at
the STA leg could leave via the p2p cellular default and report success for a
path the STA never carried.

Now:

- `leg_healthy` requires `ip route get <target> oif <dev>` to name the leg's own
  device — a probe that would leave by another door is not evidence;
- `--status` gains `egress=own|other` and `p2p=yes|no`;
- the gate requires **two** legs with `egress=own` plus a selection level
  (`own_path>=2`), which a healthy p2p leg satisfies and a borrowed-egress
  probe does not. The two-leg requirement itself is unchanged;
- the restore direction additionally proves the kernel's egress for the probe
  target is the restored leg.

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
79 passed in 5.12s          # daemon 20, role 45, zone-guard 14

$ python3 -m pytest tests/ -q -k nr7101
303 passed, 2 skipped, 7592 deselected in 28.06s

$ make failover-check
OK: failover playbook and role parse; nothing was contacted.

$ shellcheck -s sh -S warning ansible/roles/nr7101_failover/files/nr7101-zone-guard
(clean)
$ sh -n ansible/roles/nr7101_failover/files/nr7101-zone-guard
(rc 0)
```

RED proof (same three files, pre-fix code restored from HEAD, guard removed):

```
27 failed, 50 passed
```

The 27 are the new behavioural cases: reload-failure swallowed, committed-but-
unapplied accepted, stale zone accepted, a missing zone chain passing, the
p2p/egress status markers absent, and the role still shipping
`fw4 reload ... || true`. After the fix the same set is 79 passed. The old
suite alone (52) was green on the old code — which is why the new cases are
behavioural, not textual.

## Remaining gates before any deploy

1. Restore-test the rollback tarball: land it in a scratch location on the unit
   and diff the seven files before any converge.
2. Sole-writer confirmation and a before/after management-channel check on the
   unit — the converge runs `fw4 reload`, which is the step that can strand you.
3. Converge with `nr7101_failover_allow_metered_lan=false` and read back that
   `srcnat_wan` carries `phy0-sta0` and not `wwand0`.
4. `make failover-verify` needs two legs with `egress=own`. Today only the STA
   leg carries traffic; the cellular leg's internet half is a data-plan
   question (SIM bundle exhausted, no purchase authorized).
5. Merge stays with the operator. No approval was requested and none was given.
