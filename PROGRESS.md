# PROGRESS — N2 nr7101 uplink failover (second pass, 2026-12-10)

- 2026-12-10 quota gate ALLOW. Head verified 2b023a48 == fork remote; no
  concurrent writer (only this session in ps); no ledger file in this worktree.
- B4 RESOLVED: rollback tarball found at
  ~/.hermes/profiles/manager/cache/scratch/nr7101/nr7101-pre-failover.tgz
  sha256 b9887312...150d1d, 1937 B. 7 uci files, all non-empty, extracted +
  inspected in scratch. Restore-into-place still UNTESTED (needs the unit).
- B3 reproduced on the controller: old task prints "written", exit 0, with
  fw4 rc=1. New nr7101-zone-guard: reload failure fails the task; commit is
  decided by the config diff, reload by the LIVE ruleset (retry path);
  --check-only read-back in the role after converge.
- O2: leg_healthy now requires ip route get <target> oif <dev> == the leg's
  device; status gains egress=own|other, p2p=yes|no; verify gate requires
  own_path>=2 instead of reach>=2 (p2p reach is undefined, not failed).
- B1/B2 bounded + pinned by tests (unlisted leg never probed/selected;
  no-healthy-leg tears nothing down). No all-down behaviour added.
- Tests: RED 27 failed/50 passed -> GREEN 79 passed; -k nr7101 303 passed,
  2 skipped; make failover-check OK; shellcheck clean.
- HEAD cea3de87 pushed to fork. REPORT.md + role README updated.
- Remaining: restore-test tarball, sole-writer + mgd-channel check, converge
  with allow_metered_lan=false + srcnat readback, failover-verify (data plan),
  merge (operator only).

- 2026-12-10 (cont.) D1/D2/D3 closed offline: --check-only issues zero
  mutation verbs (diff computed before staging); changed=1 token covers
  config-write OR reload and is tested against real task stdout; applied
  membership read from nft -j JSON, negated/named-set/no--j fail closed.
  92 passed (guard 27, role 45, daemon 20); shellcheck+sh -n clean.
  Rebased onto sibling 3843780f; pushed 8d158f32 to fork/pr/nr7101-failover.
  Open: forward-path packet proof, conntrack/offload, target nft -j capture.

---

## 2026-12-15 — conwrt#1212 (foreign pbr sections) + conwrt#1211 (stale state)

Branch `pr/nr7101-failover-1211-1212`, cut from origin/master (0deb3438) in
`/home/c08r4d0r/worktrees/nr7101-failover-1211-1212`.

- Read this suite first and reused its two harnesses: the stub `uci`/`ubus`/
  `ping`/`ip` world for the daemon, and render-one-task-with-Jinja for role
  tasks (the zone-guard suite's approach). No new harness invented.
- Tests written FIRST; observed RED (7 failures) with the measured shapes
  before any code changed. See REPORT.md for which assertion failed first.
- #1212: the policy task now enumerates `uci show pbr` and deletes every
  section of type `policy`/`include` that is not `nr7101_failover_policy`,
  before the single commit. `nr7101_failover_prune_foreign_pbr: true` guards it.
  Each deletion prints `pruned-foreign:<sec>(<type>)`; a foreign section forces
  `changed` so the pbr reload behind it runs.
- #1211: `--status` compares the state file's `active` to the live policy and
  prints `state=stale(active=X, live=Y)` / `mode=stale` when they differ. The
  converge deletes the state file when it moves the interface (`state-cleared`).
- GREEN: 133 passed (daemon 33, role 70, zone-guard 30). `--syntax-check` clean,
  `sh -n` clean.
- Trap: an apostrophe inside a `raw` shell comment breaks Ansible's argument
  splitter; the pre-existing parse test catches it. Two comments rewritten.
- Not done, by instruction: no playbook run against 192.168.1.1, no merge.
  No wireless key was read, written, printed or committed; no bare `wifi`.
