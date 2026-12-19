# PROGRESS — N2 nr7101 uplink failover (second pass, 2026-12-10)

## PR1182 proof correction (2026-12-15)
Reviewing inherited 99989d88/09946203 before extending. Parent-parser errors and
radio recovery idempotence/failure propagation require executed RED/GREEN tests.
No router mutation/deployment authorized; DHCPv6 companion remains a hypothesis.
Historical suite totals are not evidence for these new paths.
Completed offline corrections f48f8e83 (radio) and cb31a11a (parent).
Observed RED: radio 4 failed/4 passed; parent 4 failed/5 passed.
Current GREEN: 463 passed/18 skipped; guard 36 passed; radio 8 passed.
Role syntax, rendered radio shellcheck/sh -n, guard shellcheck (-e SC2016)
and sh -n pass. REPORT.md records exact DHCPv6 evidence still missing.
No router contacted; no shell coverage percentage established (kcov absent).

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

---

## 2026-12-15 (cont.) — conwrt#1214 (the live chain outlived the uci prune)

Branch `pr/nr7101-failover-1211-1212`, extended from `9e0a5490`.

- Measured on the unit before this pass: `uci show pbr` held only the role's
  config + policy, while `nft list chain inet fw4 pbr_prerouting` still carried
  `... goto pbr_mark_0x030000 comment "pbrprobe"`. Causes: fw4 re-applies the
  inlined `/usr/share/nftables.d/ruleset-post/30-pbr.nft`, and pbr in boot mode
  (no uplink up) never regenerates `/var/run/pbr.nft`. Filed conwrt#1214.
- (1) prune scope inverted: delete every section except `config` (by NAME — its
  uci type is `pbr`) and the owned policy, anonymous and unmodelled types
  included. `pbr.@pbrprobe[0]=pbrprobe` is the measured shape.
- (2) new `files/nr7101-pbr-ruleset --check`, run unconditionally after the pbr
  reload and again before the both-directions gate: reads the LIVE chain,
  extracts `comment "<name>"`, fails on any non-owned name, fails closed with the
  nft exit status. Both directions tested (RED on the measured chain, GREEN on
  an owned-only chain).
- (3) `nr7101_failover_flush_stale_ruleset` (default false): backup
  `/etc/nr7101-failover/nft-snapshot-<epoch>.bak`, awk-delete only foreign-comment
  lines (others byte-identical), `firewall reload`, settle, re-read, print
  `stale-rules:retracted(...)` + `snapshot-backup:<path>`, fail on survival;
  `stale-rules:no-snapshot` + fail when there is no snapshot.
- Tests written first; the first red per item is in REPORT.md. One harness bug
  found this way: the uci stub's `delete` used a regex `grep -v "^$sec="`, which
  reads `[0]` as a bracket expression, so the anonymous case looked undeletable.
  Real uci matches literally; the stub now uses `grep -F`.
- GREEN: 143 passed (daemon 33, role 80, zone-guard 30). `--syntax-check` clean,
  `sh -n` and `shellcheck -s sh` clean on the new program.
- Not done, by instruction: no playbook run, no unit contact, no merge. No
  wireless key read/written/printed/committed; no bare `wifi`.
