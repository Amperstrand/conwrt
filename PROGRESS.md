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
