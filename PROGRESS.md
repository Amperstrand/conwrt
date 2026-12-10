# PROGRESS — N2 nr7101 uplink failover (recovery run)

Resume notes. Append one line per cluster.

- 2026-12-10T17:50Z recovery start. Quota gate: ALLOW (cheap-gate exit 0).
  Read-only state: branch `pr/nr7101-failover` local f03aa9bb == 1 ahead of
  origin/master 47ac916a, 0 behind. Local is the rebase of remote 5fb404cf.
  No hosted PR existed (fork branch yes, PR no). 4 modified files = prior run's
  uncommitted salvage (playbook static role, defaults cellgw->wwan0, STA leg,
  uci config-file creation, syntax tests). 49/49 tests pass; --syntax-check
  exit 0 with the static role (the point of the change).
- 2026-12-10 live unit (read-only): 192.168.1.1, NR7101, 25.12.4.
  #1082 fix IS live: network.cellgw gone, wwan0.defaultroute='1', default route
  is `default dev wwand0 proto static scope link metric 30` (p2p, NO via).
  pbr STILL names cellgw: config.uplink_interface='cellgw',
  policy.nr7101_lan.interface='cellgw'. /etc/config/nr7101_failover absent,
  daemon not running. So the role has NOT converged with the new defaults.
  Host-side backup from prior run: cache/scratch/nr7101/nr7101-pre-failover.tgz
  (network/wireless/dhcp/pbr/firewall uci, 18:35Z).
