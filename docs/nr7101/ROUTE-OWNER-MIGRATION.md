# NR7101 route-owner migration: bounded safety savepoint (#1082)

## Available now (offline only)

Use the existing provisioner without an activation code or router access:

```sh
bash tools/nadanada/nadanada-provision-lpac.sh --route-owner-plan \
  --network-json network.json --firewall-json firewall.json --json
```

Snapshots map UCI section names to option dictionaries including `.type`.
Firewall `network` accepts a list or whitespace-separated string. The planner
selects the unique zone named `wan`, not its index. Exit 0 means no config
changes, 1 means a proposed change, 4 means refusal. Snapshots can contain
private network data; retain them privately, never commit them here.

Only known legacy name+type+protocol+device combinations are proposed for
removal: `cellgw/interface/dhcp/wwand0` and `cellular/interface/dhcp/usb0`.
A repurposed legacy name or unknown competitor is refused. Missing devices
alone are not stale configuration; LAN, STA, VLAN and tunnels are preserved.
Canonical `wwan0` must already be `interface`, `wwand`, `wwand0`. Nothing
silently repairs a different protocol/device. Replanning the resulting config
produces no commands. Command output is a review aid, NOT a safe transaction.

## Deliberately incomplete / do not apply automatically

This savepoint does **not** implement backup, rollback, reload, or automatic
migration during paid profile provisioning. AGENTS.md requires manual live
verification before automating state-changing network configuration, while
this task prohibits live changes. The existing paid download path is unchanged;
the new entry mode is offline planning only. Do not pipe printed commands into
SSH. A backup alone is not rollback, and UCI command order does not establish
runtime ordering or quiesce an already-running DHCP client.

Before enabling apply in the existing provisioning entry point:

1. Require NR7101 identity, two verified management paths, fresh snapshots,
   clean UCI staging (refuse pending operator edits), and exclusive ownership.
2. Save network/firewall files privately with mode 0600, verify hashes and
   restoration, and arm a detached rollback deadline before commit/reload.
3. Recheck preconditions immediately before mutation; apply only the reviewed
   sections/list members, read back values, and restore both files on any
   failure. Prove partial-commit, reload-failure and SSH-loss recovery.
4. Observe netifd interface status (`up`, `proto`, `l3_device`, route objects),
   wwand CONNECTED context/PDP addressing, actual process holders and competing
   clients, and matching kernel routes. Resolve contradictions; do not infer
   the writer of a kernel route merely from the configured manager count.
5. Verify management reachability before cancelling rollback; prove reboot
   persistence, second-run no-op, funded-SIM traffic and the selected QMI/QMAP
   data path independently. None of these live gates has been run here.

`route-ownership-check.py` now separates `config_clean` from runtime ownership.
It deliberately returns BLOCKED even for consistent config+kernel-route
snapshots: runtime qualification is not implemented. This is a conservative
loss of the old false-positive exit 0, not a claim that every unit is broken.
`wwand-doctor.sh` was inspected but is unchanged: its device route check says
that a default traverses the device, not who installed it. It is not a
substitute for the runtime evidence above. A WiFi default is not a competing
cellular owner; a bind race is not a QMI/QMAP performance comparison.

## Local evidence

Behavioral RED caught deletion of four unrelated missing-device interfaces,
wrong canonical protocol/device/type accepted, unknown competitor deletion,
and config+kernel-route false positive. Provisioner RED treated the offline
mode as an activation code; GREEN returns a plan without evidence-directory
creation or paid/network operations. Planner/gate tests pass (37 tests).
The broader four-file run returned 167 passed, one BusyBox doctor test failed:
`test_under_busybox_ash_what_does_not_read_an_applet_is_said_as_under_dash`
expected two host-applet failures but observed none. Neither doctor nor its
test was modified; this host-dependent result is not hidden as a green suite.

Related: #1082, #1090 (original gate), #1092 (original planner).
