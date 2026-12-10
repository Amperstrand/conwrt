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

## Transaction prototype milestone (still blocked for live use)

`route-owner-transaction.py` now exercises backup/apply/rollback with offline
backends. Backups are private and hash-checked; pending UCI edits are refused;
full staged/committed snapshots must match the narrow plan; failures restore
both original files. Tests include partial commits, reload failure, named zone
restoration and a real sandbox fork/timeout rollback.

The provisioner has a separate `--route-owner-apply` entry, never reached from
an activation code. **LocalBackend is unconditionally refused before UCI I/O.**
Acknowledgements do not bypass this block. Cold review found unresolved guardian
races: caller death can orphan an in-flight UCI command past recovery, and
synchronous and watchdog rollback can race. A single recovery owner must control
and reap mutation children; add kill-during-commit tests before lifting the gate.
The prototype also needs bounded convergence polling after asynchronous reload.
Do not call backend helpers directly on a target.

`route-ownership-check.py --netifd-json <dump.json>` now accepts a captured
`ubus call network.interface dump`. It requires an up wwand interface with the
canonical l3 device and IPv4 default inside its own route array, and rejects
other interfaces referencing the device, malformed data and duplicate names.
A passing screen reports `netifd_owner_observed=true`, but still reports
`runtime_owner_verified=false` and `traffic_qualified=false`. This is a netifd
observation, not proof about arbitrary processes or traffic. Missing netifd
input remains blocked. See `ROUTE-OWNER-TRANSACTION-REPORT.md` for evidence.

## Deliberately incomplete / do not apply automatically

The original savepoint below preceded the offline transaction prototype.
Neither milestone enables automatic migration during paid profile provisioning. AGENTS.md requires manual live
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
Without netifd input it returns BLOCKED even for consistent config+kernel-route
snapshots: full runtime qualification remains unimplemented. This is a conservative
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
