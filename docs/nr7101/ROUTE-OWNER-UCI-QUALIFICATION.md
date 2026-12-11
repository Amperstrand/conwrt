# Route-owner planner: UCI edit qualification (offline)

Status: PLANNER-EDIT PROOF ONLY. Not transaction proof, not runtime proof,
not deployment proof. No router access, no daemon reload, no mounts, no host
network change, no flash, no SIM, no purchase.

## What this proves, and what it does not

The subject is `tools/nadanada/plan-nr7101-route-owner.py` — the planner that
computes the #1082 config transition. The test executes the planner's OWN
rendered `uci` command lines against the **shipped uci binary** of an
extracted OpenWrt 25.12.6 x86_64 rootfs, over synthetic `network`/`firewall`
configs held in an isolated directory inside that rootfs.

Proven here:

| Claim | Evidence |
|---|---|
| Both legacy sections removed | `cellgw`, `cellular` deleted; `delete == ["cellgw","cellular"]` |
| Canonical default route set | `wwan0.defaultroute` 0 -> 1 |
| WAN zone edit targets a DYNAMICALLY named zone | zone is anonymous `cfgXXXXXX`; command carries that name, never `@zone[N]` |
| Only the deleted name is dropped from the zone | zone keeps `wan wan6 wwan wwan0`; only `cellular` removed |
| Unrelated LAN/STA/guest/rules preserved | `lan` (device/ipaddr/netmask), `wwan` (STA uplink, metric 20), `wwan0.modem`, the `guest` and `lan` zones, one forwarding, one rule |
| Edits take effect before commit | staged view through the delta dir shows the change while `uci changes` is non-empty |
| Commit persists and clears staged state | after the planner's two commits, `uci changes` is empty for both packages and a fresh cursor reads the edited config |
| Replanning the committed state is a true no-op | second planner run exits 0, renders zero commands, prints CLEAN |
| Backup restoration is byte-identical | sha256 before apply == sha256 after restore, for both files |

Explicitly NOT proven: that netifd applies or converges the config; that the
daemons reach the intended runtime state; that the transaction's lifetime,
locking, or rollback behave correctly against a live writer; that anything
survives a reboot; that the plan is safe on a real unit. The live
`LocalBackend` refusal is untouched and remains the gate before any of that.

## Environment

- Rootfs: extracted `openwrt-25.12.6-x86-64-generic-targz` tree, root-only.
  `DISTRIB_RELEASE='25.12.6'`, `DISTRIB_REVISION='r33311-981c978eff'`.
- Shipped tooling used: `/sbin/uci`, `/usr/bin/ucode` (uci module), BusyBox
  `ash`. No python/jq/lua in the image — the planner therefore runs on the
  host and only its command lines are executed in the chroot.
- Configs are synthetic and live under `/tmp/ro1093/<case>/config`, never
  `/etc/config`.
- The suite is skipped unless `CONWRT_UCI_ROOTFS` names a rootfs reachable
  through `sudo -n`. The rootfs tree is mode 0700 root, so `os.access` as a
  normal user reports false and cannot be used for the gate.

## Three uci behaviours the harness had to respect

Each cost a red run; all three are real properties of shipped uci, and
getting them wrong produces a harness that lies.

1. **`-t` overrides the SAVE path, not the READ path.** Uncommitted changes
   are read from the global `/tmp/.uci` delta regardless of `-t`, so debris
   left by any earlier run is merged into the current view. The sandbox
   clears `/tmp/.uci/network` and `/tmp/.uci/firewall` on construction — the
   documented staging-debris class from the bench canon.
2. **`-P` is not a workaround for (1).** With `-P`, `uci commit` writes the
   delta into the `-P` tree and leaves the config file untouched: it returns
   0 while persisting nothing. A harness that "fixes" isolation with `-P`
   silently proves nothing about commit.
3. **`.index` and `.anonymous` are position metadata, not configuration.**
   Deleting two sections renumbers the survivors, so comparing raw
   `get_all()` dicts across an apply reports a spurious `wwan0..index`
   change. Content comparisons skip keys starting with `.`.

Also pinned: `uci delete` of an absent section exits **1**, while
`del_list` of an absent list member exits **0**. The planner's ordering and
its del_list form are what make the six-command sequence exit 0 as a whole.

## Commands and output

Run in the PR worktree (`fix/nr7101-route-owner-1082`), against the
disposable rootfs.

```text
CONWRT_UCI_ROOTFS=<rootfs> python3 -m pytest tests/test_route_owner_uci_qualification.py -q
11 passed in 2.61s          (exit 0)

python3 -m pytest tests/test_route_owner_uci_qualification.py -q
11 skipped in 0.08s         (exit 0) — gate off, no rootfs named

python3 -m pytest tests/test_plan_route_owner.py tests/test_route_ownership_check.py -q
84 passed in 0.63s          (exit 0) — no regression to existing planner/checker tests
```

Red runs preserved for the record, because they are what identified the three
uci behaviours above:

- run 2: `8 passed, 3 failed` — stale `/tmp/.uci` debris, `-t`-only read
  path, `.index` metadata comparison.
- run 3: `9 passed, 2 failed` — after switching to `-P`; commit no longer
  persisted, which is exactly the property under test.

## Remaining gates

Unchanged from the transaction report: independent cold review; then, only
after operator authorization, live qualification on a real unit (two access
paths, exclusive writer, rollback under SSH loss, management recheck, reboot
persistence, repeat no-op, wwand/PDP evidence, funded-SIM traffic,
QMI/QMAP proof). Python-on-target availability remains a deployment
prerequisite. None of those are claimed here.
