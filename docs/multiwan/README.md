# Conwrt multi-WAN integration

`conwrt multiwan` turns a small backend-neutral model into the UCI
configuration of a supported multi-WAN backend, applies it over SSH with
backups and a managed-section manifest, switches policies at runtime, and
exposes health/diagnostics. Conwrt owns **connectivity policy**; the
backend owns routing mechanics.

```
uplink metadata (metered/quota/limits)  ─┐
accounting + observations (conwrt-uplink)─┤→ Conwrt policy layer
user preference (active_policy)          ─┘        │
                                                  ▼
                                     selected backend (mwan3 / dl12345 mwan3 / mwan4)
                                                  │
                                        netifd + nftables + Linux routing
```

Companion pages: [`ROADMAP.md`](ROADMAP.md) (where this is going, the state
of the art, and where TollGate fits), [`TRAVEL-ROUTER.md`](TRAVEL-ROUTER.md) (a
travel router brought up by hand and measured), [`TESTED.md`](TESTED.md),
[`RESEARCH.md`](RESEARCH.md), [`BONDING.md`](BONDING.md),
[`SQM-AUTOTUNE.md`](SQM-AUTOTUNE.md),
[`TOLLGATE-COMPATIBILITY.md`](TOLLGATE-COMPATIBILITY.md) and
[`PHYSICAL-TEST-PLAN.md`](PHYSICAL-TEST-PLAN.md).


## Supported backends

| `backend` value | Package | Upstream | Status |
|---|---|---|---|
| `mwan3` | OpenWrt feed `mwan3` | `openwrt/packages/net/mwan3` (2.12.0-r3 on 25.12) | verified in QEMU |
| `mwan3-nft` | GitHub release APK/IPK | `dl12345/mwan3` 3.6.12 (`table inet mwan3`) | verified in QEMU |
| `mwan4` | MOSSDeF repo APK | `mossdef-org/mwan4` 0.1.1-r4 | renderer complete; upstream 0.1.1-r4 currently fails to install its interface rules (see `RESEARCH.md`) |

The ADR in [docs/adr/ADR-0016-multiwan-backend.md](../adr/ADR-0016-multiwan-backend.md) records which one is recommended today and long term.

## Logical model

A configuration file (TOML or JSON) describes:

```toml
backend = "mwan3-nft"          # mwan3 | mwan3-nft | mwan4
active_policy = "failover"     # which policy the default rule uses now
mmx_mask = "0x3F00"            # backend mark bits; keep clear of TollGate/NDS 0x30000
enable_ipv6 = false            # render an IPv6 default rule (needs an ipv6 uplink)
https_sticky = true            # sticky 443 rule for long-lived HTTPS flows

[[uplinks]]
name = "wan"                   # netifd logical interface name
family = "ipv4"
track_ips = ["1.0.0.1", "1.1.1.1", "8.8.8.8", "8.8.4.4"]
interval = 5                   # tracker probe interval (s)
down = 3                       # failures before offline
up = 8                         # successes before online
metered = false                # Conwrt economics metadata (accounting layer)
flush_conntrack = ["ifdown"]   # backend-specific values (validated per backend)

[[policies]]
name = "failover"              # ≤15 chars: it becomes the backend chain name
last_resort = "default"
  [[policies.members]]
  uplink = "wan"
  metric = 1
  weight = 1
  [[policies.members]]
  uplink = "wanb"
  metric = 2
  weight = 1
```

`[[rules]]` entries are optional; Conwrt always owns a default IPv4 rule
(and IPv6 when enabled) plus the sticky HTTPS rule, named `cw_default_v4`,
`cw_default_v6`, `cw_https`. Custom rules map to the same structure.

Validation rejects unknown fields, bad names, over-long policy/rule names
(mwan3/dl12345 chain limit), unknown policies, duplicate members, section
name collisions and backend-specific `flush_conntrack` values.

## Install

### OpenWrt feed backend (`mwan3`)

```sh
conwrt multiwan apply \
  --config docs/multiwan/examples/dual-uplink.toml \
  --ip <router-ip> [--port <ssh-port>] [--ssh-key <key>] \
  --install
```

`--install` runs `apk update && apk add mwan3` (or `opkg`) on the router.
The feed package pulls its own dependencies (iptables-nft/ip6tables-nft,
ipset, conntrack helpers, rpcd ucode module).

### Pinned GitHub/MOSSDeF packages (`mwan3-nft`, `mwan4`)

Download the matching release asset for your OpenWrt release + arch, then:

```sh
conwrt multiwan apply \
  --config <config> \
  --ip <router-ip> \
  --package /path/to/mwan3-3.6.12-1_openwrt-25.12_<arch>.apk
```

`--package` uploads the file to `/tmp` and installs it with
`apk add --allow-untrusted` (or `opkg install`). Backend versions and pinned
sources are listed by `conwrt multiwan package-info --json`; keep those
pins in sync with `docs/multiwan/RESEARCH.md`.

### What an apply does

1. verifies the backend binary exists;
2. stops the previously managed backend if the backend changed;
3. backs up `/etc/config/<backend>` to
   `/etc/conwrt/multiwan/backup/<backend>.orig` (first apply) and
   `.last` (every apply);
4. reverts UCI staging debris, deletes only sections Conwrt previously
   managed, and on first apply clears the stock sections of that backend
   (the stock file is preserved in `.orig`);
5. writes the desired sections deterministically (same input → same script),
   commits, records the managed-section list + logical config JSON +
   backend name under `/etc/conwrt/multiwan/`, then restarts the service.

Applying the same config twice is idempotent; user-owned sections outside
Conwrt's manifest are never touched.

## Runtime policy switch

```sh
conwrt multiwan policy \
  --config docs/multiwan/examples/dual-uplink.toml \
  --policy balanced \
  --ip <router-ip>
```

Only the managed rules' `use_policy`/`use_strategy` option is rewritten and
the backend service restarted; uplinks/trackers/members are untouched. The
state file `/etc/conwrt/multiwan/config.json` is updated so diagnostics and
the next apply reflect the active policy.

## Diagnostics

```sh
conwrt multiwan status --backend mwan3-nft --ip <router-ip> --json
```

Returns a machine-readable report: service running, parsed
`mwan3 status`/`mwan4 status` (interfaces, policies, rules), nft tables, ip
rules, process list, backend state files, OpenWrt release, plus warnings
(e.g. "service is not running", "no uplink is online", "configured uplink
missing from status", "mwan4 nftables chains not visible"). Exit code 2
means unhealthy — wire it into monitoring instead of scraping text.

## Rollback

```sh
conwrt multiwan rollback --backend mwan3-nft --ip <router-ip>   # restores .last (or .orig)
conwrt multiwan rollback-script --backend mwan3                 # print the script
```

The rollback script copies the previous config back, restores the managed
manifest from the backup, re-enables and restarts the service. To leave
multi-WAN entirely, restore the `.orig` backup captured before Conwrt first
touched the file.

## Integration contract

* Inputs: one backend-neutral config file; SSH access to the router.
* Side effects: `/etc/config/<backend>`, `/etc/conwrt/multiwan/*`, backend
  service restart. No firewall4 config is rewritten; no other packages are
  installed beyond the selected backend and its declared dependencies.
* Guarantees: deterministic/idempotent renders, backup before change,
  managed-only cleanup, backend-independent status JSON, runtime policy
  switch without reboot, state reconstruction after reboot from the UCI
  config (the service re-reads `/etc/config/<backend>` on boot).
* Out of scope: interface creation (netifd owns that), quota accounting
  (`conwrt-uplink`), TollGate authorization (TollGate/NDS owns that).
* Backend switch: applying a config with a different `backend` stops and
  disables the previous one before installing/enabling the new one.

## Tests and evidence

* Unit tests: `tests/test_multiwan.py` (model, renderers, rollback, status
  parser, collision validation).
* Black-box comparative harness + results:
  `conwrt-bench/tools/multiwan/` and `docs/multiwan/BENCHMARKS.md`.
* Physical HIL plan: `docs/multiwan/PHYSICAL-TEST-PLAN.md`; the executable
  physical runner is `conwrt multiwan bench` + `bench-endpoint`
  (`docs/multiwan/BENCH.md`).
