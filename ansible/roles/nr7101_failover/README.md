# nr7101_failover — two uplinks, one policy, a probe that is not fooled by link state

Turns the NR7101 into a router that keeps working when its preferred uplink
stops carrying traffic. Verified shape on the unit (2026-12-09):

| Leg | UCI interface | Device | Metric | Metered |
|---|---|---|---|---|
| StarGate 2.4 GHz STA | `wwan` (proto dhcp) | `phy0-sta0` | 20 | no |
| Cellular (wwand/NCM) | `wwan0` (proto wwand) | `wwand0` | 30 | yes |

The pre-wwand ECM shape (`name: cellular, device: usb0`, proto dhcp) is
supported by the same role — swap the leg list. Do not run two modem managers
at once (ADR 0014 anti-goal).

## Why pbr and not mwan3

`apk add --simulate mwan3` on this image resolves **19.7 MiB in 189 packages**
against **~4.3 MB free** overlay. pbr is 34 KB and pulls five small packages
(libelf1, libbpf1, ip-full, resolveip, pbr). mwan3 is out of scope on this unit
for disk reasons, not taste.

## Why a role and not just a pbr config

pbr 1.2.2 is a **policy router, not a failover engine**. It routes a policy
through a named interface and rebuilds rules on netifd events; it has no probe.
Link state is not evidence of internet on this unit:

- the spent cellular bundle keeps its bearer **CONNECTED**, holds an address,
  answers its gateway, and carries nothing (`ping -I wwand0 1.1.1.1` = 100% loss
  at 830 MB down + 177 MB up against a 1000 MB plan);
- an STA vif can exist with `NO-CARRIER` for hours while the AP is in range.

So the role installs `/usr/bin/nr7101-failover`, a procd-managed daemon that
pings **through** each declared leg and rewrites the pbr policy only when the
winner changes. A leg is healthy only when netifd says it is up, the kernel
would actually send the probe **out of that leg**, and the probe comes back.

That egress clause is not pedantry. `ping -I <dev>` is not proof of the door: on
iputils it binds the device for TX, on BusyBox a device name may be read as a
hostname, and which binary ships on this image is not established — so neither
behaviour is assumed. On this unit the point-to-point cellular default sits in
the main routing table, so a probe aimed at the STA leg can leave via the
cellular line and report `healthy=yes` for a path the STA never carried.

The daemon therefore reads the leg's OWN routing table — `ip route show table
pbr_<leg>`, the table a marked pbr packet actually looks up — and refuses to
call a leg healthy unless it carries a `default` out of that leg's device.

NOT `ip route get <target> oif <dev>`: that form CONSTRAINS the lookup to the
device it is asked about, so it answers yes for a device with no default route
anywhere. Measured 2026-12-21 on a NIC whose only route was 192.168.98.0/24
and which had zero defaults: `ip route get 1.1.1.1 oif <nic>` printed `1.1.1.1
dev <nic>`. Ownership decided that way is a tautology and every gate built on
it — `egress=own`, the two-path count, and the restore assertion in
`tasks/verify.yml` — could not go red.

Read the result as a **route fact, not a packet observation** — it proves the
kernel *would* choose this device for a packet to the target, which is exactly
what makes it able to reject a borrowed-egress probe, but it does not prove the
passing probe left through it. A counter delta (`ip -s link`), conntrack, or
`traceroute -i` would be packet evidence; none is implemented, and `own_path`
should be read with that gap in mind.
`--status` prints the answer:

```
leg=wwan device=phy0-sta0 up=yes reach=yes healthy=yes egress=own p2p=no
leg=wwan0 device=wwand0 up=yes reach=no healthy=yes egress=own p2p=yes
```

`p2p=yes` means the leg has no first hop at all — a point-to-point bearer
installs a scope-link default with no `via`. Its `reach` is **undefined**, not
failed, and a gate that reads `reach=no` as "this leg is useless" can never pass
on this unit however well the line works.

When no eligible leg is healthy the daemon **leaves the selection alone** and
logs it. Falling back to a dead leg would hide an outage behind a green service;
tearing the policy down would also cost management access, so nothing is undone
while an outage is in progress.

## The N3 guard

The cellular leg is metered, and LAN forwarding through it has already burned a
1000 MB plan in three days. While `nr7101_failover_allow_metered_lan` is false:

- the metered leg is not written into the failover leg list (never selected);
- it is **removed** from the LAN forwarding zone (no masquerade, no forward).

The zone half is done by `/usr/sbin/nr7101-zone-guard`, which owns the write,
the reload and the read-back as one unit:

- a failed `fw4 reload` **fails the task** (it used to be `|| true`);
- the committed config decides whether to *commit*; the **running ruleset**
  decides whether to *reload*. A run that died after committing but before
  reloading is therefore repaired by the next run, instead of being read as
  `changed=0, all good`;
- after reloading it reads the live zone chain back and fails if a dropped leg
  still forwards or an added leg is missing;
- `--check-only` is the same check read-only — the role runs it again after the
  converge, so a green play means the **applied** zone matches the N3 policy.

pbr itself is owned the same way, by section rather than by option: the policy
task deletes every `policy`/`include` section that is not this role's
(conwrt#1212, `nr7101_failover_prune_foreign_pbr`), because pbr compiles every
section it finds and a converge that compares only its own scalars cannot see a
policy someone left behind.

Turning the guard off is an explicit operator decision and requires the N3
metering work first. This is a fail-closed default, not a preference.

### The routing half: an empty table is not a closed door

The zone is not the only way LAN traffic reaches the paid leg. `ip rule ...
lookup pbr_<leg>` does not match an **empty** table, so the marked packet
continues into `main` — whose default is the metered cellular leg. Measured on
the unit 2026-12-11: `pbr_wwan` had no routes, rule 29999 still pointed there,
`ip route get 1.1.1.1 mark 0x20000` named `wwand0`, and the
`pbr_mark_0x020000` counter held 35,306 packets / 4.5 MB.

When no eligible leg is healthy and the policy leg's table has no default, the
daemon therefore installs `unreachable default` in that table (metric 42760).
The packet is dropped instead of paid for. A table that has a real default is
never touched, and the injected route is removed once a real default appears.
The role asserts after converge that the table carries a decision — real
default or explicit blackhole — and fails on an empty one.

The guard is a role-time property. The daemon has no `metered` concept: if
someone later writes an extra leg into `/etc/config/nr7101_failover`
(`main.leg`), the daemon will probe and select it. That is a privileged
configuration change and is treated as an operator decision — the default
converge removes such a leg and rewrites the zone. The daemon's own guarantees
are the two that matter at runtime: it never touches a leg it was not given, and
it never moves traffic or tears anything down when nothing is healthy.

## A uci prune is not evidence: the LIVE chain is

pbr compiles **every** section in `/etc/config/pbr`, not just the one this role
owns, so the converge deletes every section except the `config` section and its
own policy — whatever the type, and including anonymous ones, which `uci show`
prints as `pbr.@pbrprobe[0]=pbrprobe`. The `@`/`[` form is why a prune written
against `^pbr\.[A-Za-z0-9_]+$` left the measured `pbrprobe` policy behind
(conwrt#1212, conwrt#1214).

Deleting the section is still not the same as retracting the rule. Measured on
192.168.1.1 on 2026-12-15, **after** a converge that pruned correctly and
reported success:

```
uci show pbr                       only `config pbr 'config'`, `config policy 'nr7101_lan'`
nft list chain inet fw4 pbr_prerouting
  iifname "br-lan" ... goto pbr_mark_0x020000 comment "NR7101 LAN failover"
  iifname "br-lan" ... goto pbr_mark_0x030000 comment "pbrprobe"
```

Two mechanisms keep that second rule alive, and a uci assertion cannot see
either:

- `/usr/share/nftables.d/ruleset-post/30-pbr.nft` holds the pbr rules **inlined**
  — not an `include` of `/var/run/pbr.nft`. fw4 re-applies that snapshot on every
  firewall reload, so a uci edit changes nothing until pbr regenerates it.
- With no uplink up pbr refuses to rebuild (`WARNING: Uplink/WAN interface is
  still down, going back to boot mode.`), so `/var/run/pbr.nft` does not exist
  and neither `pbr reload` nor `firewall reload` alone retracts the stale rule.

So the role treats the **generated snapshot as the authority** while pbr is in
boot mode, and the **live chain as the evidence**. `nr7101-pbr-ruleset --check`
runs unconditionally after the pbr reload, reads the live
`pbr_prerouting` chain, extracts every `comment "<name>"`, and fails the converge
when a name other than this role's policy is present — naming the offending
comments and pointing at the snapshot. A chain that cannot be read fails closed
with the nft exit status; "no output" is never "no foreign rules". The
both-directions gate runs the same check before it moves any traffic.

`nr7101_failover_flush_stale_ruleset=true` (default **false**) retracts instead of
failing: it backs the snapshot up to
`/etc/nr7101-failover/nft-snapshot-<epoch>.bak`, removes **only** lines whose
`comment "<name>"` is a foreign one (every other line byte-identical — `awk`, not
a pattern-based `sed`, because a rule line carries braces, quotes and the mark),
reloads fw4, waits, re-reads the chain, and prints
`stale-rules:retracted(<names>)` plus `snapshot-backup:<path>`. It fails if a
foreign comment survives, and it refuses with `stale-rules:no-snapshot` when
there is no snapshot — a blind delete leaves the pbr chains absent entirely
(measured), which is not a retraction. This edits a **generated** file: it
retracts a rule pbr no longer wants, it is not a way to author policy. The next
pbr rebuild overwrites it.

## Verification

### The pin is keyed on the bench seat, not the address (conwrt#1466)

The unit's SSH host key lives in `~/.ssh/known_hosts_nr7101`, keyed on the seat
name in `nr7101_failover_hostkey_alias` (`nr7101-bench` by default) and passed
as `-o HostKeyAlias` on every ssh and every `scp -O` the role makes. A different
device at the bench address therefore cannot satisfy or invalidate the pin; it
fails as "not the unit for this seat". The alias must be a seat, never a serial
or a MAC (unit identifiers are operator-private), and the role asserts its
shape.

Before any of that, `make failover-hostkey HOST=<address>` reports what the
address serves against what is pinned for the seat — key type and SHA256
fingerprint of both, read without authenticating — and exits 0 match,
1 mismatch, 2 unpinned. A mismatch says which device is wrong and refuses the
tempting fix; neither clearing the pin nor switching host-key checking off is in
this role, and nothing auto-repins. An existing bench whose pin was keyed on the
old address needs one deliberate re-pin, documented in
`docs/nr7101/FAILOVER-PBR.md`.

**The pin is never made by a connection (conwrt#1483).** The role's first task
asks that probe question on the controller, so no connection to the unit exists
when the verdict is printed, and every ssh/scp option set now says
`StrictHostKeyChecking=yes` instead of `accept-new` — a read can no longer write
whatever answered into the pin file. An unpinned seat refuses the run (naming
the alias, address, pin file and served fingerprint) unless the operator passes
`-e nr7101_failover_accept_new_seat=true`; the pin then comes from
`make failover-adopt HOST=<address>`, which reads `/tmp/sysinfo/board_name`
through a temporary known_hosts and appends to the real file only if the board
is `zyxel,nr7101`.

The first line a run prints names the box it is on
(`unit-identity: board=zyxel,nr7101 model=... address=...`), read from the node
before any write (conwrt#1480). `HOST=` is an address; on 2026-12-28 the
tutorial's address answered as a TollGate portal while the bench had no unit, so
a green run that cannot name its seat is a run about an unknown device.

The role asserts, from the node:

- a pbr chain exists in the **live** nft ruleset (a committed uci file is not a
  running policy);
- the live `pbr_prerouting` chain carries **no policy comment other than this
  role's** — read from the node with `nr7101-pbr-ruleset --check`, which fails
  closed when the chain cannot be read. The generated snapshot at
  `/usr/share/nftables.d/ruleset-post/30-pbr.nft` is the authority here; see the
  section above (conwrt#1214);
- the daemon process is running;
- the **applied** `wan` zone carries the eligible legs and not the metered ones,
  read back from the live `srcnat_wan`/`forward_wan` chain in its structured
  (`nft -j`) form, not from uci. This is a **fail-closed proxy, not a proof of
  forwarding isolation**: only that one chain is inspected, so a leg matched in
  another chain (`dstnat`, `pbr_*`, another zone's srcnat) is invisible, and a
  ruleset this parser cannot read with certainty (negated ifname match, named
  set, no `nft -j` support, missing chain) makes the guard FAIL rather than
  guess. `--check-only` issues no mutating uci verb and no reload;
- `nr7101-failover --status` reports the leg it selected.

`--status` prints `selected=` from the **policy** and `state=` from
`/var/run/nr7101-failover.state`, which the daemon writes only when it ticks.
They can disagree — a converge rewrites the policy without ticking the daemon —
so a disagreeing record is printed as `state=stale(active=<file>, live=<policy>)`
with `mode=stale`, never as the active leg (conwrt#1211). The converge also
deletes the state file whenever it moves the policy's interface, so the next
tick is authoritative instead of a stale record sitting next to a fresh one.

**What a green read-back does NOT establish.** Removing a leg from
`srcnat_<zone>`/`forward_<zone>` unconfigures new flows; it does not terminate
existing ones. `fw4 reload` does not flush conntrack, and established conntrack
and software/hardware flow-offload entries keep carrying that leg's traffic.
This role never flushes conntrack or touches offload — doing so would cut live
management sessions, which is a worse failure on a single-path unit. So a green
converge means "the configured membership is correct"; it does not mean "the
metered leg is not carrying bytes right now". Closing that needs a packet-level
check (conntrack inspection / counter delta) run by an operator with a
management path that survives it.

`nr7101_failover_verify=true` adds the both-directions gate: it takes the
trusted leg down, requires the selection to move to the other leg, restores it,
and requires the selection to move back — with the marked route **and** the
kernel's egress for the probe target both naming the leg under test. It refuses
to run with fewer than two legs that can prove a path of their own. That bar
accepts a healthy point-to-point leg (whose `reach` is undefined) and still
refuses to count a probe that left by another door; one steerable leg proves
nothing about failover.

**Structural limit on this unit:** because the cellular leg is p2p, its `reach`
is undefined and the gate's internet half can only be closed in one direction
until the paid line has a data plan again. Since conwrt#1232 the gate stops
guessing which half it closed: while the fallback is selected it pings through
that leg's **own l3_device**, and that measured answer — not the daemon's
`healthy=yes` — decides the mode. `mode=full` means internet answered on the
fallback *and* again on the restored leg; `mode=degraded` means the selection,
the live policy and the forward counter moved and nothing more, and the run says
`internet-moved-both-ways=no`. Both end in one line a report can quote:

```
failover-evidence: mode=degraded internet-moved-both-ways=no trusted=<leg> fallback=<leg> fallback-probe=...
```

A unit where `net=0` — no leg carries internet at all — is refused before the
`ifdown`: faulting there moves a selection between two dead ends and cannot
prove the restore direction either.

## Never `wifi`

The role never calls bare `wifi` / `wifi up`. That is
`network.wireless down + reload + up` and destroys **every** vif — the measured
damage in conwrt#1061. The optional radio recovery is device-scoped:

```
ubus call network.wireless down '{"device":"radio0"}'
ubus call network.wireless up   '{"device":"radio0"}'
```

The API takes `{"device": "<radio>"}`; `{"radio0": {}}` returns
`Invalid argument` (measured).

## The PSK

Never a repo value. The role preserves `wireless.<sta>.key` from the unit. If it
is absent, supply it from a **vaulted var file** — `--extra-vars
@nr7101-failover-vault.yml` — never `-e nr7101_failover_sta_psk=...` on the
command line: `-e` keeps the value in the **controller's argv for the whole
play**, and `no_log` only hides task output, not command lines (conwrt#1324).
On the unit the key now travels a `0600` file over `scp -O` and reaches uci
through batch stdin — it never appears in any process command line on either
side. `ubus call network.wireless status` echoes the key in plaintext — do
not paste its output into a PR, an issue, or a chat message.

A key belongs to a SSID, not to a vif. If the role is about to change
`wireless.<sta>.ssid` or `.encryption` while the unit already has a key and no
`nr7101_failover_sta_psk` was supplied, it **fails closed** with
`sta-key-ambiguous` (naming the current and target SSIDs, never a key value)
and writes nothing. Supply the PSK, or opt in with
`nr7101_failover_keep_sta_key=true` when keeping the old key is truly intended
(conwrt#1221).

The decision itself is made under `no_log`, but the refusal is **reported** by a
separate visible task that prints the sanitized reason and the two SSIDs
(`STA vif guard refused to converge (rc=1): sta-key-ambiguous current-ssid=...
target-ssid=...`). Failing from inside the `no_log` task would censor the result
and leave the converge saying only "the output has been hidden" — a gate the
operator has to reverse-engineer from the role source (conwrt#1231). The key
value is never in that message; supply it at run time, never in a file.

## Install on a unit with no WAN

`apk add pbr` fails with `unexpected end of file` when there is no uplink —
exactly the state of a box whose failover stack is not installed yet. Stage the
five packages and point `nr7101_failover_pkg_dir` at them; the role verifies
sha256 pins before installing and uses `--allow-untrusted` only because the
hashes are pinned.

## Rollback

```
/etc/init.d/nr7101-failover disable
/etc/init.d/nr7101-failover stop
uci -q delete nr7101_failover.main; uci commit nr7101_failover
uci -q delete pbr.nr7101_lan; uci commit pbr
/etc/init.d/pbr reload
```

Removing the daemon leaves plain metric-based routing: the STA (metric 20) wins
while it is up, cellular (metric 30) is used when it is not.
