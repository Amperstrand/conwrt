# NR7101 uplink failover — pbr + a health check that is not fooled by link state

Status: implemented as `ansible/roles/nr7101_failover` ·
Decision context: [ADR 0014](../adr/ADR-0014-wwand-cellular-layer.md) ·
Roadmap: [N1b](../roadmap/nr7101-cellular-roadmap.md)

## The problem

The unit has two uplinks and no failover. Worse, the preferred one lies:

```
wwand0   CONNECTED  100.100.223.126/32   default metric 30
         ping -I wwand0 1.1.1.1 -> 100% loss
         (1006.9 MB of a 1000 MB / 7-day plan; bundleActive: false)
phy0-sta0  STA to StarGate, 10.2.229.61/16, default metric 20
         the only leg that carried internet on 2026-12-09
```

`wwand0` is admin-up, holds an address, answers its gateway, and carries
nothing. Any failover that keys off link state picks it and blackholes the unit.
That is the failure this role exists to prevent.

## Why pbr

mwan3 resolves **19.7 MiB in 189 packages** against **~4.3 MB free** overlay on
this unit. pbr is 34 KB (≈1.6 MB with deps) and is nft-native. mwan3 is out of
scope for disk reasons, not preference.

## What pbr does not do

pbr 1.2.2 is a **policy router**. It has no probe and no failover: a policy
names one interface, and the rules are rebuilt on netifd events. A leg that is
up-but-dead stays selected forever.

The role therefore ships `/usr/bin/nr7101-failover`:

- probes **through** each declared leg (`ping -I <device>`), because a probe
  that does not leave by the leg under test proves nothing;
- requires netifd `up` for any selection, and a successful through-leg probe;
- rewrites `pbr.<policy>.interface` **and** `pbr.config.uplink_interface` only
  when the winner changes, then reloads pbr;
- when no eligible leg is healthy, leaves the selection alone and logs it — with
  one gated exception, the LINK rung below. It does not move traffic onto a leg
  that is merely unhealthy to make the service look green.

## Three levels, and the last one is gated

| level | means | evidence |
|---|---|---|
| `net` | packets leave by the leg and the probe target answers | `ping -I <dev>` + `egress=own` |
| `reach` | packets leave by the leg and its own first hop answers | `ping -I <dev> <nexthop>` |
| `link` | netifd says up, the device exists, the kernel would egress out of it | `up=yes egress=own` |

`link` is not internet and is never reported as such. It exists because the
alternative when the policy leg is GONE is worse: netifd empties that leg's
table and the mark falls through to `main`, which on this unit is the metered
line. It is therefore selected **only when the leg the policy already names is
not up**. A leg that is up but not carrying is *not* a reason to move: with a
one-packet probe, that would flap the whole LAN onto a dead line on a single
lost packet.

Measured on the unit 2026-12-14: `ifdown wwan` leaves `wwan0` as the only leg
that is up (no first hop, no entitlement), so a selector whose last rung was
`reach` could not move at all — the policy stayed on an interface netifd had
already removed, and the both-directions gate could never go green. That is the
"gate that cannot go red" shape AGENTS.md forbids, so the rung was added and
pinned by tests.

## Reach is undefined on a point-to-point leg

The two probe levels are not interchangeable, and one of them does not always
exist. `wwand0` (and the ECM `usb0` before it) is a **point-to-point** bearer:
it installs a scope-link default with no `via`, and netifd reports

```
default dev wwand0 proto static scope link metric 30
ubus network.interface.wwan0 -> route[0].nexthop = 0.0.0.0
```

There is no first hop to ask, so **reach is undefined** for that leg. The daemon
treats an empty or unspecified (`0.0.0.0` / `::`) nexthop as "no gateway" and
never probes it — pinging the unspecified address is not a reach test. The leg
can still be selected at the **net** level, and `--status` says why when the
selected leg is in this state:

```
leg=wwan0 device=wwand0 up=yes reach=no healthy=yes
note=reach-undefined-p2p (wwan0: selected leg is up with no first hop)
```

A `mode=reach` selection is therefore only ever recorded when a real first hop
answered. Do not "fix" `reach=no` on a p2p leg by inventing a gateway: the leg
is either carrying packets (net) or it is not.

### The state file is memory, not truth (conwrt#1211)

`--status` prints two things that look alike and are not: `selected=`, read
**live** from the policy, and `state=`, read from
`/var/run/nr7101-failover.state`, which this daemon writes only when it ticks.
A converge rewrites the policy without ticking the daemon, so the file can name
a leg the policy no longer has. Measured on 192.168.1.1 on 2026-12-15:

```
/var/run/nr7101-failover.state   active=wwan0   mode=link
uci get pbr.nr7101_lan.interface wwan
```

One screen, two different active legs, and a `mode` describing a leg that had
been dropped from the policy. The metered leg had been removed by a converge;
nothing was wrong with the selection, only with the record of it.

Two changes, so the record cannot contradict the node:

- `--status` compares the file's `active` against the live policy value and,
  when they differ, prints
  `state=stale(active=<file>, live=<policy>)` and `mode=stale` — never the file's
  leg as if it were the active one, and never its mode as if it described the
  node. A file that agrees is printed unchanged, so the marker means something;
- the converge deletes the state file when it moves the policy's interface
  (`state-cleared` in the task output).

### The no-selection branch reconciles the record too (conwrt#1218)

The two changes above cover a converge. They did not cover the state this unit
has actually been in — no eligible leg at all, for days. `tick()`'s
no-selection branch returned 1 **without touching the file**, so the record kept
its `active=` and its `mode=` for as long as the outage lasted. Measured on
192.168.1.1 on 2026-12-16, over a 26 h window with no eligible leg:

```
/var/run/nr7101-failover.state   active=wwan0   mode=link
uci get pbr.nr7101_lan.interface wwan
~6,200 consecutive no-selection ticks, every one of them returning 1
```

Every `--status` read in that window printed `state=stale(active=wwan0,
live=wwan)` and `mode=stale`. That is indistinguishable from the intended
one-tick transient the stale marker was meant to describe, and it names a leg
the policy does not have.

So the no-selection branch writes the record as well, through the same
`state_record` helper `apply()` uses (one writer for the file):

- `active` = the leg the live policy names, `mode=unknown` — no selection level
  is being asserted on this tick, so a leg that has just stopped carrying must
  not keep claiming `mode=net`, and the file must not keep naming a leg the
  policy dropped;
- with no policy interface at all, the file is **removed** rather than written
  with an empty `active=` line, which would have `--status` print an empty
  active leg.

The stale marker is therefore a transient window in both branches: a converge
clears the file, and the next tick — selecting or not — makes the record agree
with the policy. The file is rewritten only when its content would change, so a
converged unit still does not rewrite it every 15 s.

## The policy

```
config pbr 'config'
    option enabled '1'
    option strict_enforcement '1'
    option resolver_set 'none'
    option uplink_interface 'wwan'

config policy 'nr7101_lan'
    option interface 'wwan'
    option src_addr '@br-lan'
```

`src_addr` is mandatory: pbr refuses a policy that has only an interface
(`errorPolicyNoSrcDest`). `@<device>` matches by ingress device, which is
exactly "traffic arriving from the LAN bridge". `uplink_interface` must name the
same leg, because pbr only accepts a policy interface that it knows as a uplink.

### Owning only your own section is not owning pbr (conwrt#1212)

pbr compiles **every** section in `/etc/config/pbr`, not just the one a role
writes. So a converge that compares `pbr.config` and its own policy — and
nothing else — can report `unchanged` on a unit whose live rules point
somewhere else entirely. Measured on 192.168.1.1 on 2026-12-15, while this
role's policy named the STA leg:

```
pbr.pbrprobe=policy     interface = the METERED cellular leg, src_addr @br-lan
pbr.inc1=include        path /usr/share/nr7101-pbr/wwand-table.sh

# live consequence:
nft ... iifname "br-lan" counter ... goto pbr_mark_0x030000 comment "pbrprobe"
ip rule 29998 ... lookup pbr_wwan0
```

LAN traffic was being steered onto the paid line by configuration the role did
not know existed, and every converge was green.

The policy task therefore enumerates `uci show pbr`, and after writing its own
policy deletes every other section of type `policy` or `include`, then commits —
one commit, one reload. What it deleted is printed as
`pruned-foreign:<section>(<type>)` and the task reports `changed`, because the
live rules those sections built are only removed by the reload behind a changed
result. `nr7101_failover_prune_foreign_pbr: false` is the opt-out for a unit
where something else legitimately writes pbr.

The scope is those two types on purpose. `config` is the role's; pbr's other
tables (`nftset`, and whatever a later pbr adds) are not something this role can
judge, and deleting them would be guessing.


## The N3 guard

The cellular leg is metered. Roadmap N3 makes it a hard gate that a paid uplink
must not be a free tunnel from the LAN, and the unit has already paid for that
lesson: 1000 MB in three days with a LAN client forwarding through it.

`nr7101_failover_allow_metered_lan: false` (default) means the metered leg is

- excluded from the failover leg list (never selected), and
- **removed from the LAN forwarding zone** (no masquerade, no forward).

Turning it on is an explicit operator decision and requires N3's metering work.

## An empty pbr table is a fail-open hole, not a closed door

`ip rule ... lookup pbr_<leg>` only decides the lookup *table*. If that table is
empty, the rule does not match and the packet **continues to the next rule** —
`main`. On this unit `main`'s default is the metered cellular leg, so a policy
pointing at a leg with no route does not drop traffic: it pays the carrier to
blackhole it.

Measured on the unit 2026-12-11, before the guard:

```
ip rule                29999  from all fwmark 0x20000/0xff0000 lookup pbr_wwan
ip route show table pbr_wwan
                       (nothing)
ip route get 1.1.1.1 mark 0x20000
                       1.1.1.1 dev wwand0 src 100.103.235.112
nft ... pbr_mark_0x020000   counter packets 35306 bytes 4524465
```

The STA leg was down, its table had never been rebuilt, and 35,306 LAN packets
were marked for it and then egressed the metered line.

The daemon therefore fails this lookup **closed**. It installs

```
ip route replace unreachable default table pbr_<leg> metric 42760
```

as a **permanent backstop**, not an outage patch. A higher-metric unreachable
default sits *under* a real default: routes to the same prefix with different
metrics coexist and the lowest metric wins, so a working line keeps carrying
while the backstop waits. Installing it only when nothing is healthy leaves a
window — measured on the unit 2026-12-14, `ifdown wwan` emptied `pbr_wwan` at
t=2 s while the daemon's next tick was at t=8 s, and for those six seconds
`ip route get 1.1.1.1 mark 0x20000` named `wwand0` and a LAN client's ping was
answered through the metered line. netifd removes the real default on a
leg-down event and does not tell the daemon, so no tick can be early enough:
the backstop has to already be there.

The role asserts after converge that the policy leg's table carries either a
real default or that explicit blackhole; an empty table fails the run.

## Verification standard

The role's own convergence is not evidence. On the node it asserts:

- a pbr chain exists in the **live** nft ruleset (`pbr_prerouting` /
  `pbr_mark`), not just a committed uci file;
- the live `pbr_prerouting` chain carries **no policy comment other than the
  role's own**. `nr7101-pbr-ruleset --check` reads the chain from the node,
  extracts every `comment "<name>"`, and fails when a foreign one is present —
  naming it and stating that the generated snapshot
  `/usr/share/nftables.d/ruleset-post/30-pbr.nft` is authoritative while pbr is
  in boot mode. An unreadable chain fails closed with the nft exit status;
- the daemon is in the process table;
- `nr7101-failover --status` reports leg health and the selected leg.

### The measurement, executed on a real kernel (no unit)

Everything above is read off a unit, and the unit is not always on the bench —
nor does it always have two healthy legs. Since #1232 that is no longer a
reason to skip the both-directions gate: it runs anyway, probes the fallback
while it is selected, and prints the mode it proved (`full` when internet moved
both ways, `degraded` when only the selection, the policy and the fallback
forward counter moved). A one-leg bench therefore produces a quoted evidence
line, not a green run that measured nothing. The two objects the evidence rests
on had nevertheless never been *run* anywhere: the `oifname <dev> counter`
rules in `legfwd` were asserted to exist in a listing, and the mark-to-table
policy was asserted to have been written in uci. A rule in a listing is not a
rule that counts.

`tests/test_nr7101_failover_dataplane.py` executes them against a real kernel in
throwaway network namespaces: a client namespace, a router namespace carrying
the role's exact table/chain/comment names, and two leg namespaces that **both**
hold the sink address on `lo`. Whichever leg the policy marks, a real UDP socket
in that leg receives the packet, so "the traffic moved" is a receipt count in one
namespace and a zero in the other — not a route lookup.

Five tests, each with its own positive control:

- the forward counter attributes the packets to the leg that carried them, and
  the other leg's counter does not move;
- a policy rewrite moves traffic A → B → A, with receipts required each time
  (this is the assertion that can go red in both directions);
- an empty policy table falls through to `main` and leaks — the kernel behaviour
  behind the backstop above, asserted rather than assumed, so a future rework
  cannot treat an empty table as a blackhole;
- the `unreachable default` backstop stops that leak even with a `main` default
  present;
- `add chain ... fwd` is refused by the kernel and `legfwd` is accepted, which
  pins the defect that killed the first live converge (nft 1.1.6: *unexpected
  fwd*).

The suite can fail. Two mutations were applied and measured: making the policy
rewrite a no-op failed three tests, and pointing the second leg's rule at the
empty table failed the both-directions test. A green run therefore means the
mark reached the dataplane.

What it does not prove: that either leg has internet. That is still the node's
question, and `tasks/verify.yml` is still what answers it.

```
make failover-dataplane                              # seconds, needs sudo -n
```

#### The suite copied the role's rule names, so it could prove the wrong ruleset (conwrt#1254)

The namespace suite builds the ruleset **by hand** — its own comment says "the
role's ruleset, verbatim" — with `TABLE = "inet nr7101_failover"`,
`CHAIN = "legfwd"` and a literal `comment "nr7101-leg-<name>"` f-string. Nothing
linked those literals to `tasks/main.yml`, which writes the same three names
into a template.

That is a silent-drift hole of exactly the shape this lane has already paid for
twice (conwrt#1082 — a policy whose table had no default; conwrt#1214 — a live
rule the uci no longer contained): the only place the counter and the mark
policy are *executed* could keep passing while measuring a ruleset the role no
longer ships. A gate that reads a counter the role does not write always reads
zero and never fails.

`test_the_executed_dataplane_suite_measures_the_ruleset_the_role_ships` pins the
coupling. It extracts the table and chain from the role's
`nft add chain inet <table> <chain>` line and the counter comment prefix from
`comment "nr7101-leg-{{ leg.name }}"`, and requires the executed suite's
literals to equal them. Both mutations were run and observed red:

- chain `legfwd` → `legfwd2` in the role: *"the executed suite counts on a
  different chain than the role creates"*;
- comment `nr7101-leg-` → `nr7101-legx-` in the role: *"the role no longer writes
  an nr7101-leg-<name> comment"*.

Still true and unchanged: this proves the **dataplane**, not the internet. The
internet half is the node's question, and the node needs two steerable legs to
answer it (conwrt#1232).

#### The selector and the dataplane were never in the same test (conwrt#1232, #1297)

The dataplane suite writes the mark itself. The daemon suite
(`tests/test_nr7101_failover_daemon.py`) stubs `ip`, `nft` and `ping`. So the
sentence this lane actually needs — *the daemon noticed the leg died and a
client's packets still arrived* — crossed a seam nothing exercised: a selection
that is announced but never reaches nft reads as healthy in both suites.

`tests/test_nr7101_failover_netns_e2e.py` runs the **shipped daemon** (unmodified
`--once`) inside the router namespace of a three-namespace topology, with only
the OpenWrt surface stubbed (`uci`, `ubus`, `jsonfilter`, `logger`,
`/etc/init.d/pbr`). `ip`, `nft`, `ping` and `sh` are the real binaries, so the
probe is a real probe and the counter is a real counter. The stub pbr init is the
seam under test: it reads the selection the daemon just committed to the stub uci
db and rewrites the real mark rule in the prerouting chain, exactly as pbr
rebuilds its `goto pbr_mark_*`.

Three assertions per phase — the decision (uci write + state file), the kernel
(mark read back out of nft), and the packets (per-leg counter plus a receipt
count from a socket in the world namespace):

- **forward** — the primary carries, the secondary's counter stays at zero, the
  world receives;
- **failover** — the primary veth is downed for real, `ping -I <primary>` is
  proven to fail, one tick runs, and traffic moves to the secondary while the
  world keeps receiving;
- **failback** — the primary is restored, one tick runs, traffic moves back, and
  the world still receives;
- **negative control** — the same outage with `NRF_PBR_INIT` pointed at a pbr init
  that applies nothing: the daemon still decides, the mark never moves, and the
  world's receipt count must **not** advance. Without it the gate is decoration.

Measured, both mutations run and observed red:

- give the positive fixture the no-op init → *"the daemon's selection never
  reached the kernel: the mark is 0x010000, expected 0x020000"*;
- give the frozen control the working init → *"the frozen pbr init changed the
  mark anyway; it is not a control: 0x020000"*.

Two harness defects were paid for while getting it green, both worth knowing:
`ip route add ... via <peer>` on a **down** device fails with *"Nexthop has
invalid gateway"*, so links must be up before any `via` route is installed; and
the effective `rp_filter` is `max(all, <iface>)`, so clearing `all` and `default`
alone still drops the secondary leg's ingress (measured: `conf/Ab/rp_filter` =
1) — every interface's own knob has to be cleared.

What it still does not prove: that either leg has internet, or the timing of a
real bearer loss. Those remain the node's, and this suite is what makes the
node's run the *last* missing evidence instead of the only one.

```
make failover-netns-e2e                             # ~5s, needs sudo -n
```

#### Counting the first datagram of a cold topology (conwrt#1443)

A gate that goes red on setup noise is worse than one that cannot go red: it
trains the operator to re-run until green, and a real regression then hides in
the re-run. This one did exactly that, about 1 run in 5, and always on a
*forward* phase — never on the failover it exists to measure:

```
E   AssertionError: the control's own forward phase did not deliver; it would prove nothing
E   assert 3 == (0 + 4)
```

Where the datagram went: the router's per-leg counter had counted all four
(`ctr_delta A=4 B=0`), the world received three. `ip neigh` at the miss showed
the return-path entry in `DELAY` on one side and freshly `REACHABLE` on the
other — the neighbour was being resolved while the first datagram was in
flight. Rounds 1+ were perfect, so the loss is *after* the thing the gate
measures and only on the first burst of a cold topology.

The fix is prime-then-count: `start_sink()` sends until one datagram is seen to
arrive and records that receipt as `primed`; every phase still demands all of
its own datagrams, and the run's total is asserted as
`received() - primed == 3 * BURST` instead of against a literal (which was only
ever true on a cold path, i.e. only while the flake was possible). A
`pytest.raises`-free pin lives in `tests/test_nr7101_netns_gate_harness.py`: it
reads the gate's source, requires the primer and the primed baseline, and
mutates the source in memory to prove both pins can go red.

Residual, kept rather than papered over: this class will bite any future
namespace fixture that counts its first packet. A shared prime-then-count
helper is the right shape when a second caller appears; there is one today.

### A uci prune does not retract a live rule (conwrt#1214)

pbr compiles every section it finds, so the converge deletes every section in
`/etc/config/pbr` except the `config` section and its own policy — including
anonymous ones (`pbr.@pbrprobe[0]=pbrprobe`), and including section types this
role does not model. That closes the configuration half of #1212.

It does **not** close the live half. Measured on the unit 2026-12-15, after a
converge whose `uci show pbr` held only the role's config and policy:

```
nft list chain inet fw4 pbr_prerouting
  iifname "br-lan" ... goto pbr_mark_0x020000 comment "NR7101 LAN failover"
  iifname "br-lan" ... goto pbr_mark_0x030000 comment "pbrprobe"
```

- `/usr/share/nftables.d/ruleset-post/30-pbr.nft` holds the pbr rules inlined,
  not an include of `/var/run/pbr.nft`, and fw4 re-applies it on every reload;
- with no uplink up pbr prints `WARNING: Uplink/WAN interface is still down,
  going back to boot mode.` and does not rebuild, so `/var/run/pbr.nft` does not
  exist.

Therefore: the **snapshot is authoritative** while pbr is in boot mode, and the
**chain is the evidence**. A uci assertion proves nothing about either.

`nr7101_failover_flush_stale_ruleset=true` (default **false**) retracts: back the
snapshot up to `/etc/nr7101-failover/nft-snapshot-<epoch>.bak`, delete only the
lines whose `comment "<name>"` is foreign (awk, every other line byte-identical),
`/etc/init.d/firewall reload`, wait, re-read the chain, print
`stale-rules:retracted(<names>)` and `snapshot-backup:<path>`, and fail if a
foreign comment survives. With no snapshot it prints `stale-rules:no-snapshot`
and fails — a blind `rm` of the snapshot leaves the pbr chains absent entirely
(measured), which is a worse state than a stale rule.

`nr7101_failover_verify=true` adds the both-directions gate:

1. take the trusted leg down (`ifdown`), require the selection to move, and wait
   until the daemon has **finished** that move — `selected=<fallback>` *and* a
   recorded `mode=` in `net`/`reach`/`link`. `selected=` is read live from uci
   while `apply()` commits uci *before* `pbr reload` and `state_record`, so a
   wait that stops at `selected=` hands the next assertion a `mode=stale` record
   (conwrt#1229). A timeout fails with the last observed `selected=` + `mode=`;
2. require the move to be recorded at a real level (`net` / `reach` / `link`);
3. require the fallback device's per-leg forward counter to move by the number
   of packets a real LAN client sent — the policy naming a leg is not packets;
4. restore it (`ifup`), wait for the selection to move back **at `mode=net`**
   (the same race: uci flips first, so `mode=stale` or `mode=link` is not a
   finished restore), and require the restored leg to carry internet again.

It refuses to run with fewer than two **steerable** legs (up, and the kernel
would egress out of them). One leg proves nothing.

A converged run must also be idempotent: a second consecutive converge reports
`changed=0`, and no task compares against a substring that a different branch
also prints (`already-installed` contains `installed`). The playbook sets
`ansible_ssh_use_tty: false` so the unit's pty cannot inject CR into `raw`
stdout — a carriage return broke the both-directions gate on a unit that was
eligible and would have passed `ifdown "wwan\r"`.

### The run says which mode it proved, and what it did not (conwrt#1232)

A green gate is not the same claim on every bench. On this unit the fallback is
the spent cellular line: steerable, forwarding, and dropped at the carrier. The
gate can therefore pass while internet moved in ONE direction only — the
selection, the live policy and the fallback forward counter all move, and
nothing proves the fallback reached the internet. A `PLAY RECAP` reading `ok`
then says more than was measured, which is the substitution this lane exists to
prevent.

Since #1232 the gate probes the fallback itself while it is selected:

```
other=<fallback leg>
dev="$(ubus call network.interface.$other status | jsonfilter -e '@.l3_device')"
ping -c 3 -W 2 -I "$dev" 1.1.1.1
```

The probe is a **measurement, not an assertion** (`failed_when: false`): a dead
fallback is the expected answer on this bench, and the packet-counter proof
still has to run after it. The result decides the mode, and the mode decides the
claim:

- `mode=full` — the fallback answered a packet while it was selected **and** the
  restored leg answers again. Internet moved both ways.
- `mode=degraded` — anything else, whatever the daemon's per-leg health said.
  The run prints `internet-moved-both-ways=no` and a line naming the direction
  that was not proven.

Both end in one machine-readable line a report can quote verbatim:

```
failover-evidence: mode=degraded internet-moved-both-ways=no trusted=wwan fallback=wwan0 fallback-probe=fallback-internet=no
```

The mode is derived from the probe, never from `healthy=yes`: two legs reporting
health is a claim about a leg, not a packet through it. A unit where **no** leg
carries internet (`net=0`) is refused before the `ifdown` — faulting there moves
a selection between two dead ends and then cannot prove the restore direction
either, which is a red for a reason that is not a defect.

### The host-key pin is keyed on the bench seat, not on the address (conwrt#1466)

The role keeps the unit's SSH host key in `~/.ssh/known_hosts_nr7101`, and until
this landed the entry was keyed on the **address**. On 2026-12-27 the bench
address answered for different hardware — a TollGate unit whose portal is on
:2051 — and the converge died on

```
@@@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!
Offending ED25519 key in ~/.ssh/known_hosts_nr7101:1
```

Two things are wrong with that, and only one of them is cosmetic. The message
reads as an attack on a device we own, when the likely cause is address reuse;
and it silently invalidated a node-side run, because the box that answered was
not the unit. `StrictHostKeyChecking=accept-new` is right to refuse there — the
entry exists and differs — so the answer is not to soften the check. The two
tempting resolutions, clearing the entry and switching host-key checking off,
both turn an unanswered security question into a silent yes, and neither is in
this repo. `ip neigh` cannot name the occupant either: the address is routed,
not L2-adjacent, so the MAC discriminator used elsewhere is unavailable here.

So the pin is keyed on the **device's seat**, not the address. Every ssh and
scp the role makes to the unit passes `-o HostKeyAlias=<seat>`:

- `nr7101_failover_hostkey_alias` (default `nr7101-bench`) is the seat name. It
  is in the role's defaults and in the inventory's `ansible_ssh_common_args`,
  and the two must agree: the play and the role's `scp -O` must look at the
  same pin.
- Both `opts=` sets in `tasks/main.yml` — the binary push and the STA-key
  transfer — carry it. scp keys on the address unless it is handed the alias,
  so a forwarded ssh alone would not be enough.
- The name is a seat, never a serial or a MAC. Unit identifiers are
  operator-private (see the note at the top of `ansible/inventory/nr7101.yml`),
  and an alias built from one would both leak it and re-create this defect
  under a new name. The role asserts the shape: lowercase letters, digits and
  hyphens.
- A different device at the bench address can now neither satisfy the pin nor
  invalidate it. It simply fails as "not the unit for this seat".

**The one-time re-key an existing bench needs.** A bench pinned before this
change has its entry keyed on the old address, so the new alias-keyed lookup
finds nothing and the first converge reports `unpinned`. That is the correct and
intended answer — trust-on-first-use has not happened for the seat yet — and it
is resolved once, deliberately, by the operator. The role never clears,
re-pins or auto-trusts a key. Confirm out of band which box is meant (label,
serial console, or the image you just flashed), then:

```
ssh -o HostKeyAlias=nr7101-bench \
    -o UserKnownHostsFile=~/.ssh/known_hosts_nr7101 root@<the unit address>
```

and check the fingerprint it offers against the one you confirmed. The old
address-keyed line can stay in the file -- no connection is checked against it
-- but the probe reads it for one purpose: to say so. Measured on 2026-12-27,
immediately after this change landed, this host's file still held two hashed
address-keyed entries and no seat entry, so the verdict was `unpinned` while the
file was 284 bytes and looked populated. Read together, those two facts invite
one wrong step -- copy the old key onto the seat -- and the address it was
written for now answers for different hardware. So on a seat with no pin the
verdict names the legacy entry and its fingerprint and states that it is not the
seat's pin. Deleting it by hand is a decision, not a step.

**One glance, not a warning to interpret.** `make failover-hostkey` prints the
key type and the SHA256 fingerprint of BOTH sides before anything authenticates:
what the address actually serves (read with `ssh-keyscan`, so no login is
attempted) and what is pinned for the seat (`ssh-keygen -F`). One
machine-readable line, then a plain-English verdict:

```
hostkey-probe: alias=nr7101-bench address=192.0.2.10 served=ssh-ed25519 SHA256:AAA... pinned=ssh-ed25519 SHA256:BBB... verdict=mismatch
```

Three verdicts with three exit codes. `match` (0) — the address serves the
pinned key. `mismatch` (1) — the device answering the address is not the one
pinned for the seat, most likely address reuse by different hardware; the text
names both fingerprints and says not to clear the pin. `unpinned` (2) — nothing
is pinned for the seat yet, and the text states the exact one-time command
above; if the file still carries an address-keyed entry for this address, the
note names it and its fingerprint and says not to promote it to the seat. A fourth code, 3, means nothing was served (off, rebooting, not listening
on :22) and nothing was compared, which is not a verdict about the pin. The
probe only reads: a mismatch leaves the known_hosts file byte-identical, and a
test pins that.

The role's board-identity refusal now names what it compared and what it found
(`board-identity-mismatch: board_name=/tmp/sysinfo/board_name found=...
expected=zyxel,nr7101`), so a foreign unit at the bench address reads as
"wrong board" rather than as a red task with no explanation.

### The first connection no longer makes the pin (conwrt#1483)

Keying the pin on the seat closed the "different box at the same address"
case only once a pin existed. It did not close the first contact: every ssh and
scp the role made carried `-o StrictHostKeyChecking=accept-new`, so a run
against an **unpinned** seat wrote whatever answered into the pin file — before
the board-identity gate had read anything at all.

Measured 2026-12-29. The bench host had no unit; `192.168.1.1` was the house
route to a **TollGate** box (`http://192.168.1.1/` returns
`<title>TollGate Portal</title>`). An ssh with exactly the role's options and
the default alias wrote its key:

```
Warning: Permanently added 'nr7101-bench' (ED25519) to the list of known hosts.
root@192.168.1.1: Permission denied (publickey,password).
```

The stranger was now the bench seat's pin. The next run against the real unit
would have failed as REMOTE HOST IDENTIFICATION CHANGED — the
impersonation-shaped refusal #1466/#1469 exist to render legible, caused by our
own tool.

**The rule now: nothing writes a pin before the unit has proved what it is, and
nothing writes a pin at all unless the operator asked.**

- The role's first task is a read-only `hostkey-probe.sh` run **on the
  controller** (`delegate_to: localhost`), so ansible has not opened a
  connection to the unit when the verdict is printed. A unit task cannot
  happen before the seat question is answered.
- `StrictHostKeyChecking=accept-new` is gone from the role's ssh/scp options,
  from `FAILOVER_SSH_OPTS` in the Makefile and from the inventory. Read paths
 require a pin; they no longer create one.
- An unpinned seat refuses the run, naming the alias, the address, the pin file
  and the fingerprint the probe measured. Adopting it is a value the operator
  passes, never a default:
  `-e nr7101_failover_accept_new_seat=true` (or `make failover-adopt
  HOST=<address>`, which is the same script).
- Adoption is gated on the `unpinned` verdict only. A **mismatch** is refused
  whatever the flag says: a changed pin is an operator decision, not an
  adoption.
- `tools/nr7101/seat-adopt.sh` is the only code in this repo that writes a pin.
  It writes the served key to a **temporary** known_hosts, logs in through that
  with `StrictHostKeyChecking=yes` to read `/tmp/sysinfo/board_name`, and
  appends to the real file only when the board is `zyxel,nr7101`. A box that is
  not the unit leaves the pin file **byte-identical** — pinned by a test, in
  both the "file exists" and "file does not exist" cases.

```
seat-adopt: alias=nr7101-bench address=192.0.2.10 served=ssh-ed25519 SHA256:AAA... board=zyxel,nr7101 verdict=pinned
seat-adopt: alias=nr7101-bench address=192.0.2.10 served=ssh-ed25519 SHA256:AAA... board=tollgate,tollgate-v1 verdict=wrong-unit
```

A box that answers but whose identity read fails (no login) is `verdict=unproven`,
exit 5, and also writes nothing: "could not prove which box it is" is not
"proved it is another".


## Defects this work pinned

| Defect | Evidence | Pinned by |
|---|---|---|
| pbr has no failover | 1.2.2 policy has `interface` only; no probe code | `test_role_ships_a_health_checking_daemon` |
| pbr rejects a policy with only an interface | `errorPolicyNoSrcDest` in the service | `test_policy_has_a_selector` |
| `apk add` fails with no WAN | `unexpected end of file`, five failed downloads | `test_offline_bundle_is_hash_pinned_before_install` |
| `apk add` aborts on a broken world | `/etc/apk/world` names `tollgate-wrt`, not in any feed | `test_apk_install_survives_the_broken_world` |
| bare `wifi` destroys every vif | conwrt#1061; no interface at all | `test_role_never_calls_bare_wifi` |
| `{"radio0": {}}` is an invalid ubus message | `Invalid argument`; API wants `{"device": "radio0"}` | `test_radio_recovery_uses_the_device_scoped_message` |
| metered leg was in the LAN forwarding zone | live `firewall.@zone[1].network` listed `wwan0` | `test_metered_leg_is_removed_from_the_forwarding_zone` |
| p2p leg probed at `0.0.0.0` as if it were a gateway | live `default dev wwand0 ... scope link`; netifd nexthop `0.0.0.0` | `test_p2p_leg_with_no_first_hop_is_never_probed_at_0_0_0_0` |
| dynamic `include_role` made `--syntax-check` vacuous | `make failover-check` green, first converge died on an unparseable `raw` block | `test_role_task_arguments_actually_parse` |
| `uci set` on a never-converged unit: `Entry not found` | uci does not create `/etc/config/<name>` | `test_playbook_declares_the_role_statically_so_syntax_check_parses_it` |
| an empty `pbr_<leg>` table fell through to `main` and leaked to the metered leg | `ip route get 1.1.1.1 mark 0x20000` -> `wwand0`; 35,306 marked packets; table empty | `test_empty_policy_table_is_failed_closed_instead_of_leaking_to_main` |
| the fail-closed backstop arrived 6 s after the route it guards disappeared | `ifdown wwan`: table emptied at t=2 s, tick at t=8 s, LAN ping answered via `wwand0` | `test_the_backstop_is_installed_while_the_leg_is_still_healthy` |
| the both-directions gate could not go green when the fallback had no entitlement | `wwand0` up, no first hop, `1.1.1.1` dropped at the carrier | `test_daemon_has_a_link_rung_and_gates_it_on_a_dead_policy_leg` |
| a second converge on an already-converged unit rewrote and reloaded pbr | `want` carried the policy NAME where `uci get` returns the TYPE `policy`; measured `changed=3` on the unit 2026-12-15 | `test_pbr_policy_comparison_uses_the_section_TYPE_not_its_name` |
| `already-installed` matched the substring test for a fresh install | every converge reported changed and re-ran the pbr reload | `test_pbr_install_is_not_changed_by_its_already_installed_branch` |
| the unit's pty turned `raw` stdout into CRLF | `^own_path=2$` did not match `own_path=2\r\n`; a registered `wwan\r` would reach `ifdown` | `test_raw_output_from_the_unit_is_not_run_through_a_pty`, `test_verify_assertions_tolerate_a_stray_cr` |
| the fail-closed backstop was re-installed and re-logged every tick | `ip route show table pbr_wwan` prints `... 42760 ` with a trailing space (BusyBox), so the `42760$` grep never matched | `test_a_backstop_with_busybox_trailing_space_is_not_reinstalled_every_tick` |
| a failed assertion after the fault left the trusted leg ifdown | measured 2026-12-16: gate died at the marked-route assertion, `network.wwan up=false autostart=false`, no IPv4 | `test_verify_gate_restores_the_trusted_leg_even_when_a_gate_fails` |
| the marked-route gate reported a blank route instead of the fail-closed table | `ip route get 1.1.1.1 mark 0x30000` -> Host is unreachable; `unreachable default` in `pbr_wwan0` | `test_marked_route_gate_names_the_fail_closed_backstop_not_a_blank_route` |
| a converge owned only its own pbr policy, so foreign `policy`/`include` sections survived and kept steering LAN traffic | live `pbr.pbrprobe` (metered leg) + `pbr.inc1`; `goto pbr_mark_0x030000 comment "pbrprobe"`, `ip rule 29998 ... lookup pbr_wwan0`; converge still reported `unchanged` (conwrt#1212) | `test_foreign_policy_and_include_sections_are_deleted`, `test_the_owned_policy_is_never_pruned`, `test_prune_can_be_turned_off_by_the_operator`, `test_a_foreign_section_makes_a_converged_unit_change`, `test_prune_is_on_by_default` |
| the prune matched only named `policy`/`include` sections, so an ANONYMOUS `pbr.@pbrprobe[0]=pbrprobe` survived `uci show` while pbr kept compiling it | measured after a successful converge; `uci show pbr` clean, chain still carried `goto pbr_mark_0x030000` (conwrt#1214) | `test_anonymous_and_other_non_config_sections_are_pruned`, `test_the_prune_keeps_the_config_section` |
| a pruned uci file did not retract the LIVE rule: fw4 re-applies the inlined `/usr/share/nftables.d/ruleset-post/30-pbr.nft`, and pbr refuses to rebuild with no uplink up (boot mode) | `uci show pbr` clean + live `comment "pbrprobe"` in `pbr_prerouting`; `/var/run/pbr.nft` absent (conwrt#1214) | `test_live_chain_gate_goes_red_on_a_foreign_policy_comment`, `test_live_chain_gate_is_green_when_only_the_owned_policy_is_live`, `test_live_chain_gate_fails_closed_when_the_chain_cannot_be_read`, `test_the_live_chain_gate_is_in_the_verify_path_and_names_the_snapshot` |
| retracting the stale rule by deleting the whole snapshot left the pbr chains absent entirely | measured; a blind `rm` is not a retraction (conwrt#1214) | `test_flush_refuses_to_guess_when_the_snapshot_is_absent`, `test_flush_retracts_only_the_foreign_rule_and_emits_the_backup`, `test_flush_is_a_no_op_when_the_chain_is_already_clean`, `test_the_flush_is_opt_in_and_off_by_default` |
| `--status` printed a state file that disagreed with the live policy | file `active=wwan0 mode=link` vs policy `wwan`; two active legs on one screen (conwrt#1211) | `test_status_reports_a_disagreeing_state_file_as_stale`, `test_status_prints_the_state_file_when_it_agrees_with_the_selection`, `test_status_calls_the_state_stale_when_the_policy_names_no_leg`, `test_rewriting_the_policy_interface_drops_the_stale_state_file`, `test_an_interface_that_does_not_move_keeps_the_state_file` |
| the no-selection branch left the record untouched, so `mode=stale` was permanent during an outage instead of a one-tick transient, and the file kept naming a leg the policy had dropped | file `active=wwan0 mode=link` vs policy `wwan`, ~6,200 consecutive no-selection ticks in 26 h (conwrt#1218) | `test_a_disagreeing_record_is_reconciled_on_a_no_selection_tick`, `test_a_dead_leg_loses_its_net_claim_on_a_no_selection_tick`, `test_a_policy_with_no_leg_removes_the_record_instead_of_writing_an_empty_active`, `test_a_selecting_tick_still_records_the_real_level` |
| a converge rewrote the STA SSID but kept the key it found, so another network's PSK travelled to the new SSID | unit held `ssid=EnterSSID-2.4GHz` + a non-empty key, role default target `StarGate`; old task only set `key` when empty (conwrt#1221) | `test_sta_ssid_change_with_a_foreign_key_fails_closed`, `test_sta_ssid_change_with_a_supplied_psk_rewrites_both`, `test_sta_ssid_change_can_keep_the_key_only_by_explicit_opt_in`, `test_sta_converge_with_matching_ssid_preserves_the_key` |
| a LINK-level selection never reached the live ruleset: pbr 1.2.2 refuses a gateway-less p2p uplink and stays in boot mode, leaving the old leg's `goto pbr_mark_*` live | live `uci=pbr_wwan0` + chain `goto pbr_mark_0x020000`; pbr log "Unknown IPv4 Gateway ... going back to boot mode" (conwrt#1225) | `test_pbr_p2p_patch_is_shipped_sha_gated_and_idempotent` |
| a steady-state LINK selection was overwritten to `mode=unknown` on the next tick | `ifdown wwan` -> `selected=wwan0 mode=link`; 40 s later `mode=unknown` (conwrt#1226) | `test_a_link_selection_is_held_across_ticks_instead_of_degrading_to_unknown` |
| the both-directions gate polled `selected=` only, so it read a `mode=stale` record mid-`apply()` and failed a healthy failover | 192.168.1.1 2026-12-18 05:36:22 UTC: `selected=wwan0` with `state=stale(active=wwan, live=wwan0)` -> `no-selection-level (mode=stale)`; daemon log `switched uplink wwan -> wwan0 (link)` a moment later (conwrt#1229) | `test_move_wait_does_not_accept_selected_before_the_mode_is_recorded`, `test_move_wait_accepts_each_real_level`, `test_move_wait_reports_the_last_selected_and_mode_on_timeout`, `test_restore_wait_requires_mode_net_not_just_selected`, `test_restore_wait_times_out_with_the_last_observed_selected_and_mode`, `test_both_wait_loops_read_the_recorded_mode` |
| the fail-closed STA guard failed from inside a `no_log` task, so the converge died with "the output has been hidden" and no reason | 192.168.1.1 2026-12-18 11:40 UTC: `FAILED! => {"censored": "the output has been hidden ..."}` at the SSID guard; the guard's own sanitized line never reached the operator (conwrt#1231) | `test_sta_task_never_raises_from_inside_no_log`, `test_sta_guard_reason_task_is_visible_and_gated_on_the_register`, `test_sta_guard_failure_names_both_ssids_and_never_the_key`, `test_sta_guard_missing_key_reason_is_actionable` |

### A failed gate restores the trusted leg, and reports a fail-closed fallback

Measured on 192.168.1.1 on 2026-12-16. The gate died at the marked-route
assertion (`marked-route-does-not-use-wwand0: ` — an empty route). Two defects,
both fixed here:

- the fault sequence had no cleanup, so the trusted STA leg stayed ifdown
  (`network.wwan up=false`, `autostart=false`, no IPv4) — the same residual
  that had left the unit with no uplink for days until `ifup wwan` was run by
  hand. The fault sequence now runs in a `block:` and the `always:` restores
  the trusted leg (idempotent: it reports `already up` on the passing path);
- `ip route get <target> mark <mark>` prints NOTHING when the marked lookup
  lands on the fail-closed `unreachable default` the daemon installs. That is
  the leak guard working, not a missing route: the gate now names it
  `fallback-table-fail-closed=<leg>` and says no packet can leave a LINK-only
  fallback.

The deeper cross-cutting findings this run measured are tracked separately:
a LINK-level selection never reaches the live ruleset because pbr refuses a
gateway-less p2p interface and stays in boot mode (conwrt#1225); the
link-level record is overwritten to `mode=unknown` on the next tick
(conwrt#1226); and the gate's packet step cannot pass on a link-only fallback
because the fail-closed table drops before the forward counter (conwrt#1227).

### The p2p uplink patch and the held LINK selection (conwrt#1225, #1226)

pbr 1.2.2 refuses a gateway-less point-to-point uplink at three places in
`/etc/init.d/pbr`: `is_wan_up()` requires a non-empty gateway (so
`start_service()` prints "going back to boot mode" and leaves the PREVIOUS
leg's `goto pbr_mark_*` in the live chain), `interface_routing()` only installs
`default dev <dev>` for `POINTOPOINT` devices (wwand0 is not one), and the
gateway warning fires for the same reason. Measured on 192.168.1.1 on
2026-12-16: uci said `wwan0`, the chain still marked `br-lan` at `0x020000`.

The role now ships
`files/nr7101-pbr-p2p-patch.uc` (literal-string patcher, no regex, no line
numbers; fails closed if any needle count is unexpected; idempotent via the
`nr7101-p2p` marker). The converge applies it ONLY to the exact pbr init
script it was verified against (`nr7101_failover_pbr_init_sha256`,
`04b003f2…9fff`), keeping the original at
`/etc/nr7101-failover/pbr.init.orig`, and syntax-checks the result with `sh -n`.
A pbr package upgrade replaces the init script; the next converge either
re-applies the patch or fails closed on an unknown sha256. One measured trap
encoded in the patcher: BusyBox `ip -4 route show dev <d> table all` DROPS the
`dev` token, so the on-link test reads the unfiltered table in awk.

The standalone `LINK` rung in the daemon now holds a selection already recorded
at `mode=link` on the candidate it names (conwrt#1226). Without that exception
the rung fired once — `ifdown wwan` moved the policy to `wwan0`, recorded
`mode=link` — and the next tick asked "is the policy's leg up?" about `wwan0`,
got `yes`, refused the rung and reconciled the record to `mode=unknown`.

### The counted phases start from a primed path (conwrt#1443)

The netns gate flaked about **1 run in 5**, always on a *forward* phase — the
one that proves the path is known-good before any fault is injected:

```
AssertionError: the control's own forward phase did not deliver; it would prove nothing
assert 3 == (0 + 4)
```

A probe that repeated `send(4)` twelve times and read the router's per-leg
counter next to the world's receipt count showed the loss is **after** the
counter: `ctr_delta A=4 B=0 receipts=3`, rounds 1–11 perfect. `ip neigh` at the
moment of the miss had the return-path entry in `DELAY` on one side and freshly
`REACHABLE` on the other, i.e. the first datagram of a cold topology is lost to
neighbour resolution.

`start_sink()` therefore primes the path: one datagram, required to be seen to
arrive, and its receipt count becomes the baseline every phase measures its own
delta from. Nothing was loosened — each counted phase still demands all of its
datagrams, and the run total is asserted as `received() - primed == 3 * BURST`
rather than against a literal that was only true on a cold path.

The primer is a gate, not a warm-up: it retries a bounded number of times and
**fails the run** when nothing arrives, so a path that never worked cannot set a
baseline of zero and hand the phases a flake instead of a verdict.
`test_a_primer_that_never_reaches_the_world_fails_loudly` takes the far end's
address away for real and requires that failure; mutating the primer to swallow
it was run and observed red.

### A message that names a transfer is not a review entry (conwrt#1470)

The seat work above put an operator-facing message in `hostkey-probe.sh` that
named `ssh/scp`, and rule 5 of `tests/test_scp_cmd_calls.py` — one reviewed
entry per shell line that says `scp` — made it a red test on all four `test
(3.1x)` legs of PR #1469. Rewording the message cleared it, which is a prose
tax on every new shell script: the line executes nothing.

The scan now reads the line's first word. A line that is one `echo`/`printf` —
the builtins that write their arguments and cannot run them — is not a review
entry, whatever it names. The exclusion is the whole line: `echo done; scp -O a
b`, `printf 'scp -O a b' | sh` and `echo "$(scp -O a b)"` are still reviewed,
and so is the word inside a string handed to `sh -c`, `eval` or `ssh`. Nine
reviewed entries were pure-echo messages and left the set with this change; the
ones with a separator (`echo "scp bundle failed" >&2; return 1;`) kept theirs.
`test_a_line_that_only_writes_the_word_is_not_a_review_entry` is the red half,
`test_a_word_that_may_run_is_still_a_review_entry` the control; disabling the
first word check was run and observed red on all six.

## Known limits

- IPv4 only: `wwand0` has no IPv6 and the STA leg is IPv4 in this deployment.
- One policy covers forwarded LAN traffic. Router-originated traffic still
  follows the main-table metrics (20/30); that is deliberate and documented.
- The failover daemon does not bond. It selects one leg at a time.
