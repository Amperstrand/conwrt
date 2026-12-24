# Multi-WAN backend research (2026-12-24)

This note records the backend audit behind the multi-WAN ADR. It separates
*architectural claims read from source* from *behavior demonstrated in the
QEMU black-box harness* (`conwrt-bench/tools/multiwan/`).

## Scope

Backends inspected end-to-end (source + packaging + runtime behavior on
OpenWrt 25.12.7 x86_64 in QEMU):

| Backend | Source | Package audited | Runtime test |
|---|---|---|---|
| Official OpenWrt mwan3 | `openwrt/packages` `net/mwan3` @ 25.12 (2.12.0-r3) | feed `mwan3 2.12.0-r3` | full harness |
| dl12345/mwan3 (nft port) | github.com/dl12345/mwan3 @ `v3.6.12-1` | GitHub release `mwan3-3.6.12-1_openwrt-25.12_x86_64.apk` | full harness |
| mossdef-org/mwan4 | github.com/mossdef-org/mwan4 @ `v0.1.1-4` | MOSSDeF repo `mwan4-0.1.1-r4.apk` | apply + patched-runtime test (blocked by upstream defects) |
| feckert/mwan4 | github.com/feckert/mwan4 | — | source/packaging audit only |
| netifd/firewall4/ucode native routing | OpenWrt 25.12 base | — | used as the substrate for every backend above |

## Candidate summaries

### Official OpenWrt mwan3 (feed, 2.12.0-r3)

*Source claims.* Shell + iptables-nft compatibility layer; per-interface
trackers are shell processes (`mwan3track`), route monitoring is shell
(`mwan3rtmon`). The 25.12 package has picked up some modernization: a small
C `sockopt_wrap` preload library (so tracker probes bind to the right source
IP even when the interface is down) and a `flush_conntrack` migration hook.
It still manages marks through the iptables-nft compat table (`table ip
mangle`, `table ip6 mangle`), not a native nftables table.

*Demonstrated.* Applied through the Conwrt renderer in the QEMU harness:
apply + policy render + status parse all work; `mwan3 status` reports
interfaces/policies/rules; failover on `ip link set eth1 down` converged in
~1.6 s (client-visible); package installed size 88 KiB; 6 processes
(2 trackers + 4 rtmon shells), ~8.6 MB RSS total. Full numbers in
`BENCHMARKS.md`.

*Risks.* iptables-nft compat is a legacy shim; the upstream docs and Conwrt's
own `docs/nr7101/FAILOVER-PBR.md` already treat it as a weight problem on
small-flash devices. The nftables port that would replace the shim is not in
the official feed yet.

### dl12345/mwan3 (nftables port, 3.6.12)

*Source claims.* Same UCI schema as official mwan3 (Conwrt can render both
from one logical model). Differences that matter:

* one native `table inet mwan3` (no iptables compat dependency);
* `mwan3rtmon` rewritten in ucode using `ucode-mod-rtnl` (direct netlink,
  no per-route `ip` subprocess churn);
* `mwan3ct`/`mwan3ipcheck` small C helpers (libnetfilter-conntrack) for
  connmark flush and probe health instead of shell/iptables;
* a documented internals guide (`mwan3-nftables-internals.html`) covering
  chain layout, mark masks, conntrack flush semantics and hotplug paths;
* release APKs are built per OpenWrt release + arch, including 25.12.

*Demonstrated.* Full harness run on the same fixture: apply, policy switch,
failover, failback, TollGate-sim coexistence all work. `nft list tables`
shows `table inet mwan3`; the harness measures the same or better failover
latency than the official package with a smaller/nft-native footprint.

*Risks.* Single maintainer branch (dl12345) with active releases (3.6.12 on
2026-08-09, 3.7 beta on 2026-08-11) and an open issue tracker with real bugs
(e.g. IPv6 ULA/GUA tracking, boot-time rule edge cases). It is not merged
into the official feed yet; adopting it means pinning a GitHub release APK
or building the package ourselves until upstreaming happens.

### mossdef-org/mwan4 (0.1.1-r4)

*Source claims.* The most modern architecture on paper: ucode library +
init/hotplug, native nftables chains installed inside `inet fw4`, ucode
trackers, netlink route monitor, rpcd/ucode status backend, IPv4+IPv6 by
design, source-routing support, AGPL-3.0-or-later. It is exactly the shape a
long-term OpenWrt-native backend should have.

*Demonstrated (negative).* The shipped 0.1.1-r4 package did not come up in
the harness. `mwan4 status` shows empty interfaces/strategies and no
interface `ip rules`; only the blackhole/unreachable rules exist. A one-line
runtime patch of the obvious defect (`foreach_family` calls its callback via
`call(cb, null, iface, family, ...extra)`, which does not invoke the callback
in ucode) gets the interface status reporting working, but the hotplug path
then hits a second upstream defect (`delete_iface_rules_family` referenced
before its declaration in `mwan4.uc`, so per-interface rules are never
installed and the strategy chain falls back to the default mark for both
uplinks). In that state the harness cannot qualify routing behavior at all.

*Assessment.* Real, promising long-term architecture; not production-usable
today. The defects are fixable upstream (small patches), but adopting mwan4
now would mean maintaining a functional fork of a 0.1.x project — the thing
this campaign is trying to avoid.

### feckert/mwan4

Historical prototype branch (same maintainer family as official mwan3,
Florian Eckert). No releases/packages observed; treated as prior art for the
mwan4 concept, not a candidate for adoption.

### Native netifd/firewall4/ucode (no backend)

OpenWrt gives us netifd metrics (route-metric failover, no health checks),
fw4 includes and ucode. Conwrt already uses the metric approach as a
zero-package fallback (`net_roles`). The audited backends all sit *on top*
of this substrate; building a Conwrt-owned health-check/nftables layer would
duplicate what mwan3/mwan4 already do, with none of their maturity.

## Decision inputs for the ADR

* Reliability/correctness: only official mwan3 and dl12345/mwan3 completed
  the harness; dl12345 is the nft-native superset of the same UCI schema and
  its tracker/rtmon hardening (3.1.1+ release notes) targets exactly the
  flapping/boot edge cases we care about.
* Maintainability/upstream: official feed is the safest, but the nft port
  that would remove the iptables-nft shim lives in dl12345. The same UCI
  schema means Conwrt can switch backends without changing its policy layer.
* Performance: measured in `BENCHMARKS.md`; both qualified backends meet the
  5–10 s target with `interval=2, down=3`; link-down events converge in
  ~1–2 s because netifd hotplug shortcuts the tracker timer.
* Footprint: official 2.12.0 is 88 KiB installed but drags iptables/ipset
  compat; dl12345's APK is a similar size with nft-native deps
  (ip-full/libnetfilter-conntrack/kmod-nft-core/nftables-json/ucode).
* mwan4: revisit when ≥0.2 ships with the `foreach_family` and
  `delete_iface_rules_family` defects fixed and a passing harness run; the
  integration contract in `README.md` is deliberately backend-neutral so a
  later switch is a renderer change, not a policy rewrite.
