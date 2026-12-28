# Family internet schedules on OpenWrt: what exists, what breaks, what to use

Researched 2026-12-08 for `scripts/erx_device_schedule.py` (the "no internet at
bedtime" tool), re-checked 2026-12-10. Scope: wall-clock curfews for devices,
instant pause, bonus time, and the neighbouring ideas people reach for (per-app
limits, DNS filtering, WiFi schedules, daily quotas). Everything marked
*measured* was run on bench hardware that day; the rest is reported by its
source.

## Short version

- A wall-clock block belongs on the device that **routes** the traffic. On the
  OpenWrt box that is the gateway, a plain LuCI traffic rule with "Time
  Restrictions" is enough for most families, with two known gaps (below).
- On an OpenWrt box that is only an **AP or a mesh node** (single-armed, bridging),
  the normal firewall never sees the clients' traffic. There the block has to be a
  rule in the nftables **bridge** family, which is a different table and a
  different loading path.
- "On-device" controls (Family Link, Screen Time, console parental controls) are
  the stronger tool wherever they exist: network-level blocks are trivially left
  behind by a phone on cellular data, and that fallback also bypasses any DNS
  filtering.
- No package in the official feeds does per-device wall-clock schedules with a
  deadman/rollback. That is the gap this tool fills; the package-level options are
  listed under "Prior art".

## The two things that break a time rule on a gateway

Both are why the tool uses its own base chain instead of a LuCI rule.

1. **Established flows are not cut.** firewall4's `chain forward` starts with
   `ct state vmap { established : accept, related : accept }`, so every UCI rule
   after it only sees NEW connections. A video, a game or a download already
   running at bedtime keeps going. *Measured* 2026-12-07 (EdgeRouter X, OpenWrt
   25.12.4, firewall4 2025.03.17, nftables 1.1.6): a reject at the top of
   `accept_to_wan` (where a lan->wan traffic rule lands) stopped a new ping while
   a running ping carried on; the same reject in a base chain at `priority -1`
   cut the running flow on its next packet.
   Community answers to the same complaint (forum 105819, 2021-09): reorder the
   rules ahead of the established shortcut and turn software offloading off; or
   flush conntrack for that one device at the boundary
   (`echo <ip> > /proc/net/nf_conntrack`, an OpenWrt-specific extension;
   `echo f` flushes everything).
   The wiki's own workaround is "reorder firewall rules to enforce time
   restrictions for already established connections": its `dns_ipset` page
   ships an include, `/etc/nftables.d/estab.sh`, that deletes the
   `ct state established,related accept` rule from `chain forward` and inserts
   it again at the position of the zone's `handle_reject` rule. A base chain
   at `priority -1` in `/etc/nftables.d/` was posted on the forum as the fix
   in 2022 (thread 123454): it sends every packet from the LAN interface into
   the zone's rule chain ahead of that shortcut. Nothing is built in: the PR
   to restore firewall3's conntrack flush when the firewall starts (firewall4
   #61, raised from forum 228684) was closed unmerged in 2026-11.
2. **Hours drift with the timezone.** nftables parses `meta hour "HH:MM:SS"` in
   the local zone of the `nft` process that loads the ruleset, and firewall4
   freezes that when it renders. A router without zoneinfo runs everything in UTC;
   after a DST change the window is an hour off until the firewall is reloaded.
   *Measured* 2026-12-07: `"20:00:00"` was stored as 19:00 when the loading
   process ran with `TZ=CET`. The wiki's workaround is "reload kernel timezone to
   handle DST-related changes". This tool computes the hours in the schedule's own
   zone, writes them in router-clock time and re-renders daily (`sync`).
   That wiki recipe is for the old firewall. It is a nightly cron job,
   `0 0 * * * service system restart`, and it works by re-running `date -k`,
   which reloads the kernel timezone the iptables time match used (18.06 and
   19.07 ran that in `/etc/init.d/system`; since 21.02 the same line is
   `hwclock -u --systz`). On firewall4 it changes nothing: in
   openwrt/openwrt#9470 (open since 2022-03) reporters found that `service
   system restart` leaves a stale time rule as it is (BusyBox `date` there
   has no `-k`), and `fw4 reload` fixes it. After a DST change, reload the
   firewall.

## Built-in option: a LuCI traffic rule with Time Restrictions

LuCI -> Network -> Firewall -> Traffic Rules -> Add -> "Time Restrictions", or
in UCI on a `rule` section (OpenWrt wiki, firewall configuration):

| option | meaning |
|---|---|
| `start_time` / `stop_time` | `hh:mm:ss`; both ends are inclusive, so "until midnight" is `23:59:59` |
| `weekdays` | list such as `sun mon thu fri`; prefix `!` inverts it |
| `start_date` / `stop_date` | absolute bounds, `yyyy-mm-dd`, inclusive |
| `monthdays` | listed by the wiki; firewall4 marks it unsupported |

`utc_time` is listed by the wiki and by LuCI ("Time in UTC"), but firewall4
does not implement it: the option is declared in `fw4.uc` and never read, and
firewall4 PR #68 states "utc_time is not implemented". Times are always in the
router's own clock.

Good for: one or two rules, edited rarely, gateway-only. One rule may cross
midnight (21:00 -> 07:00 works). Different weekend hours mean a second rule with
its own weekday list. The wiki page reminds you to "apply restrictions to all
source zones".

History worth knowing before trusting an old image: in 2022 firewall4 emitted
weekday names nftables rejected (`Could not parse Day of week of packet
reception`), inverted ranges (`start_time` later than `stop_time`) blocked all
day, and minutes `08`/`09` were dropped by an octal bug in ucode. All three were
fixed in firewall4/ucode in 2022 (forum 123964, openwrt/openwrt#9923).

## Prior art

| Option | Layer | Schedule per device | Notes |
|---|---|---|---|
| LuCI traffic rule (built-in) | L3, MAC or IP | yes, per rule | only new flows; timezone drift; see above |
| Blank Schematic "internet curfew" (blog, 2025-01) | L3, MAC | yes, per group of MACs | shell scripts add/remove rules in `inet fw4 forward` by comment; a Home Assistant switch per group; a CGI endpoint for toggling; scheduled groups restored by an init script at boot; manual blocks auto-cancelled at 07:00. The rules live in fw4's own chain, which a firewall reload flushes, so they last only until something re-adds them. |
| `luci-app-trafficctl` 2.x (2026, proposed for the official feeds) | L3, MAC | no wall-clock schedule as of 2.1.7 | on-demand block that kills existing connections, timed global cut (15 min / 1 h / 4 h), per-client WiFi deauth via `hostapd_cli`, rate limit and shaping, notifications, Telegram bot. Reports "NOT ENFORCED" when Qualcomm NSS acceleration is active, because accelerated flows bypass the Linux stack. |
| `luci-app-timecontrol` (third-party: 4IceG) | L3 | yes: per device, weekdays, a window may cross midnight | drives `iptables` from its init script: a `TIMECONTROL` chain at the top of FORWARD with `-m time --kerneltz`, a window crossing midnight split into two rules, a strict mode that drops every packet in the window and a loose one that drops only NEW connections; a cron job deletes the device's conntrack entries at the boundaries. Declares only `luci-compat`, so a firewall4 image needs `iptables-nft` as well. |
| `luci-access-control` (third-party: k-szuster, 2015-2020) | L3, MAC | yes: per device, weekdays plus a HH:MM window, or a permanent block | a LuCI form over ordinary firewall rules, so on firewall4 it has both gaps above. Its "ticket" grants extra time by switching the rule off until a given time; a daemon switches it back on and restarts the firewall. Declares no dependencies and predates firewall4. |
| Cron switching one rule on and off (forum 234044, 2025; LTAN.ME, 2025) | L3, whatever the rule matches | yes, by crontab | two cron lines set `enabled` on a firewall rule and restart the firewall. Traps: firewall4 uses `enabled`, not the old `disabled`; each switch needs `uci commit` and a firewall restart, and writes flash; restart cron after editing the crontab; `@rule[N]` renumbers when rules are added; list the scripts in `/etc/sysupgrade.conf`. |
| `wifischedule` + `luci-app-wifischedule` (official feed) | radio | on/off times per radio | turns WiFi on and off from UCI; whole radios, not clients. See openwrt/luci#4829 for a report of WiFi being disabled when it should not be. |
| Dedicated SSID / zone per child, shut down at bedtime | L2 / zone | via cron or `wifischedule` | forum favourite (105819): cannot be defeated by keeping a flow open; but a phone simply moves to cellular data. |
| AdGuard Home (`adguardhome`, official feed) | DNS | no schedule for parental control (AdguardTeam/AdGuardHome#6315 open since 2022) | per-client filtering; time-based behaviour is done with cron recipes that toggle rules. DNS-level: bypassed by any device using its own resolver, and by the cellular fallback. |
| OpenAppFilter (third-party: destan19/OpenAppFilter, openappfilter.com) | DPI | yes: app time rules + per-device rules | blocks apps (short video, games, chat) instead of the whole internet; needs its kernel module built for the exact OpenWrt version (24.10.x builds published); not in the official feeds. |
| OpenNDS (captive portal) | L3 + portal | session time limits | a portal page with per-session limits and quotas; heavier, and it changes how every client joins the network. |
| Home Assistant "OpenWrt Parental Control" (community integration) | L3 | cross-midnight schedules, weekday presets | for households already on HA; drives OpenWrt rules from HA automations. |
| Daily allowance ("4 hours a day") | - | - | nothing in the official feeds enforces an online-time budget. `nlbwmon`/`wrtbwmon` measure per-device totals and could feed one; OpenNDS session limits are the closest shipped thing. |

## What else goes wrong (all reported in the sources above)

- **Flow offloading and vendor acceleration.** Offloaded flows skip netfilter
  after their first packets, so a time rule never sees them: the forum's fix is
  to disable software offloading; trafficctl documents the same for Qualcomm NSS.
  Check with `nft list ruleset | grep 'flow add'` (nothing = off). *Measured*:
  off on the EdgeRouter X under test.
- **Phones fall back to cellular data** when WiFi says "no internet", leaving the
  house network and its DNS filtering entirely (Ben Tasker, 2023).
- **MAC randomization** (Android 10+, iOS) and MAC spoofing defeat MAC-based
  rules; use the device's "device MAC" for the home network, and prefer per-device
  controls where they exist.
- **nftables 1.1.3 broke time rules on routers not set to UTC.** From July
  2025 snapshots a rule such as `meta hour "00:00:00"-"08:00:00"` failed to
  load with `Error: Range negative size` when the router's zone was not UTC
  (openwrt/openwrt#19482). OpenWrt moved to nftables 1.1.5 with the fix on
  2025-09-20 (openwrt/openwrt#20055). The EdgeRouter X under test runs 1.1.6;
  check an older image with `nft --version`.
- **A 25.12 upgrade can leave the router on UTC.** Zone names with a space
  (`Asia/Kuala Lumpur`, `America/Los Angeles`) stopped being accepted, and the
  router silently fell back to UTC, so every time rule shifted by the zone
  offset (openwrt/luci#8203, 2026-01). After an upgrade, check the router's
  clock and zone before trusting a schedule.
- **Often the rule is the fault, not the time match.** In two long threads
  the fix was swapping source and destination (forum 123454) or moving a block
  rule above an allow rule (forum 234044).
- **BusyBox cron traps** (wiki, cron): weekday `7` makes a job run every day;
  a crontab needs a newline after its last line, and `service cron restart`
  to be applied.
- **Rules added at runtime into fw4's chains disappear on the next firewall
  reload** (any LuCI firewall save), unless something re-adds them.
- **Long-lived routers fill `/tmp`.** A full tmpfs makes firewall4's reload a
  gamble (it keeps its lock and state files there). The tool checks before it
  writes; see `docs/gotchas.md`.

## Where the rule must live: gateway versus AP

| Box | Path the client's traffic takes | Hook that sees it |
|---|---|---|
| gateway (WAN + LAN) | forwarded by the router | `inet` family, `forward` hook (priority below fw4's) |
| dumb AP / mesh node (one arm, a bridge) | switched by the bridge between ports | **`bridge` family**, `forward` hook; the `inet` forward hook sees none of it |

The tool has a mode for each: `--mode router|bridge`, default auto (where a
schedule already exists; else router when the box has a WAN interface, bridge when
it has none). Bridge mode writes a whole ruleset instead of a firewall4 include:

```
destroy table bridge device_schedule
table bridge device_schedule {
  chain device_schedule_bridge_forward {
    type filter hook forward priority -1; policy accept;
    ether saddr 02:00:00:xx:xx:xx meta hour "20:00:00"-"22:59:59" counter drop comment "!sched: kid-pc to-any"
    ether daddr 02:00:00:xx:xx:xx meta hour "20:00:00"-"22:59:59" counter drop comment "!sched: kid-pc from-any"
  }
}
```

**Bridge mode cannot tell internet from LAN traffic.** During the window the
device cannot reach anything through that box, local devices included — a
printer, a NAS, or the gateway's own LuCI behind the same box. Use router mode
if LAN access must survive the window.

*Measured* 2026-12-08 — in network-namespace sandboxes on a Linux 7.0 host with
nftables 1.0.9, and live on the bench mesh portal (IPQ4019 AP, OpenWrt 25.12.6,
kernel 6.12.112, nftables 1.1.6), with the tool itself and a test station on the
wired side of its bridge (23 of 23 checks):

- A bridge `forward` rule on `ether saddr` / `ether daddr` **cuts a running flow
  at once**: a ping that had 15 replies before the change got none after it. The
  frames need no conntrack; `meta hour`, `meta day` and `meta time` match there as
  they do in the inet family.
- Only frames the box itself **forwards** are seen. The portal's own ssh kept
  answering, and other devices' traffic to the same mesh peer passed untouched. And
  a test station on the portal's *wired* port could still reach the gateway while
  its mesh traffic was cut: both sit on the same access switch, so those frames
  never enter the AP. A station that hangs off the box (WiFi, a mesh peer) has no
  such side path — and no LAN either: in a window everything it sends through the
  box is cut, whatever the destination.
- firewall4 includes `/etc/nftables.d/*.nft` **inside** `table inet fw4`, so a
  bridge table cannot ride in that directory. The ruleset lives in its own file
  (`/etc/device-schedule-bridge.nft`), is loaded with `nft -f` (all or nothing),
  and `/etc/init.d/device-schedule` loads it again at boot. It survives a firewall
  reload: fw4's render begins with `flush table inet fw4`, not `flush ruleset` —
  `fw4 reload` on the portal left the rules in place and blocking. (The loader was
  run by hand under `rc.common` on the portal; a real reboot was not part of the
  test.)
- **`drop`, not `reject`.** The host kernel refused a bridge-family `reject` at
  load time ("Could not process rule: Operation not supported") although `nft -c`
  had accepted it: the check runs in userspace and never asks the kernel. A
  blocked client therefore sees timeouts, not "no route".
- For the same reason the tool **proves the kernel first**: a throwaway bridge
  table is loaded and removed before anything is written, and on a box without
  bridge-family nftables (`kmod-nft-bridge`) it refuses with nothing changed.
- **No deadman on the bridge path.** The bridge `forward` hook only sees frames
  passed between ports; frames to or from the AP's own address take the bridge
  `input`/`output` paths, so these rules cannot cut the AP's own management
  access, and a failed `nft -f` changes nothing. Router mode keeps its deadman: a
  bad include there is loaded by the same `fw4 reload` that owns the house's DNS.
- At boot an AP's clock may still be wrong (the init script runs before
  `sysntpd`). A bonus rule is absolute `meta time`, so it stays inert until the
  clock is right; `meta hour` on a box that keeps the schedule zone can be an
  hour off until `sync` runs.

## What this tool does with it

- Router mode: the `-1` base chain inside `table inet fw4`, cut-established,
  hours in router clock, daily `sync`.
- The daily `sync` as a systemd timer on the managing host (`install-timer`),
  so a DST change is corrected the next morning without anyone logging in. On
  an unchanged day `sync` only reads the router.
- `install` (root, on the managing host): the one copy the timer and a short
  `erx-device-schedule` command both use, with the router's address kept in
  `/etc/default/erx-device-schedule` — the operator's file, never the
  repository's. Two copies of the tool on one host are a hazard, not a
  backup: the copy behind the timer re-renders the schedule every night, and
  an older one there refuses, or undoes, what a newer one wrote. `status`
  says when the timer runs another copy.
- Bridge mode (a dumb AP or a mesh node): the same hours and the same
  `pause` / `extend` on `ether saddr` / `ether daddr`, in a bridge table of
  the tool's own. It cuts every frame the box bridges for the device, so LAN
  traffic as well as internet traffic.
- `pause` / `resume`: no internet right now, whatever the clock says. Any
  device, scheduled or not: one with no hours yet (named by `--device` with a
  lease, or by `--mac`) gets an entry that holds the pause and nothing else,
  and `resume` takes it out again instead of putting the device on hours
  nobody asked for. `resume` says whether the hours it returns to block the
  device at that moment, and names `extend` when they do.
- `extend`: "fifteen more minutes" as an absolute `meta time` accept placed ahead
  of the drops; expires by itself and is dropped from the spec by the next `sync`.
- Several windows per device, each with its own weekdays (school nights versus
  weekends).
- Daily allowances and per-app limits are out of scope: the first needs state
  and measurement, the second is OpenAppFilter's job.

## Sources

- OpenWrt wiki, Parental controls: <https://openwrt.org/docs/guide-user/firewall/fw3_configurations/fw3_parent_controls>
- OpenWrt wiki, Firewall configuration (rule time options): <https://openwrt.org/docs/guide-user/firewall/firewall_configuration>
- OpenWrt wiki, Intercept DNS (`dns_ipset`), "Established connections" include; System configuration, "Daylight saving time"; cron
- Forum 123454, "Time control firewall rules fw4" (2022-03)
- Forum 234044, "Time restrictions issue" (2025-06)
- Forum 228684, "Firewall control over established sessions" (2025-04)
- openwrt/openwrt#9470, DST and time rules (2022-03, open)
- openwrt/openwrt#19482, "Range negative size"; openwrt/openwrt#20055, nftables 1.1.5 (2025-09)
- openwrt/luci#8203, LuCI shows UTC after the 25.12 upgrade (2026-01)
- openwrt/firewall4 PR #61, #68 (both closed unmerged)
- github.com/4IceG/luci-app-timecontrol; github.com/k-szuster/luci-access-control
- LTAN.ME, "Controlling Internet Access with OpenWRT Firewall" (2025-02)
- Forum 105819, "Parental control: session continues after rule applied" (2021-09)
- Forum 123964, "Firewall Time Restrictions/Parental Controls Problems" (2022-03)
- openwrt/openwrt#9923, "fw4: Doesn't take into account time restrictions" (2022-05)
- Forum 250531, luci-app-trafficctl announcement (2026-11)
- Blank Schematic, "Per-Device Internet Curfew with nftables + Home Assistant" (2025-01)
- Ben Tasker, "Restricting Internet Access to Specific Times with OpenWRT" (2023-04)
- github.com/newkit/luci-app-wifischedule; openwrt/luci#4829
- AdguardTeam/AdGuardHome#6315; github.com/destan19/OpenAppFilter
