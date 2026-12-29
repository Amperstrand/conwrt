# Content filter — DNS null-zones (proven), limits, and the ad-blocking design

Use case: `content_filter` (`scripts/use_cases/content_filter.py`).
Status: **global block proven live 2026-12-29** (below). Ad-domain
blocklists: **proven live the same day** on the same device — a runtime spike
(HaGeZi Light, 101k entries) and then the keeper (`blocklist_urls`: fetched
into the dnsmasq servers-file, refreshed by a procd service) applied with the
use case's own rendered script. Per-device blocking: designed, not yet proven.

## How it works

dnsmasq is told, per domain, that there is no upstream: `server='/example.com/'`
(a *null zone*). It answers **NXDOMAIN** for the apex and every subdomain, over
A and AAAA, to every client that uses the router as its DNS server. On a default
OpenWrt lan that is everyone: DHCP hands out the router as DNS (option 6) and
odhcpd's RDNSS advertises the same router for IPv6, so v4-only and v6 clients
both hit the same instance.

It needs nothing beyond base OpenWrt: this is the **plain dnsmasq build**
(`no-ipset no-nftset` on the test device). Null-zones are name-based, so unlike
ipset/nftset approaches they catch IPv6 too. Rendering uses `uci add_list`,
which is idempotent (re-adding an existing entry is a no-op), and leaves the
upstream `server=` entries (e.g. `9.9.9.9`) untouched.

dnsmasq matches on complete labels: `/youtube.com/` covers `www.youtube.com`
and `m.youtube.com`, not `superyoutube.com`.

## The proven live run (2026-12-29)

Device class: Ubiquiti EdgeRouter X (MT7621, 256 MB RAM), OpenWrt 25.12.4,
dnsmasq 2.91, plain build (`no-ipset no-nftset no-conntrack no-DNSSEC`), fw4.
House single point of failure for DNS and DHCP, reachable only over the network.

Set applied (the use case's `block_youtube` set):

| domain | role |
|---|---|
| `youtube.com` | site, apps |
| `youtube-nocookie.com` | privacy embeds |
| `youtu.be` | short links |
| `youtubei.googleapis.com` | InnerTube — the TV app's primary API |
| `youtube.googleapis.com` | Data API |
| `googlevideo.com` | video segments |
| `ytimg.com` | thumbnails and static assets |
| `yt3.googleusercontent.com` | avatars |

Observed:

- `nslookup www.youtube.com 127.0.0.1` → **NXDOMAIN**; same for
  `youtubei.googleapis.com`.
- Controls kept resolving: `openwrt.org`, `www.google.com` (no Google
  over-block), WAN up on v4 and v6, `dnsmasq[1]: started, version 2.91` with no
  errors in `logread`.
- The YouTube app on a Samsung TV (Tizen) stopped working — owner-observed.
- Committed `/etc/config/dhcp` read back with the eight entries. No reboot test:
  a reboot of this router is a house outage and needs supervision.

Procedure used (the safe path for a router you only reach over the network):

1. `scripts/erx_dhcp_guard.py validate` (duplicate-host check; PASS).
2. `dnsmasq --test` on a copy of the **generated** conf
   (`/var/etc/dnsmasq.conf.<cfg>` — read it from `proc/<pid>/cmdline`, `-C`)
   with the new `server=` lines appended → `syntax check OK`. Testing an empty
   or missing file also prints OK, so count the lines first.
3. Arm a **config-revert deadman** before touching anything: a detached
   (`setsid`; BusyBox here has no `nohup`) `sleep 300; <del_list each entry>;
   uci commit dhcp; /etc/init.d/dnsmasq restart`. It heals the actual failure
   mode (dnsmasq not starting) — a reboot would not, since the bad config is
   committed.
4. Stage with `uci add_list dhcp.@dnsmasq[0].server='/<domain>/'`, then **read
   the value back** (`uci get dhcp.@dnsmasq[0].server`): exactly the upstreams
   plus the new zones, nothing else.
5. `uci commit dhcp`, then `/etc/init.d/dnsmasq restart`, as separate steps.
6. Verify (alive, log clean, control resolves, blocked NXDOMAINs), then cancel
   the deadman (`kill -- -<pgid>`; confirm `/proc/<pgid>` is gone).

Probe lessons from the same run: BusyBox on this device has no `timeout` applet
— a capture wrapped in `timeout … 2>/dev/null` fails silently and looks like a
silent device. A positive control (capture *any* DNS on the bridge member,
`br-lan.<vlan>`) caught it. Capture on the bridge member, not `-i any`.

## Undo

```sh
for d in youtube.com youtube-nocookie.com youtu.be youtubei.googleapis.com \
         youtube.googleapis.com googlevideo.com ytimg.com yt3.googleusercontent.com; do
  uci del_list dhcp.@dnsmasq[0].server="/$d/"
done
uci commit dhcp && /etc/init.d/dnsmasq restart
```

## Limits and gotchas

- **Network-wide only.** dnsmasq has no per-client `server=` scoping. The
  `@source-ip` suffix in the man page selects the address dnsmasq queries the
  upstream *from*, not the client a rule applies to. Per-device design (not yet
  proven): a second dnsmasq instance on another port carrying the blocklist,
  plus a fw4 `redirect` of that client's port-53 traffic (UDP and TCP) to it.
  Match on MAC (`ether saddr`) or a pinned DHCP lease, and cover **both address
  families** — the test TV holds a global IPv6 address; a v4-only redirect
  misses its v6 queries.
- **Not instantaneous.** A client keeps cached answers until their TTL expires,
  and an already-streaming session continues; the TV failed on the next lookup.
- **Bypasses.** Clients with hard-coded DNS (`8.8.8.8`) or their own DoH do not
  ask the router. Fix with a lan `redirect` of port 53 to the router (v4 and
  v6) — only if you accept forcing DNS on every client. Firefox drops its
  automatic DoH when `use-application-dns.net` returns NXDOMAIN
  (`server=/use-application-dns.net/`); users who *configured* DoH still bypass.
- Android "Private DNS" with a hostname is DoT on 853 and bypasses the router;
  blocking 853 makes those devices fail closed. Decide deliberately.
- On the test device the dnsmasq `conf-dir` is `/tmp/dnsmasq.<cfg>.d` (RAM);
  a file dropped there vanishes at reboot.

## Ad blocking: research (2026-12-29) and the live spike

Question: can the same mechanism carry advertisement blocklists on the plain
dnsmasq build of a 256 MB router, with TVs (Samsung Tizen, LG webOS), Android
phones and Google Cast/Nest devices that must keep working?

### Live spike results (2026-12-29, EdgeRouter X, OpenWrt 25.12.4, dnsmasq 2.91 plain)

Carrier for the spike: the list as `server=/domain/` lines in a file inside
dnsmasq's runtime conf-dir (`/tmp/dnsmasq.<cfg>.d/99-adblock.conf`) — no uci
change, so nothing persists and a reboot undoes it. Undo without reboot:
`rm` the file and restart dnsmasq.

| measure | result |
|---|---|
| list | HaGeZi Light, 101,113 entries after normalisation, 2.98 MB |
| pre-check | list grep'd against the hosts the household depends on (AI provider, GitHub, npm, OpenWrt, NTP, DNS, Debian, Docker, the YouTube set): only `samsungads.com` hit — an ad domain |
| `dnsmasq --test` on the generated conf (reads the conf-dir) | OK in 1 s |
| dnsmasq RSS | 1.2 MB → 6.9 MB (≈ 56 bytes per entry) |
| lookup latency (router-local, cold / 1-label miss / 3-label miss) | 10/20/40 ms before → 20/30/40 ms after |
| client-side (LAN host via the router) | blocked names NXDOMAIN in 2–7 ms; `www.google.com` 5 ms, `github.com` 14 ms, the AI provider host 30 ms |
| blocked | `googleads.g.doubleclick.net`, `pagead2.googlesyndication.com`, `samsungads.com` → NXDOMAIN |
| not blocked (by design — Light is conservative) | `doubleclick.net` apex, `ad.doubleclick.net` |
| restart gap (SIGTERM → started) | 16 s — identical to a restart without the list (procd/ujail cost on this box) |
| DHCP | serving during the test |

Safety path: 240 s revert deadman (remove file + restart) armed before the
restart, cancelled after verification. The only gotcha found: a `conf-dir`
list needs a restart to load (16 s DNS gap here) — the `serversfile` carrier
(SIGHUP, no gap) is the one to design for a keeper, after verifying how
dnsmasq and the init script treat a missing file at boot.

### Mechanism: `server=/domain/` lines, carried by `--servers-file`

- No compile-time limit in dnsmasq for `--server`, `--conf-dir`,
  `--servers-file` or `--addn-hosts` — all core options (man 2.93).
- Memory, `server=/d/`: about 75 bytes per entry on ARM (adblock maintainer's
  measurement) → ≈8 MB at 100k, ≈19 MB at 250k, ≈30 MB at 400k. Forum reports
  concur (200k entries ≈ 20 MB RSS). Fits the 256 MB device.
- Start-up time for large `server=` sets has no published figure since the
  2.86 rewrite — measure on the device.
- Miss cost (anecdote, faster CPU than ours): exact match ~10 ms, roughly
  +100 ms per unmatched label at 413k entries. Keep the set ≤ ~200k here.
- `--servers-file` (since 2.69) is **SIGHUP-reloadable**: update the file,
  `killall -HUP dnsmasq`, no restart. OpenWrt's init maps
  `dhcp.@dnsmasq[0].serversfile` to it and mounts the file into the dnsmasq
  jail (verified in the 25.12 init script on the test device, lines 1069–1073).
- Why not `addn-hosts` (0.0.0.0 lines): it answers with TTL 0 by default so
  clients re-ask constantly; and dnsmasq 2.93 regressed hosts loading (1M lines
  in minutes, SIGHUP ≈ 1 h — openwrt/openwrt#25826). 2.91 is unaffected; an
  upgrade would not be.

### Packages

- `adblock` 4.6.0 (openwrt/packages `net/adblock`) **works with plain dnsmasq**
  — no `dnsmasq-full`. It writes one `local=/d/` file (`--local` is a synonym
  for `--server` without an address) into the dnsmasq conf-dir, registers it via
  `conf_files`, restarts dnsmasq. Pulls in gawk, coreutils-sort, jshn; vendor
  sizing 80–200k entries for 256–512 MB devices. Updates on a WAN-ifup trigger
  and/or cron `adblock reload`. Also ships an nft "force DNS" table.
- `simple-adblock` is obsolete since 23.05; its successor `adblock-fast`
  1.2.4 has plain-dnsmasq backends (`dnsmasq.servers`, `dnsmasq.conf`,
  `dnsmasq.addnhosts`), runs once and exits, reverts if DNS fails.
- A package-free carrier (`serversfile` + a curl cron/hotplug fetch) is the
  smallest footprint and is what the spike below uses.

### Lists (counts fetched 2026-12-29)

| List | Entries | False positives (vendor's own rating) | Direct URL |
|---|---|---|---|
| OISD small | 71,060 | lowest — "Block. Don't break." | `https://small.oisd.nl/domainswild2` |
| OISD big | 220,137 | lowest | `https://big.oisd.nl/domainswild2` |
| HaGeZi Light | 101,113 | "Relaxed/Minimal" | `https://raw.githubusercontent.com/hagezi/dns-blocklists/main/dnsmasq/light.txt` (`local=/d/`) |
| HaGeZi Pro | 241,909 | "Low to moderate" | `…/dnsmasq/pro.txt` |
| StevenBlack hosts | 85,523 | moderate (assessment) | `https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts` (hosts format) |
| AdGuard DNS filter | 212,025 | low | `…/AdGuardSDNSFilter/Filters/filter.txt` (adblock syntax, needs conversion) |

No vendor certifies TV apps; OISD is the "nothing breaks" default, HaGeZi
Light/Pro next. Whitelist a host with a more specific `server=/host/#`
(`#` = "use the standard servers").

### YouTube in-stream ads: not blockable at DNS level

Pi-hole and AdGuard Home both state it: ads served from the same domains as the
content cannot be separated by a DNS blocker — and on YouTube both come from
`*.googlevideo.com`. Null-zoning `googlevideo.com` removes the videos. What
works is per client: ReVanced/SponsorBlock on Android phones, uBlock
Origin/SponsorBlock in browsers, SmartTube on Android TV boxes, YouTube
Premium. Nothing practical on Samsung Tizen. HTTPS interception needs a trusted
root CA on the TV, which Tizen/webOS do not support for the YouTube app.
Network-wide DNS blocking still removes third-party ad/telemetry domains inside
apps and on Smart-TV home screens.

### The keeper: `blocklist_urls` (implemented, proven live 2026-12-29)

Carrier: `dhcp.@dnsmasq[0].serversfile` → `/etc/conwrt-blocklist/all.conf`.
On OpenWrt 25.12 the init script writes `servers-file=` into the **generated
conf** (not the command line) and bind-mounts the single file into dnsmasq's
procd jail. Measured on dnsmasq 2.91 with a throwaway instance first, then on
the live one:

| question | answer |
|---|---|
| missing servers-file at start | `cannot read …` logged, dnsmasq keeps running |
| bad line at start, or on SIGHUP | `bad option at line N` logged, line skipped, daemon survives |
| SIGHUP after an in-place write, inside the jail | takes effect (blocked name flipped to NXDOMAIN), answers resume after ~3 s |
| `dnsmasq --test` on the servers-file | does not read it — the fetcher is the only gate |
| in-place rewrite while a re-read is in flight | torn read → `bad option` (seen once, two writers). One writer, HUP after the write |
| refresher | crond is not running on the test device → a procd service with a sleep loop (`nodns` pattern) |

What the use case writes: `/usr/bin/conwrt-blocklist.sh` (fetch with `wget`,
keep only `server=/d/`, `local=/d/` or bare-domain lines, lowercase, require
≥ `blocklist_min_entries` valid lines per URL or keep the current list, drop
`blocklist_allow` domains, `sort -u`, rewrite **in place**, skip the rewrite
and the HUP when unchanged, HUP, then wait 5 s and poll up to ~25 s before the
liveness self-heal restarts dnsmasq) and `/etc/init.d/conwrt-blocklist` (procd,
respawn, `--loop`: refresh every `blocklist_update_interval`, retry after
300 s on a failed fetch). The apply script runs one fetch first, arms a 300 s
revert deadman, sets `serversfile`, commits, restarts dnsmasq once (16 s gap
on the test device), polls liveness, proves the first listed domain is
NXDOMAIN — or reverts (option lifted, dnsmasq restarted, service disabled) and
fails — then enables and restarts the service and cancels the deadman.

Live numbers (HaGeZi Light, 101,113 entries, gate 50,000, allow
`api.z.ai github.com api.github.com`): dnsmasq RSS ≈ 7 MB; first apply ~48 s,
a re-apply ~58 s (one fetch ≈ 11 s on the MT7621, the 16 s restart, the
polls); the re-apply's fetch logged `unchanged`, no HUP; refresh cost is a
~3 s answer stall once per interval. The file lives in `/etc`, so a reboot
starts dnsmasq with the last list while the service refreshes. **Not reboot
tested** (house single-point-of-failure router); the boot path is safe by the
measured missing-file behaviour and the service's own retry.

Undo: `/etc/init.d/conwrt-blocklist stop; /etc/init.d/conwrt-blocklist disable;
uci -q delete dhcp.@dnsmasq[0].serversfile; uci commit dhcp;
/etc/init.d/dnsmasq restart; rm -f /etc/init.d/conwrt-blocklist
/usr/bin/conwrt-blocklist.sh; rm -rf /etc/conwrt-blocklist`.

Not done yet: per-device scoping (second instance + redirect, both address
families), HTTPS-fetch packages on images without `ca-bundle`/`libustream`
(declared in the use case's `packages`), and a first-boot path.

### Sources

- `man dnsmasq` 2.93 (local): `--server`, `--local`, `--conf-dir`,
  `--servers-file`, `--local-ttl`. dnsmasq CHANGELOG: 2.69 `--servers-file`,
  2.86 server/domain rewrite.
- openwrt/openwrt `package/network/services/dnsmasq/files/dnsmasq.init`
  (`openwrt-25.12`); `openwrt/openwrt#25826`.
- openwrt/packages: `net/adblock/{README.md,Makefile,files/adblock.sh}`;
  `net/adblock-fast/Makefile`; docs.openwrt.melmac.ca/simple-adblock ("obsolete").
- github.com/hagezi/dns-blocklists; small/big.oisd.nl;
  github.com/StevenBlack/hosts; github.com/badmojr/1Hosts;
  AdGuardSDNSFilter; AdguardTeam/HostlistsRegistry.
- forum.openwrt.org/t/170530 (memory), /t/240623 (miss latency), /t/121413,
  /t/157076; forum.openwrt.org/t/174198, /t/222756, /t/196780, /t/141161
  (DoH and forcing DNS).
- YouTube ads: discourse.pi-hole.net/t/60951, /t/81964; AdGuardHome README.
- Caveat: openwrt.org wiki pages and the forum's JSON API sat behind an
  anti-bot challenge during the research; forum figures above come from search
  snippets and are marked as anecdotes.
