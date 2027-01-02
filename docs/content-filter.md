# Content filter — DNS null-zones (proven), limits, and the ad-blocking design

Use case: `content_filter` (`scripts/use_cases/content_filter.py`).
Status: **both layers DISABLED on the house ERX 2026-12-30 12:44Z**
(owner: "enable youtube right now", then "disable the other content blocking
too"). Global block proven live 2026-12-29, ad-block keeper proven live the
same day — both removed the next day with the runbook in §"Toggling".
**Owner direction from 2026-12-30: no blanket network-wide bans — per-app /
per-device granularity first** (§"Granularity"). Per-device blocking:
designed, not yet proven.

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

## Toggling — the agent runbook (ON/OFF on a live router, guarded)

Both directions are proven on the house ERX (ON 2026-12-29, OFF 2026-12-30,
see the bench REPORT addenda). The router is a house single point of
failure for DNS + DHCP — never skip the guard steps. Every step below runs
over SSH; **the two failure modes that actually bite** are a bad committed
config (dnsmasq does not start) and a probe that runs too early, so the
path is: test the config BEFORE committing, keep a revert deadman armed
while you verify, and poll liveness instead of sleeping.

**OFF (remove the YouTube null-zones)** — proven 2026-12-30:

```sh
# 0. guard: duplicate dhcp-host entries are FATAL for dnsmasq —
#    scripts/erx_dhcp_guard.py validate must PASS first (or the equivalent
#    duplicate MAC/IP scan of `uci show dhcp`)
# 1. save the baseline, arm a 300 s revert deadman:
uci get dhcp.@dnsmasq[0].server > /tmp/yt-prev-server.txt
setsid sh -c 'sleep 300; <restore script: uci delete dhcp.@dnsmasq[0].server;
  re-add every line of /tmp/yt-prev-server.txt; uci commit dhcp;
  /etc/init.d/dnsmasq restart>' &      # note the printed pgid
# 2. syntax-test the POST-change conf: copy the generated conf
#    (/var/etc/dnsmasq.conf.<cfg>) minus the 8 `server=/…/` lines,
#    count the remaining `server=` lines (an empty file also prints OK!),
#    then `dnsmasq --test -C /tmp/yt-test.conf`
# 3. stage + read back the VALUE:
for d in youtube.com youtube-nocookie.com youtu.be youtubei.googleapis.com \
         youtube.googleapis.com googlevideo.com ytimg.com yt3.googleusercontent.com; do
  uci del_list dhcp.@dnsmasq[0].server="/$d/"
done
uci get dhcp.@dnsmasq[0].server     # must be exactly the upstreams, e.g. "9.9.9.9 1.1.1.1"
# 4. commit, restart, poll (do not sleep — poll up to ~45 s):
uci commit dhcp && /etc/init.d/dnsmasq restart
# 5. verify: nslookup www.youtube.com 127.0.0.1 RESOLVES, a control
#    (openwrt.org) resolves, /tmp/dhcp.leases non-empty, logread clean
# 6. cancel the deadman: kill -- -<pgid>, confirm /proc/<pgid> is gone
```

**ON (block YouTube again)** — proven 2026-12-29: same shape, step 3
becomes `uci add_list dhcp.@dnsmasq[0].server="/$d/"` per domain
(idempotent), the syntax test appends the 8 lines to the generated-conf
copy instead of removing them, and step 5 verifies `www.youtube.com` and
`youtubei.googleapis.com` are NXDOMAIN while `www.google.com` still
resolves (no over-block). The keeper (`blocklist_urls`) re-applies with the
use case's own rendered script (~48 s first apply, proven); its undo is in
the bench REPORT addendum 2.

**Status probe (read-only)**: `uci get dhcp.@dnsmasq[0].server` (the
null-zones are the `/domain/` entries), `uci -q get
dhcp.@dnsmasq[0].serversfile` (the keeper), plus `nslookup
www.youtube.com 127.0.0.1` — NXDOMAIN means ON, an address means OFF.

Gotchas paid for on this box (all in the bench REPORT):

- **poll, never sleep**: the re-read stall is ~3 s and the restart gap up
  to 16 s — a fixed `sleep 2` probe misjudges both directions.
- **an empty/missing test file passes `dnsmasq --test`** — always count
  the `server=` lines of the file you tested.
- the generated conf path is `/var/etc/dnsmasq.conf.<cfg>`; extracting it
  from `/proc/<pid>/cmdline` can come up empty — take it from `ls`.
- **`pgrep -f conwrt-blocklist` matches the dnsmasq ujail** (its cmdline
  carries the bind-mounted `-r /etc/conwrt-blocklist/all.conf`) — check
  processes by exact cmdline, not by that pattern.
- BusyBox has no `timeout` applet and no `nohup`; use `setsid … &`,
  background + sleep + kill for captures, and capture on the bridge member
  (`br-lan.13`), not `-i any`.
- `uci commit dhcp` + dnsmasq restart only; no network reload, no reboot.

## Granularity — per app, per device, not network-wide

**Owner direction (2026-12-30, when both layers were disabled): "we need
to be more granular around it and figure out what apps need what things to
work so that we dont blanket ban and that we can make things smarter."**

Why the blanket failed: a null-zone on the main dnsmasq hits every client
on the network — the target TV, the other TV, phones, work machines — and
a 101k-entry blocklist is unauditable per app; a single bad entry breaks
something for everyone. What "smarter" means concretely:

### 1. Per-device scoping (designed here, prove on a bench DUT first)

dnsmasq has no per-client `server=` scoping (`@source-ip` picks the address
dnsmasq queries upstream FROM, not the client a rule applies to). The
design that does scope:

- a **second dnsmasq instance** on its own port (e.g. 5353) carrying the
  blocklist — the "filtered resolver";
- **fw4 dstnat redirect rules** that send only the chosen client's port-53
  traffic (UDP **and** TCP, IPv4 **and** IPv6 — the test TV holds a global
  v6 address; a v4-only redirect misses its queries) to that instance.
  Match the client by MAC (`ether saddr`) or a pinned static lease;
- everyone else keeps the plain main resolver — **default allow, no
  blanket ban anywhere**;
- DoT ("Android Private DNS", port 853) bypasses this: decide per device
  whether to reject 853 for it (fail closed) or leave it.

### 2. Per-app domain maps — "what apps need what things to work"

An app's dependency map is **observed, not guessed**: run one app at a time
on the device, capture its DNS queries, keep the set that the app actually
needs. Method (all proven on the ERX bench):

- `dnsmasq --log-queries` on a throwaway instance, or a capture on the
  bridge member filtered per host (`tcpdump -i br-lan.13 host <ip> and
  port 53`), backgrounded + `sleep` + `kill` (no `timeout` applet);
- exercise exactly one app for a fixed window (e.g. the YouTube app on the
  TV for 10 minutes), collect the query set, repeat once to catch
  lazy-loaded extras;
- the result is the app's map. Proven example: **YouTube = the 8-domain
  set** in this doc (site, embeds, short links, InnerTube, Data API, video
  CDN, static assets, avatars) — the TV app stopped on exactly that set and
  nothing else was over-blocked (`www.google.com` kept resolving).

"Block app X **on device Y**" then = null-zone X's map on Y's filtered
instance only. Maps are species-level data (a `models/*.json`-style
per-app domain list, this repo); which unit gets which map is
operator-private (private inventory project / lab registry — same split as
everywhere else in conwrt).

### 3. Policy layers this enables

- **default-allow + per-device per-app deny** (the design above);
- **time-scoping**: combine with `erx_device_schedule.py` (device windows
  already exist) — "YouTube off on the TV after 21:00" becomes a map
  applied on a schedule, not a network-wide rule;
- **allowlist-first for locked-down devices**: null-zone everything except
  a vetted map (whitelist mode) — now per device instead of per network;
- **observation-first rollout**: watch a device's queries for a week before
  banning anything on it; decide from data, not from a vendor list.

### Next concrete steps (in order)

1. Prove the per-device design on a bench DUT (not the ERX): second
   instance + v4/v6 redirect, both address families, MAC match.
2. Build the discovery watcher: per-MAC query logging → per-app domain
   maps (the observation tool above).
3. Only then, owner-directed, per device on the ERX.

## Limits and gotchas

- **Network-wide only.** dnsmasq has no per-client `server=` scoping. The
  `@source-ip` suffix in the man page selects the address dnsmasq queries the
  upstream *from*, not the client a rule applies to. Per-device design (not yet
  proven): a second dnsmasq instance on another port carrying the blocklist,
  plus a fw4 `redirect` of that client's port-53 traffic (UDP and TCP) to it —
  expanded in §"Granularity" (the owner's 2026-12-30 direction: no blanket
  bans). Match on MAC (`ether saddr`) or a pinned DHCP lease, and cover **both
  address families** — the test TV holds a global IPv6 address; a v4-only
  redirect misses its v6 queries.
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

### The keeper: `blocklist_urls` (implemented, proven live 2026-12-29; DISABLED/removed from the ERX 2026-12-30 with everything else — re-apply via the use case render)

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
