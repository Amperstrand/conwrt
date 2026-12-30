# Device internet schedules (erx_device_schedule)

Time-based **no-internet windows for one LAN device**, enforced on the OpenWrt
router that forwards its traffic. One declarative nftables include, one small
Python tool — no cron, no runtime state, survives reboot.

```
python3 scripts/erx_device_schedule.py --router root@<router> status
python3 scripts/erx_device_schedule.py --router root@<router> set --device kid-pc --block 21:00-00:00 --days mon-fri
```

The tool works from any Linux host that can SSH to the router. The router
itself needs nothing installed. (How this becomes controllable from LuCI,
an HTTP API and Home Assistant — including a voice-controlled on/off button —
is designed in [docs/design/device-schedule-remote-control.md](design/device-schedule-remote-control.md).)

---

## 1. Quickstart (command line)

Prerequisites: SSH key access to the router as root, and a Python 3.10+ host
(the tool uses `zoneinfo`).

| Task | Command |
|------|---------|
| What is scheduled right now | `erx_device_schedule.py --router root@<router> status` |
| Cut a device's internet every evening | `… set --device kid-pc --block 21:00-00:00` |
| Weekdays only | `… set --device kid-pc --block 21:00-00:00 --days mon-fri` |
| Preview without changing anything | append `--dry-run` to any `set`/`clear`/`pause`/`extend` |
| Internet OFF for a device NOW | `… pause --device kid-pc` (until `resume`) |
| Internet ON for a device NOW | `… resume --device kid-pc` |
| Bonus time ("15 more minutes") | `… extend --device kid-pc --minutes 15` |
| Remove a device (or everything) | `… clear --device kid-pc` / `… clear --all` |
| Re-render after a DST change | `… sync` (or install the daily timer, §6) |

The router address can be given once as an environment variable instead of
`--router` on every call:

```bash
export ERX_SSH=root@192.168.1.1
python3 scripts/erx_device_schedule.py status
```

`--dry-run` prints the exact file that would be written and touches nothing —
always start an unfamiliar change with it.

## 2. What a window means

`--block 21:00-00:00 --days mon-fri` = **no internet from 21:00 until 00:00
(midnight, exclusive) Monday to Friday**, in the schedule's timezone.

- **The end is exclusive.** `00:00` means "end of that day" — a window that
  crosses midnight (`23:00-01:00`) ends on the following day.
- **Weekdays are the zone's calendar days** (`mon-fri`): a Friday 23:00-01:00
  window blocks Friday night into Saturday morning, because it *starts* on
  Friday.
- **What is cut:** everything the device sends to or receives from the WAN —
  IPv4 and IPv6, new AND already-open connections (this is the whole point;
  see §7 "Why not a LuCI traffic rule"). LAN and lab traffic are untouched.
- **How a device is identified:** its MAC. `--device NAME` resolves through
  the router's DHCP config (static lease `dhcp.NAME`, else an active lease);
  use `--mac aa:bb:cc:dd:ee:ff` for a device with no lease.
- **Multiple windows:** repeat `--block`, each with its own `--days`:
  `--block 21:00-00:00 --days mon-thu --block 23:00-01:00 --days fri-sun`.

## 3. Reading `status` output

```
router root@<router>: clock offset +0000 (nftables parses `meta hour` in this clock)
mode router: /etc/nftables.d/90-device-schedule.nft; 1 device(s); rendered for router offset +0000
zone Europe/Oslo: +0100 now; next offset change 2027-03-28T01:00+00:00
state: IN SYNC
  kid-pc (aa:bb:cc:dd:ee:ff): no internet 21:00-00:00 Europe/Oslo, mon,tue,wed,thu,fri
     BLOCKED NOW
     kid-pc to-wan 20643 packet(s) hit since the last reload
DST re-render timer (erx-device-schedule-sync.timer): NOT installed …
```

- `state: IN SYNC` — the file on disk, the live rules and the clock agree.
  `STALE` means the router's UTC offset moved since the last render (DST):
  run `sync`.
- `BLOCKED NOW` / `allowed now` — is the device inside a window at this
  moment. `PAUSED` — override active until `resume`.
- The packet counters are the ground truth for "is it actually being cut":
  a device inside its window that is awake will show rejected packets
  climbing; `0 packets` since a reload means nothing matched.

## 4. The five-minute recipes

**Retime an existing window** (keep the days, move the start):

```bash
erx_device_schedule.py --router root@<router> set --device kid-pc --block 22:00-00:00 --days mon-fri
```

Every `set` **replaces** that device's windows with what you pass (or keeps
them, if you pass none) — it never merges. Other devices are untouched.

**"Internet off now" / "internet on now"** (the manual override — a parent's
button, a study-time cut, a punishment):

```bash
erx_device_schedule.py --router root@<router> pause --device kid-pc
erx_device_schedule.py --router root@<router> resume --device kid-pc
```

Pause ignores the clock entirely and holds until `resume` (it survives
reboots — it is part of the ruleset). `extend --minutes 15` is the softer
form: internet allowed until an absolute instant even inside a window.

**Verify a device actually has internet** (the tool only proves the rules;
this proves the traffic) — on the router:

```bash
ip neigh show <device-ip>                 # REACHABLE = on the network (many OSes drop ICMP ping)
grep '<device-ip>' /proc/net/nf_conntrack | grep -v 'dst=192.168.'   # flows to real internet IPs
```

A device that only shows `dst=<router>` DNS flows and no WAN entries is
resolving but not connecting. Windows drops ICMP by default — ping failing
means nothing; ARP + conntrack do not lie.

## 5. Why this is safe to run on a house router

The router this runs on is usually the single DNS/DHCP/forwarding point for a
whole household. Every write goes through the tool's guarded path:

```
render → nft -c (standalone syntax+semantics check) → backup previous include
       → write file → fw4 check (whole ruleset) → arm 300 s deadman
       → fw4 reload → verify against a pre-change baseline → disarm deadman
```

- If `fw4 check` rejects the new ruleset, the previous include is restored and
  **nothing is reloaded**.
- If anything fails after the reload, the tool reverts the file and reloads
  back; if the router becomes unreachable, the **deadman** on the router
  restores the previous include within 300 s and only reboots if that reload
  fails.
- Verification compares against a baseline taken **before** the change: the
  live chain must hold exactly the rendered rules, router DNS must answer,
  the calling host's internet must not regress, and other devices' new WAN
  flows must still pass.
- The tool refuses to schedule the MAC of the machine it runs on (it will not
  cut its own uplink), refuses to write when the router's `/tmp` is nearly
  full (fw4's own state lives there), and never touches the DHCP config.

When it refuses, it says why — read the message and fix that (free space,
wait out a deadman, retry), don't force anything.

## 6. Timezones and DST

Hours are **wall-clock in the schedule's timezone** (`--tz Europe/Oslo`,
defaulting to the host's zone), but nftables matches them in **the router's
local clock** — and a bare OpenWrt often runs UTC. The tool resolves each
weekday's window to its next real occurrence, renders it in the router's
current UTC offset, and stamps the file with it:

```
# rendered-for-offset: +0000  (the clock nftables parses `meta hour` in)
```

After a DST change the offset moves and the rendered hours go stale — run
`sync` (idempotent: "in sync" if nothing moved). The permanent fix is the
daily timer on the host that runs the tool:

```bash
sudo erx_device_schedule.py install-timer --router root@<router>
```

`status` shows both the next offset change and whether the timer is
installed. Without it, a DST switch drifts the window by an hour until the
next `sync`.

## 7. How it works (and why not a LuCI traffic rule)

The schedule is one file on the router, `/etc/nftables.d/90-device-schedule.nft`
— a raw firewall4 include (fw4 pulls in every `*.nft` in that directory)
holding a base chain that hooks `forward` at **priority -1**:

```nft
chain device_schedule_pre_forward {
	type filter hook forward priority -1; policy accept;
	oifname "eth0" ether saddr aa:bb:cc:dd:ee:ff meta day { "Monday", ... } meta hour "20:00:00"-"22:59:59" counter reject ...
}
```

Two measured reasons this is not a LuCI "traffic rule with time
restrictions" (OpenWrt's documented parental-control shape):

1. **Established flows never reach a UCI rule.** fw4's forward chain begins
   with `ct state vmap { established : accept, related : accept }`, so every
   UCI-rendered rule is evaluated for NEW connections only. A QUIC video or a
   download already running at 21:00 keeps flowing. The `-1` pre-forward
   chain cuts the running flow on its next packet.
2. **nftables hour parsing is render-time-local.** `meta hour "21:00"` is
   interpreted in the timezone of the `nft` process that loads it, and fw4
   freezes that at render time. The tool computes the hours in the schedule's
   zone and re-renders when the offset changes (§6).

A declarative file (not runtime state) is what survives reboots with no
daemon. The file's header carries a `# spec-v1:` JSON line — that line is the
schedule's source of truth; the tool reads it back from the router, never
from a local copy.

## 8. Modes: router vs bridge

On the forwarding router (`mode router`, the default on any box with a WAN
interface) only WAN traffic is cut — LAN stays reachable. On a box that only
bridges (a dumb AP, a mesh node — `mode bridge`, auto-selected when there is
no WAN interface) the frames never reach the inet forward hook, so the same
rules go into a bridge-family table instead — and in a window the device
reaches **nothing through that box, the LAN included**. One device, one mode;
`status` says which is live.

## 9. Agent runbook (operating on real hardware)

For an AI session (or a careful human) asked to change someone's schedule:

1. **Check in / coordinate** per your lab's session rules — the router is
   shared infrastructure. Confirm no other session is mid-write on the same
   include (the tool refuses while a deadman is armed — that is the
   machine-checkable form of "someone else is changing it").
2. **Run the tool from a checkout of this repo** (the script is
   self-contained; `git hash-object scripts/erx_device_schedule.py` must
   match the revision you intend). Record the commit you ran.
3. **Baseline first**: `status` — note `state`, the current window, and the
   packet counters. If `BLOCKED NOW` with climbing counters, the device is
   being cut right now (relevant if the owner is asking because "the
   internet is off").
4. **Dry-run the change**, read the rendered file — the `meta hour` range is
   router-clock; confirm it equals the wall-clock window you want.
5. **Apply without `--dry-run`.** The tool verifies against the baseline
   itself; treat any error as "the router is on its previous include" (the
   message says which state it is in).
6. **Read back independently**: `status` again — `IN SYNC`, the new window,
   and (for a change made inside a window) counters at zero plus live WAN
   flows for the device (§4).
7. **Record it** in your specimen registry / runbook with the UTC timestamp,
   the exact command, and the evidence; the schedule file's header
   (`rendered-at`, `spec-v1`) is the router-side record.

Owner-visible effects to state in your report: what the window was, what it
is now, which days changed, and whether the device has internet *right now*.

## 10. Troubleshooting

| Symptom | Meaning / fix |
|---|---|
| `a deadman is armed … retry shortly` | Another change is mid-flight (or a deadman from a failed run is counting down). It clears within 300 s. Do not work around it. |
| `/tmp has N KB free; 1024 KB needed` | The router's tmpfs is full — fw4's own state lives there. Free space on the router; a reload on a full /tmp is a gamble. |
| `fw4 check rejected the new ruleset` | Previous include restored, nothing reloaded. This is a bug in the render — report it with the dry-run file. |
| `no MAC for 'name'` | No static lease and no active lease. Add the lease, or pass `--mac`. |
| Device still online inside its window | Check: is it the same MAC (Windows "random hardware addresses" defeats MAC matching — set the NIC to use the device MAC)? A phone hotspot or a VPN is not something the router can cut. |
| `STALE` in status | DST moved the router clock — run `sync`, then install the timer (§6). |
| Counters climb but device "has no internet" | That is the schedule working. If the owner wants it back: `resume`, `extend`, or retime the window. |
| Flows skip the chain entirely | Flow offloading (not in the default config) lets established flows bypass netfilter. Do not enable it with a schedule active — or re-verify the chain first. |

## 11. Limits

- MAC-based: MAC randomization, a spoofed NIC, a VPN or a phone hotspot are
  out of scope.
- The include is a single file — one device list, one mode. The tool edits it
  atomically (`*.new` then `mv`).
- `pause`/`resume`/`extend` re-render the file; there is no runtime daemon.
- Bridge mode cannot distinguish internet from LAN (§8).

---

**Controlling this from LuCI, an HTTP API, Home Assistant and voice
assistants** — research and a validated prototype:
[docs/design/device-schedule-remote-control.md](design/device-schedule-remote-control.md).
