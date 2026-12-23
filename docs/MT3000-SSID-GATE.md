# MT3000 uplink failover + conditional SSID gate

Status: implemented as the `mt3000-ssid-gate` use case (`scripts/use_cases/mt3000_ssid_gate.py`, Rust twin in `crates/conwrt-core/src/plan/{profiles,planners,ssid_gate_bodies}.rs`).
Live on: GL.iNet GL-MT3000, OpenWrt 25.12.7 (2026-12-23).
Scope: a connectivity-aware **automatic upstream detector** for a router with
several possible uplinks. Multi-WAN bonding and per-flow policy routing are
out of scope (see "Prior art" for the pieces that do that).

## What it does

The preset installs one procd service, `/usr/bin/mt3000-ssid-gate`, plus the
`mt3000-ssid-gate-status` wrapper. Every `interval` seconds it:

1. reads each uplink's netifd status (`up`, `l3_device`, gateway) with `ubus`;
2. probes each ready uplink **through its own device** — `ping -4 -I <dev>`
   against `probe_hosts`, then an HTTP 204 fallback with
   `curl --interface <dev>` (the fallback exists because some upstreams drop
   router-originated ICMP while forwarded traffic works);
3. debounces the result: `ok_need` consecutive good probes mark an uplink
   healthy, `fail_need` consecutive bad probes mark it unhealthy. A link that
   alternates good/bad and so never reaches either threshold is treated as
   down once it has been observed `ok_need + fail_need` times without
   resolving (flap guard) — it would otherwise stay `unknown` forever;
4. reads the live default-route metric netifd installed for that uplink and
   raises it by `down_metric_offset` while unhealthy (and removes the demoted
   route when healthy again), so netifd/kernel fail over passively and fail
   back without a reboot. The `uplinks` base metric is the fallback before a
   route exists; the demotion always targets the route netifd actually owns;
5. shows the conditional SSID (`conditional_ssid`, section `gated_section`)
   only while at least one uplink is healthy, and hides it otherwise. The
   toggle is a targeted `wifi reconf <gated_radio>`, which leaves the other
   BSSs and the other radio alone;
6. keeps a management SSID (`mgmt_ssid`, section `mgmt_section`) present and
   WPA2/WPA3-protected. The key is reused at runtime from existing UCI
   material (`mgmt_key_source`) unless the operator supplies one.

`START=18` in the init script runs the boot-safe step before the network comes
up: the conditional SSID is hidden and the management SSID is enabled, so a
boot with no uplink never advertises an SSID that cannot reach the internet.
If `/etc/config/wireless` is not present yet at that point, boot-safe logs a
warning and the daemon hides the conditional SSID on its first poll instead.

## Parameters

All parameters live under `[use_cases.mt3000-ssid-gate]` in `config.toml`
(see `config.example.toml`). Defaults:

| Parameter | Default | Meaning |
|---|---|---|
| `uplinks` | `wan:10 usbwan:20 wwan:30` | `name:base_metric`, priority order |
| `interval` | `5` | Seconds between probe cycles (2–300) |
| `ok_need` | `2` | Good probes before healthy (1–20) |
| `fail_need` | `2` | Bad probes before unhealthy (1–20) |
| `down_metric_offset` | `1000` | Metric penalty for an unhealthy uplink |
| `heartbeat_cycles` | `12` | Heartbeat every N cycles (0 = off) |
| `probe_hosts` | `1.1.1.1 8.8.8.8` | IPv4 hosts pinged per uplink |
| `probe_url` | `http://connectivitycheck.gstatic.com/generate_204` | HTTP 204 fallback |
| `probe_timeout` | `4` | `curl --max-time` for the fallback |
| `conditional_ssid` | `5` | SSID shown only while an uplink is healthy |
| `gated_section` | `ssid5` | Existing `wireless` section to toggle |
| `gated_radio` | `radio1` | Radio reconfigured on toggle |
| `mgmt_ssid` | `mt3000-mgmt` | Always-available management SSID |
| `mgmt_section` | `mgmt` | Management `wireless` section |
| `mgmt_radio` | `radio1` | Radio carrying the management SSID |
| `mgmt_network` | `lan` | Network attached to the management SSID |
| `mgmt_encryption` | `psk2` | `psk2`, `psk3`, or `sae` — never open |
| `mgmt_key_source` | `default_radio1 ssid5` | Existing sections whose key is reused at runtime |
| `mgmt_key_file` | empty | Root-only file the daemon reads the PSK from (the installer writes `mgmt_key` here) |
| `mgmt_key` | empty | Optional explicit PSK (8–63 printable ASCII); written once to a 0600 key file, never into the daemon |
| `uplink_ssid` | `2.4` | Upstream STA SSID reported by status (not configured here) |
| `uplink_section` | `wwan_sta` | `wireless` STA section reported by status |
| `boot_safe` | `true` | Hide the conditional SSID before network-up |
| `log_tag` | `mt3000-ssid-gate` | syslog tag |
| `state_dir` | `/var/run/mt3000-ssid-gate` | Runtime state directory |

The preset does not create or modify the upstream STA or the conditional AP:
it toggles the existing `gated_section` and creates/reuses the management
section. Configure the STA and APs with `[network.sta]` / `[[network.ap]]`
first, then enable this preset. `mgmt_section` and `gated_section` must be
different sections (validated), so the management SSID is never the one being
hidden.

## Status command

```sh
mt3000-ssid-gate status        # or: mt3000-ssid-gate-status
```

Prints the state file (per-uplink health, streaks, last-good time), service
state, live default routes, UCI flags for the conditional and management
sections, the configured vs actual upstream SSID, and the last ten log lines.
It never prints a key. `mt3000-ssid-gate once` runs a single probe cycle, and
`boot-safe` applies the boot-safe state by hand.

## Secrets

- Default: no PSK is embedded in the generated script. At runtime the daemon
  reads an existing `wireless.<section>.key` and writes it into the management
  section; it never logs the value. This is the recommended path.
- `mgmt_key_file`: the daemon reads a root-only file (provision it mode 0600)
  instead of, or before, the UCI key sources.
- `mgmt_key`: an explicit PSK. The installer writes it once — under
  `umask 077`, so the file is 0600 from creation — to `mgmt_key_file`, or to
  `/etc/conwrt/ssid-gate/mgmt.key` when that is unset. It is never part of the
  daemon script, the status command does not print it, and Rust `Debug`
  redacts it. Plan previews redact it (`profile.render.without_secrets`).
  The configure payload itself carries it once, as any UCI key would, so it
  must only ever live in the local, gitignored `config.toml`. Do not commit it.

## Live evidence (2026-12-23, GL-MT3000 / OpenWrt 25.12.7)

- USB tether off: the default route failed over to the WiFi STA uplink
  (metric 30); the conditional and management SSIDs stayed up. USB on: `usb0`
  healthy and metric 20 restored.
- Boot-safe start: the conditional SSID was hidden, then shown again after two
  successful polls (~5–10 s).
- `nft` output blackhole on `usb0`: the uplink went unhealthy, its metric rose
  to 1020, and host traffic used the WiFi STA route; removing the rule
  restored metric 20.
- Blackholing both `usb0` and the STA device: both went unhealthy (metrics
  1020/1030), the conditional SSID was hidden, and the management SSID stayed
  visible; removing the rules restored both routes and the conditional SSID.

Evidence logs are local under `data/cutover/` (gitignored; no keys).

## Prior art — automatic upstream detection in conwrt and OpenWrt

| Prior art | What it does | What this preset takes / leaves |
|---|---|---|
| `net-roles` (`scripts/use_cases/net_roles.py`, NR7101 lane) | Orders uplinks as netifd metrics (passive failover), and optionally installs `tollgate-mode`: a daemon that picks the active uplink by **link state only** (`ubus ... up`) and rewrites TollGate pricing; a WPS button rotates a manual override. | Same metric-first model and the same "one daemon, one state file" shape. This preset adds a **through-the-leg health probe** and a conditional SSID; it does not touch pricing. `tollgate-mode`'s `pick_active` is the natural consumer for a future health signal. |
| `mwan3` (`scripts/use_cases/mwan3.py`) | Health-checked per-flow multi-WAN with policies and sticky rules; needs iptables-nft on 24.10+ and is heavy on flash. | Confirms the probe/track-IP approach; not used because the MT3000 needs only route-metric failover plus an SSID gate, and mwan3's dependency set is unnecessary here. |
| `pbr` (`scripts/use_cases/pbr.py`) | nft-native policy routing; no probe of its own. | The NR7101 lane pairs pbr with a separate probe daemon (`ansible/roles/nr7101_failover`), the same split as here: netifd metrics for forwarding, a probe daemon for health. |
| `nr7101-failover` (`docs/nr7101/FAILOVER-PBR.md`, `ansible/roles/nr7101_failover`) | Probes through each leg (`ping -I <dev>`), requires netifd `up`, distinguishes `net`/`reach`/`link`, rewrites the policy only when the winner changes, and reports with `--status`. It also records the "state file is memory, not truth" lesson: status compares the file against live policy. | The closest sibling. This preset keeps the through-leg probe, debounce, live-route readback and a status command. It leaves pbr out because the MT3000's three uplinks already have distinct metrics and netifd fails over on metric alone; the gate only demotes unhealthy routes. The p2p "reach is undefined" case is why this preset probes internet hosts rather than a gateway. |
| `tollgate-cellular` (`scripts/use_cases/tollgate_cellular.py`) | Brings up a paid cellular uplink and hands its metric to `net-roles`. | Shows the composability rule: a preset owns its interface and lets the role/price layer consume it. The same rule should apply to a health signal. |
| `travelmate` | STA uplink selection and captive-portal handling. | Different problem: choosing an AP, not choosing among wired/USB/STA uplinks. |
| OpenWrt `netifd` metrics | Passive failover for new flows; no health check. | Used as the transport for the decision; the gate adds health and the SSID consequence. |

## Bringing this into TollGate later

The gate already produces the two things a TollGate integration needs:

1. **A machine-readable state file** — `/var/run/mt3000-ssid-gate/state`
   carries `healthy_uplinks`, `active_default`, per-uplink
   `base_metric`/`ok_streak`/`fail_streak`, and `conditional_visible`.
2. **A single decision point** — `poll_once` computes health and applies the
   metric; a pricing hook belongs there, not in a second probe loop.

The shortest path is to extend `net-roles`' `tollgate-mode` daemon (or a
TollGate-side reader) to consume this state instead of its link-only
`iface_up`: when `active_default` changes, apply the price for that uplink
type, exactly as `apply_price` does today. That keeps one probe implementation
and one state file, and avoids two daemons fighting over routes. Until then
this preset is deliberately standalone; no TollGate behaviour depends on it.

## Related

- `docs/nr7101/FAILOVER-PBR.md` — the p2p/reach/state-file lessons.
- `docs/roadmap/nr7101-cellular-roadmap.md` N1b — "pbr + a health probe".
- `scripts/use_cases/net_roles.py` — `tollgate-mode` and metric ordering.
- `docs/DEPRECATION-24.10.md`, `docs/UPGRADE-TO-25.12.md` — the MT3000 25.12.7
  qualification that this preset was live-tested on.
