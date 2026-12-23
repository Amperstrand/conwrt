# openwifi-harvest — open-AP uplink harvesting with verified failover

**Problem**: you want any working open WiFi to be an automatic fallback
uplink — but "open" tells you nothing about whether it actually passes
traffic (captive portals, dead uplinks, client-isolation APs all look the
same to a scan).

**What this does** (host-side, NetworkManager):

```
scan → find open APs with no profile yet
     → probe each: [safe switch] → [real-traffic verdict] → [always restore]
     → WORKS          → whitelist: autoconnect profile at FALLBACK priority
     → CAPTIVE/PARTIAL → pending:   kept for manual decision
     → FAIL           → blacklist: autoconnect off, record kept
```

The result is **verified failover**: your primary AP keeps its higher
autoconnect priority and wins while it's up; the moment it drops,
NetworkManager fails over to a *proven* open AP — not a gamble.

## Files

| file | role |
|---|---|
| `openwifi-harvest.sh` | the loop: discover → probe → classify → record. `--dry-run` lists candidates, `--rescan` forces a fresh scan |
| `openwifi-probe.sh` | the single-AP probe: the safe switch machinery (see below) |
| `wifi-known-ssids.sh` | helper: SSIDs of all existing wifi profiles (idempotency filter) |

## The safe-switch machinery (why the probe can't strand you)

Every probe, in order:

1. **Backstop first**: a systemd timer force-restores the primary profile
   at **+150s** — even if the probe script, the shell, and the AI session
   all die mid-test, the host self-heals.
2. **Profile is created with `autoconnect no`** — the open AP can never
   win a reconnect race on its own.
3. **Association + DHCP is NOT proof** (the house rule): the verdict is a
   real round-trip — WAN ping (1.1.1.1) **and** HTTPS 200 (example.com).
   Captive portals get their own verdict (HTTP redirect detected), not a
   false FAIL.
4. **Always restores** the primary profile at the end, then disarms the
   backstop.

## Priority tiers (the failover semantics)

| profile | priority | role |
|---|---|---|
| primary (e.g. `mt3000-mgmt`) | 100 | wins while up |
| `openwifi-<SSID>-wh` | 10 | automatic verified fallback |
| `openwifi-<SSID>-bl` | autoconnect off | never tried again (record kept) |

Records land in `/tmp/opencode/openwifi-harvest/{whitelist,blacklist,pending}.tsv`
(`BSSID|SSID|timestamp|verdict`).

## Live proof (2026-12-23)

First run found one open AP (`Fast`, 82% signal). The probe switched to
it: full L3, WAN ping ok, HTTPS 200 → **WORKS** → whitelisted at
priority 10. The primary kept the route (priority 100); re-runs are
idempotent (0 unprofiled open APs). The session survived the probe
window by design — the switch-back completes before the verdict file is
even read.

## Router side: use travelmate, not this

For OpenWrt **routers** (tollgate-style open-AP uplink), the established
framework is **travelmate** (`opkg/apk install travelmate`): it does this
whole pattern natively — open-AP scanning, captive-portal login hooks,
per-AP blacklisting with retry schedules, multi-radio — and it is what
conwrt's `TravelmateProfile` configures. Host-side harvesting (this tool)
and router-side uplink management (travelmate) complement each other:
harvest on the laptop you carry, travelmate on the routers you deploy.

## Env knobs

- `WIFI_IF` (default `wlp59s0`) — the wifi interface
- `PRIMARY` (default `mt3000-mgmt`) — the profile the backstop restores
