# WDS repeaters (a 6 GHz backhaul pair, declaratively)

How conwrt turns a spare OpenWrt AP into a repeater for an existing
network: a WDS (IEEE 802.11 4-address) link on a dedicated radio carries
the bridge, the client radios rebroadcast the house SSIDs with the same
keys, and the whole desired state is a `profile.v1` file.

Field-proven 2026-12-20 on an EX5700 pair (gangap + gangap-ext, OpenWrt
25.12.6, mediatek/filogic): ~514 Mbit/s AP→repeater and ~669 Mbit/s
repeater→AP over the 6 GHz backhaul at HE80, −51 dBm, one WDS station
bridged into `br-lan` on each side. Evidence: conwrt-bench
`data/bench/gangap-ext-20261220/`.

## The pair

| Side | File | What it declares |
| --- | --- | --- |
| repeater | `examples/profile.v1/wds-repeater.toml` | backhaul STA (`mode=sta`, `wds=1`) on the spare radio, rebroadcast APs on the client radios, `lan1` as an isolated static mgmt door, DHCP client on the bridge, dnsmasq bound to `lo`, DHCP/RA/DHCPv6 off |
| AP | `examples/profile.v1/wds-backhaul-ap.toml` | a fragment: the same SSID/key as `mode=ap`, `wds=1` on the (usually idle) backhaul radio |

Both sides reference the same backhaul key with
`key = "secret://file/..."` — one secret file, never a value in the
profile, the plan, or a log.

## Why WDS and not 802.11s

The default `wpad-basic-mbedtls` (all our house APs) has no 802.11s mesh
support — mesh means installing `wpad-mesh-mbedtls` on production APs.
WDS needs no packages anywhere, and for a fixed AP↔repeater pair it is
the same L2 bridge. Revisit mesh only if a third node must relay traffic
between two other nodes (mesh forwarding; WDS is strictly 1 hop).

## The discipline (order matters — the two commits cannot be atomic)

The link's width/channel are **AP-authoritative**: the STA follows
whatever the AP beacons, and a STA-side change is inert until the AP
moves. Therefore:

1. **Repeater first, behind a revert timer.** Snapshot the CURRENT
   (known-good) wireless config and arm the self-revert BEFORE applying
   the profile — an armed-after-the-fact timer would restore the new,
   possibly failing configuration, and a severed management channel
   leaves no way to arm it at all:
   `cp /etc/config/wireless /tmp/wl-good; setsid sh -c 'sleep 150; cp
   /tmp/wl-good /etc/config/wireless; wifi reload' &`, then apply the
   repeater profile, and kill the timer (by PID — `pkill` is missing on
   stock busybox) only once the new state is verified. (No `nohup` on
   stock busybox; `setsid` survives the SSH session.)
2. **AP second.** The AP is reachable through its own client radios even
   when the backhaul is down, so it can always be reverted directly.
3. If the pair does not come up cleanly: revert the AP, let the
   repeater's timer self-revert, verify the link returns, then stop and
   report — do not experiment further on the production AP.
4. A DHCP lease for the repeater's `br-lan` MAC belongs on the segment's
   DHCP authority (the ERX for us): a **named** host section behind
   `scripts/erx_dhcp_guard.py validate`, never an anonymous
   `uci add dhcp host`. Pin the bridge MAC
   (`network.@device[0].macaddr`) if the platform assigns a random one —
   a named lease keyed to a per-boot MAC is worthless.

## Hardware findings (EX5700, mediatek/filogic, 25.12.6)

- **6 GHz allows only SAE or OWE.** `psk2`/WPA2 is not permitted on 6 GHz
  (PMF is mandatory there) — the backhaul key is an SAE passphrase.
- **HE160 needs an explicit primary; `channel auto` is what refused it
  here.** With `channel = "auto"`, ACS + HE160 left the hostapd
  interface DISABLED instead of coming up — seen twice on 2026-12-20/21
  (OpenWrt 25.12.6, mt76) and blamed on DBDC the first time (wrong
  cause). The hostapd log of that moment was not captured, so the
  mechanism is an open observation about this build, not a general ACS
  limit. With an explicit 160-capable primary (1, 33 and 65 were tested
  — the first primary of each 160 MHz block) the iface comes up at
  160 MHz while the 2.4 GHz radio keeps serving on the same MT7916 DBDC
  chip: four staged hops and one full `wifi reload` (all three radios
  restarting together — the closest emulation of a boot short of a
  reboot), 2026-12-21. Measured with the two units in one room:
  514/669 Mbit/s (AP→STA / STA→AP) at HE80; AP→STA 514/306/207 at
  HE80/HE40/HE20. Across a house, one 6 GHz link at about −77 dBm,
  paired 60 s points on primary 1: HE80 ≈225/225 Mbit/s (STA→AP / AP→STA)
  with a loaded maximum of 72 ms; HE160 225/331 with 34 ms; 0
  retransmissions in both. After the full reload the STA transmitted at
  160 MHz as well: 297–302 Mbit/s up in the next two points (the first
  point after it read 266 with an uplink burst of 199 segments). Over a
  6 h daytime soak the uplink median was 223 against 223 for HE80 at
  night, the downlink median 320 against 224, the loaded maximum equal
  by median (32.5 against 32 ms), and 9 of 24 points carried an uplink
  retransmission burst (428–504 segments in four) against 0 of 21 — time
  of day not excluded. **Not proven: HE160 through a boot.** Run the
  reboot test before relying on it for a link you are managed over.
- The width ladder scales cleanly; width changes need only the AP side
  (see AP-authoritative above) — each change costs one re-association
  window: 3–13 s with a fixed primary and `wifi up <radio>` (median 4 s
  over 57 hops); with ACS (`auto`) the earlier estimate was ~15–30 s of
  link loss, an estimate and not a measurement. On OpenWrt 25.12 (seen
  on the EX5700) `wifi reload <radio>` ignores its argument and reloads
  every radio; `wifi up <radio>` is the form that really is scoped (one
  radio). An in-service channel switch on the AP (hostapd's
  `switch_chan`, which the stations follow) was refused in the one try
  made — cause not investigated — so treat every change as a restart. A
  fixed primary skips the ACS window altogether.
- The 5 GHz rebroadcast on a DFS channel (e.g. 100) adds ~60 s of
  radar-scan silence after every boot — same as any DFS AP.
- The repeater needs no extra packages; the `iperf3` used for the
  evidence is optional and leaves no service behind.
- **One BSSID under two SSIDs across the pair (#1278).** Found
  2026-12-20: the repeater's 2.4 GHz AP beaconed the address the other
  AP's 5 GHz interface uses. Each unit derives its interface addresses
  from its own base address and nothing compared the two — no interface
  carried a `macaddr`. Both examples now pin a locally administered
  `macaddr` on each AP interface (different on every unit); **that pin
  has not been run on the pair yet.** `conwrt profile check --neighbors
  <scan.txt>` reads the live BSSIDs and a scan of the segment and names
  any address seen twice (`docs/PROFILE-V1.md`, "BSSID uniqueness").

### The 6 GHz backhaul sweep, species facts (2026-12-21, 62 points, #1287)

A WDS/4addr pair sweeping every 6 GHz block at 20/40/80/160 MHz plus one
5 GHz channel (both units same image, country NO). Method: all changes
staged, never committed, one `wifi up <radio>` per hop; an on-unit lease
watchdog reverts staged wireless changes if the runner stops renewing —
the safe way to sweep a link you are not managed over. Facts not already
above:

- **6 GHz PHY, country NO**: 24 enabled 20 MHz channels (1..93 step 4,
  5945–6425 MHz), 23 dBm, no DFS/CAC on 6 GHz. HE160 supported, HE320
  NOT (`he_oper_chwidth` 0/1 only; no 320 in the phy caps). 5 GHz:
  36–48 @ 23 dBm, 52–64 and 100–140 DFS, 149–173 @ 13 dBm.
- **Where a 4addr peer's counters live**: `iw station dump` on the AP
  must be run on `phy1-ap0.sta` — the per-peer interface hostapd creates;
  `phy1-ap0` itself lists no station.
- **`tx retries` equals `tx failed` in `iw station dump` (mt76)** — do
  not read it as a retry count. Station counters reset at every
  re-association; only a pre/post pair inside one association is a
  delta.
- **Idle asymmetry worth a driver look**: in one idle minute the AP sent
  153 frames to the 4addr STA and 25 were never acknowledged (16 %);
  the STA sent 20 and lost none. Under load 3–9 % both ways. The lost
  share is AP→STA and not load-induced. Unproven hypothesis: frames the
  4addr STA does not ACK.
- **Thermal**: AP 59→65 °C over an hour of hopping at 23 dBm, repeater
  47→49 °C; no step or throttle seen.
- **Across the house at −77/−78 dBm (HE160, night)**: 186–228 / 201–226
  Mbit/s TCP up/down; 0 retransmits in 23 of 29 points; UDP at 60 Mbit/s
  lost 1 packet in 29 points; idle RTT 0.7–1.1 ms; loaded RTT max
  20–64 ms (median 37); `tx failed`/`tx packets` 6–18 % and failed ==
  retries (the marker above). A single iperf3 stream: 160 Mbit/s at
  40 MHz, 80–120 at 20 MHz.

## The first contact order (bench-proven)

1. Flash/prepare the repeater, cabled to the host (its `lan1`).
0. **Prove the management auth is real**: after first SSH, read
   `logread | grep dropbear | tail -1` — a fresh flash has a blank root
   password and *openssh will "succeed" on it without any key*
   (`Auth succeeded with blank password`). Install the fleet keys,
   set `PasswordAuth='off'`, restart dropbear, and only proceed once the
   log reads `Pubkey auth succeeded` (see
   `docs/lessons/2026-12-20-blank-password-fresh-flash.md`).
2. `conwrt profile apply --profile wds-repeater.toml --execute` (the
   mgmt door keeps the session alive through the network reshape).
3. Apply the AP-side fragment to the main AP.
4. Verify the pair (`iw dev` on both: STA connected, `4addr: on`, the
   dynamic `phy?-ap0.sta?` interface in `br-lan`), then verify L3 (the
   repeater's DHCP lease, ping the gateway, resolve a name), and that no
   address is beaconed twice on the segment (`conwrt profile check
   --neighbors`, with a scan taken from the other unit).
5. Only then enable/move clients — a rebroadcast BSSID with no backhaul
   is a black hole clients will roam into.
6. Reboot the repeater once before walking away: the lease, the
   backhaul association, both APs **and the `Pubkey auth succeeded`
   line** must all come back on their own.
