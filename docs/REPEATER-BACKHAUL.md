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
- **HE160 needs an explicit primary; `channel auto` is what refuses
  it.** With `channel = "auto"`, ACS + HE160 makes hostapd take the
  iface to DISABLED instead of coming up (seen 2026-12-20 and blamed on
  DBDC — wrong cause). With an explicit 160-capable primary (1, 33, 65, …
  in 6 GHz) the iface comes up at 160 MHz while the 2.4 GHz radio keeps
  serving on the same MT7916 DBDC chip: four staged hops and one full
  `wifi reload` (all three radios restarting together — the order a boot
  takes), 2026-12-21. Measured: 514/669 Mbit/s (AP→STA / STA→AP) at HE80
  beside the repeater; AP→STA 514/306/207 at HE80/HE40/HE20; across a
  house, one 6 GHz link at about −77 dBm gave 225/225 at HE80 and 225/331
  at HE160 primary 1 (0 retransmissions, lower latency under load) — and
  only after the full reload did the STA transmit at 160 MHz as well
  (uplink 225 → 300). **Not proven: HE160 through a boot.** Run the
  reboot test before relying on it for a link you are managed over.
- The width ladder scales cleanly; width changes need only the AP side
  (see AP-authoritative above) — each `wifi reload` costs one
  ACS/re-association window (~15–30 s of link loss). On mt76 (EX5700,
  25.12.6) `wifi reload <radio>` ignores its argument and reloads every
  radio; `wifi up <radio>` is the form that really is scoped (one radio,
  a 3–13 s re-association for the link on it), and a station-side channel
  switch (CSA) is unsupported, so every change is a restart. A fixed
  primary skips the ACS window altogether.
- The 5 GHz rebroadcast on a DFS channel (e.g. 100) adds ~60 s of
  radar-scan silence after every boot — same as any DFS AP.
- The repeater needs no extra packages; the `iperf3` used for the
  evidence is optional and leaves no service behind.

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
   repeater's DHCP lease, ping the gateway, resolve a name).
5. Only then enable/move clients — a rebroadcast BSSID with no backhaul
   is a black hole clients will roam into.
6. Reboot the repeater once before walking away: the lease, the
   backhaul association, both APs **and the `Pubkey auth succeeded`
   line** must all come back on their own.
