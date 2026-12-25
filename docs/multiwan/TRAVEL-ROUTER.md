# The travel router: one box, any uplink, one route writer

Written 2026-12-25, after bringing a GL.iNet GL-MT3000 (OpenWrt 25.12.7) up as a
travel router by hand and measuring every step. This page is the recipe and
the evidence; `ROADMAP.md` says where it goes next and why.

A travel router has to work anywhere: hotel Ethernet, a rented flat's WiFi, a
phone on a USB tether. It has two radios and three possible uplinks, and it
must pick an uplink by itself, keep a management door open, and offer clients
one network name that does not collide with whatever network it is standing
in. The MT3000 at home is the walking example: its uplink candidates were two
SSIDs of the house (one per band) and an Android phone on USB.

## What the box does

- **One route and health writer.** `conwrt multiwan` renders an mwan3
  `hot_standby` policy: Ethernet, then WiFi, then the USB tether. Nothing
  else on the box touches routes. This follows the audit gate in #1297 / #100
  S2 ("one route/mark writer") — the earlier `mt3000-ssid-gate` daemon also
  rewrote default routes and was retired from the unit the same day.
- **The best WiFi uplink wins, the other radio serves the clients.** Both
  candidate STAs are brought up at once, one per radio, each is measured, and
  the faster one stays. The client networks go on the radio that is left.
- **Two client networks.** `Internet` carries the house password, so devices
  that already know it just work; `mt3000-mgmt` is the management door and is
  always on. Neither name collides with the house's own `2` and `5`.
- **The losing candidate is kept, disabled.** It is there for the picker to
  re-evaluate when the winner fails.

## The radio trade-off

With one radio per band, a WiFi uplink and the client APs cannot both have
the 5 GHz radio unless they share it.

| uplink on | clients on | clients get | uplink gets |
|---|---|---|---|
| 5 GHz | 2.4 GHz only | a 2.4 GHz link | the fast path |
| 2.4 GHz | 5 GHz only | a 5 GHz link | the slow path |
| 5 GHz, shared radio | both bands | 5 GHz (airtime shared with the uplink) and 2.4 | the fast path, about halved |

The recipe below takes the first row, which is what was asked for. The third
row is the better default for a travel router whose clients are laptops and
phones; it costs uplink airtime and is the one OpenWrt handles with a
shared-radio STA + AP (the `wifi_shared_radio` option in `net-roles`). It is a
configuration choice, not a different mechanism.

## The recipe (manual, verified 2026-12-25)

Do this once by hand to learn the box; the conwrt profile that reproduces it
is roadmap phase P2. Two independent doors first: the wired LAN, and the
management SSID.

1. **Back up on the router** (`tar czf /root/etc-config-<date>.tar.gz /etc/config`,
   mode 0600). It holds keys; it never leaves the box.
2. **Both candidates up, one per radio.** A STA section on each radio, each on
   its own logical interface, joined to the `wan` firewall zone, with the
   5 GHz STA pinned to one BSSID of its AP so the radio keeps one channel.
   Reuse the PSK that is already on the box rather than typing it again
   (`uci set wireless.<sta>.key="$(uci get wireless.<ap>.key)"`), and never
   echo it. Priority for now is static: Ethernet metric 10, WiFi 20, USB 30.
3. **Reload the firewall.** This is the step that is easy to miss: fw4 builds
   its zone device sets when it (re)loads. An interface added to a zone with
   `uci commit firewall` alone is rejected by `handle_reject` — the symptom is
   a LAN client getting nothing while the router itself is fine. Check with
   `nft list chain inet fw4 forward | grep -o 'iifname {[^}]*}'`.
4. **Measure each uplink from its own interface.** mwan3 marks
   router-originated traffic too, so a `curl --interface <dev>` against a
   member that is not the policy's first choice is steered elsewhere and
   fails. Pause it (`/etc/init.d/mwan3 stop`), measure, start it again, and
   confirm its rules are back. A 25 MB download and a 5 MB upload for a few
   seconds each is enough to rank candidates.
5. **Apply the layout.** Disable the losing STA, move the management AP to the
   free radio, create the `Internet` AP there, remove the networks that collide
   with the local ones, `wifi reload`.
6. **Render the policy** with `conwrt multiwan apply` (below) rather than by
   hand. It backs up the previous config, writes a managed-section manifest,
   and `conwrt multiwan rollback` undoes it.
7. **Verify from a client**, not from the router: pin one target through the
   box from a wired client, check which public address it leaves by, and take
   the primary uplink away to see the policy move and come back.

```toml
backend = "mwan3"
active_policy = "hot_standby"
mmx_mask = "0x3F00"

[[uplinks]]
name = "wan"        # Ethernet WAN port
family = "ipv4"
track_ips = ["1.1.1.1", "8.8.8.8"]
metered = false

[[uplinks]]
name = "wwan5"      # WiFi STA uplink on the 5 GHz radio
family = "ipv4"
track_ips = ["1.1.1.1", "8.8.8.8"]
metered = false

[[uplinks]]
name = "usbwan"     # Android USB tether
family = "ipv4"
track_ips = ["1.1.1.1", "8.8.8.8"]
metered = true

[[policies]]
name = "hot_standby"
  [[policies.members]]
  uplink = "wan"
  metric = 1
  [[policies.members]]
  uplink = "wwan5"
  metric = 2
  [[policies.members]]
  uplink = "usbwan"
  metric = 3
```

The interface names are the ones this box already had (`wan`, `usbwan`) plus
the STA interface created in step 2; `docs/multiwan/examples/triple-uplink.toml`
is the same shape with generic names.

## What was measured

Measured from the router, each uplink on its own interface, mwan3 paused:

| uplink | signal | download | upload | latency |
|---|---|---|---|---|
| WiFi, 5 GHz | −64 dBm | 273 Mbps | 127 Mbps | ~3 ms |
| WiFi, 2.4 GHz | −45 dBm | 111 Mbps | 8.7 Mbps | ~3 ms |
| Android USB tether | — | 24.9 Mbps | 5.1 Mbps | ~38 ms |

The 5 GHz uplink wins on throughput even though the 2.4 GHz signal is 19 dB
stronger: signal strength is not a usable proxy for capacity, which is why the
picker measures instead of sorting by RSSI.

Through the finished box, from a wired client, over the 5 GHz uplink:
**298 Mbps down, 164 Mbps up**, leaving by the same public address as the
house. Failover with the policy live: taking the WiFi uplink away moved
`hot_standby` to the USB tether at **+32 s** (with a different public address
on the client), and restoring it moved back at **+75 s** (the tracker's `up`
count is 8 rounds at 5 s). The row is in `TESTED.md`.

## What bit

- **A second route writer.** The first version of this box ran a hand-written
  probe daemon beside mwan3. Two writers deleting and replacing default routes
  is the thing the audit forbids, and it was on the box for two days.
- **The firewall's device sets.** Step 3. A client got nothing for ten minutes
  while every check on the router itself passed.
- **The test host's own default route.** A `wifi reload` restarts the router's
  dnsmasq, the test laptop renewed its wired lease, and the router under test
  became the laptop's default gateway (Ethernet metric 100 beats WiFi 600). The
  laptop that drives the experiment was suddenly a client of the thing it was
  changing. Pin the wired profile's route metric high (`nmcli con mod
  <wired-profile> ipv4.route-metric 20100 && nmcli dev reapply <dev>`) and
  check `ip route get 1.1.1.1` before and after.
- **A blackhole rule wider than intended.** Dropping all router-originated
  egress on the uplink for a failover test also dropped the router's upstream
  DNS. Scope such rules to the probe addresses.

The full list, with the rules that came out of it, is in
`docs/lessons/2026-12-25-mt3000-uplink-gate.md`.

## What is still manual

Everything above was done over SSH and is committed in UCI, so it survives a
reboot and a power cycle; the power cycle itself has not been run as a test
yet. What does not exist yet in conwrt:

- a preset that performs steps 2 to 6 from one config;
- the picker as a daemon: re-measure at boot and when the active uplink fails,
  with a hold-down so it does not flap;
- "Internet SSID only while an uplink is healthy" as a consumer of the
  policy's state, with the management SSID always on;
- a measured or configurable priority. Today it is fixed: Ethernet, WiFi, USB.

These are phases P1 and P2 of `ROADMAP.md`.

## Related

- `docs/multiwan/README.md` — the `conwrt multiwan` command and backends.
- `docs/multiwan/TESTED.md` — what is verified, where, and how to reproduce.
- `docs/multiwan/PHYSICAL-TEST-PLAN.md` — the physical scenario matrix.
- `docs/MT3000-SSID-GATE.md` — the retired daemon, and why.
