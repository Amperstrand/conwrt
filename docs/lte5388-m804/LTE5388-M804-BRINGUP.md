# LTE5388-M804 cellular bring-up — from a fresh OpenWrt flash to a managed modem

**Status: PROVEN 2026-12-13 on OpenWrt 25.12.6 (ramips/mt7621, mipsel_24kc).**
The flash path (stock → zycast → initramfs → sysupgrade) is documented by the
zyxel-zycast campaign in `docs/zycast/lte5388-m804-report.md` and the zycast
handbooks; this page starts where that ends: a permanent OpenWrt install,
point-to-point cabled to a management host, modem never talked to.

- The device runs the upstream **LTE5398-M904** image (same board; the zytrx
  header is rebuilt for the LTE5388-M804 model id `0x05030808`), so
  `/tmp/sysinfo/board_name` reports `zyxel,lte5398-m904`. Model-identity
  checks must not treat that as a mismatch.
- Access in this bring-up: point-to-point Ethernet to a management host
  (device br-lan `192.168.1.1/24`, host `192.168.1.2/24` on a dedicated
  interface). Substitute your own addresses.
- **Rogue-DHCP discipline**: before the device shares any segment, set
  `dhcp.lan.ignore='1'`, `dhcp.lan.ra='disabled'`,
  `dhcp.lan.dhcpv6='disabled'` and read the values back. On a point-to-point
  seat the defaults are already quiet.

## Modem facts in one paragraph

Quectel **EG12-EA** (LTE Cat 12), USB `2c7c:0512`, `/dev/cdc-wdm0` (stock
`qmi_wwan` + netdev `wwan0`) and `/dev/ttyUSB0-3` (AT port **ttyUSB2**, NMEA
ttyUSB1, telemetry ttyUSB3). `AT+QCFG="usbnet",0`. Full species notes:
`LTE5388-M804-MODEM-EG12EA.md`. Remote-SIM (borrowed card) recipe:
`LTE5388-M804-RSIM-RELAY.md`.

## Install the wwand stack offline (the unit has no uplink yet)

1. On a host with internet, collect the apk set for the unit's release,
   target and arch (25.12.6 / ramips-mt7621 / mipsel_24kc here) — the wwand
   feed plus the official base feed for the runtime libs. The proven set
   (version pins from the 2026-12-13 session):

   ```
   wwand-1.10.0_pre61-r1        wwand-qmi-1.10.0_pre61-r1
   wwand-rsim-0.1.1_p26-r1      rsim-card-0.1.1_p26-r1
   wwand-datapath-rmnet_nss-1.10.0_pre61-r1
   kmod-rmnet-6.12.112-r1       libusb-1.0-0-1.0.29-r1
   libatomic1-14.3.0-r5         libpthread-1.2.5-r5   librt-1.2.5-r5
   ucode-2026.07.09~b885dd0f-r5 libucode20230711-2026.07.09~b885dd0f-r5
   ucode-mod-{fs,rtnl,struct,ubus,uci,uloop}-2026.07.09~b885dd0f-r5
   ```

2. `scp -O` them to the unit's `/tmp` (dropbear has no sftp-server).
3. **Dry-run the closure first**: `apk add --simulate --allow-untrusted
   --force-non-repository /tmp/*.apk` and read the output — every dependency
   must resolve from the staged files; a "no such package" line names the one
   you are missing (`libatomic1` for `libusb-1.0-0` is the classic on
   mipsel). Only then run the same command without `--simulate`.
4. The transaction leaves the wwand init script **enabled** and a daemon
   running (idle with no modem configured — harmless). Re-verify the
   rogue-DHCP gate after the install.

## Three traps before the modem will be owned

1. **Delete the stock `wan` section** (`proto qmi`, device `/dev/cdc-wdm0`):
   wwand blocklists devices owned by another interface section; `proto none`
   is not enough (same as the NR7101 lending footgun). Back up
   `/etc/config/network` first.
2. **Kill the orphaned uqmi processes**: the dead `wan` leaves hung
   `uqmi -d /dev/cdc-wdm0 …` children (uqmi has no timeout). They hold the
   QMI device and starve wwand — its log shows `control SYNC unanswered` and
   `failed in alloc_dms: timeout`, and the modem cycles ABSENT↔INIT forever.
   Find them with `ps w | grep uqmi` and kill **by exact pid**.
3. **Restart netifd once**: netifd scans `/lib/netifd/proto/` at boot only,
   and `wwand.sh` arrived after boot. Until `/etc/init.d/network restart`, a
   `proto 'wwand'` interface silently runs as `"proto": "none"` (see
   `ifstatus <iface>`) and `wwandctl up <iface>` answers `no_such_context`.
   After the netifd restart, also (re)start the wwand daemon so it sees the
   interface.

## UCI (local-SIM baseline; remote SIM adds the reader — see the relay doc)

```
config wwand_modem 'wwmodem_auto'
	option path 'platform/1e1c0000.xhci/usb2/2-1'

config interface 'wwan0'
	option proto 'wwand'
	option device 'wwan0'
	option modem 'wwmodem_auto'
	option apn '<your apn>'
	option pdp_type 'ipv4'
	option auto '1'
```

No `mux`/`mux_id` on this modem: the datapath is `raw_ip` on the qmi_wwan
parent (the daemon says so itself: "rmnet needs mux channels and none are
configured — plain raw-IP parent, no QMAP negotiated"). Bring the interface
up with an explicit `ubus call network reload` (do not trust the async
post-commit reload) followed by `ifup wwan0`.

## Verification that counted

```
wwandctl status        # MODEM … state READY, INTERFACE wwan0 CONNECTED
ifstatus wwan0         # up: true, proto: wwand, ipv4-address, default route
ping -c 3 -W 3 -I wwan0 8.8.8.8
nslookup openwrt.org
uclient-fetch -q -O /tmp/t.html http://example.com
```

With a local SIM this is the whole story. With the remote-SIM reader of the
relay doc, the same verification set applies after the lending chain comes
up — and survives a plain `reboot` unattended.
