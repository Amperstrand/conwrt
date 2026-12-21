# LTE5388-M804 remote SIM over a cross-host SSH relay (wwand-rsim borrower)

**Status: PROVEN end-to-end 2026-12-13** — twice: a live session and an
unattended cold boot. A Zyxel LTE5388-M804 (OpenWrt 25.12.6, Quectel EG12-EA)
carried real internet traffic over a SIM seated in another router:
`ping -I wwan0 8.8.8.8` 0% loss, DNS resolution, an HTTP fetch, an IPv4 /32
with a default route — and the same again after a plain `reboot`, with no
hands.

This extends `docs/nr7101/NR7101-RSIM-LENDING.md` (router-to-router lending
over one Ethernet management VLAN) to the case where **the borrower cannot
reach the donor directly**: here the borrower's only neighbor is a relay
host, and the donor sits a VLAN away behind a jump host. Everything
borrower-side is the same stack (wwand + wwand-rsim + the modem's UIM
Remote); the new parts are the relay, its host-side gates, and the borrower
modem's own UIM Remote switch.

Reader flavor pairing is **cross-compatible**: the borrower ran wwand
`1.10.0_pre61` + `wwand-rsim 0.1.1_p26` against a donor on wwand `pre60` +
`p24` — the same `rsim-card` 0.1.1 protocol on both ends.

## Topology

```
 borrower LTE5388-M804                 donor (any wwand router, e.g. NR7101)
 EG12-EA: UIM Remote client            modem holds the card (radio parked
 wwand + rsim reader                     while lending)
   |                                        ^
   | dbclient -p <port>                     | forced command on the donor:
   v                                        |   rsim-card --serve 'wwand:*'
 <relay host> :<port> --- ssh -L ---> <jump host> ---> donor:22
 (the borrower's only neighbor)         (its sshd dials the donor's
                                          zone-scoped link-local)
```

The SSH session inside the tunnel is **end-to-end borrower→donor**: the
donor's dropbear does the authentication, and its restricted
`authorized_keys` line enforces the serve command. The relay and jump hosts
only forward TCP; no routing or firewall state changes on them beyond one
reversible, documented listener pinhole on the relay host.

## Borrower UCI (the reader)

```
config wwand_modem 'wwmodem_auto'
	option path 'platform/1e1c0000.xhci/usb2/2-1'
	option rsim_reader 'ssh:root@<relay-host>:wwand:wwmodem_auto'
	option rsim_ssh_port '<port>'
	option rsim_ssh_key '/etc/wwand/rsim/id_dropbear'

config interface 'wwan0'
	option proto 'wwand'
	option device 'wwan0'
	option modem 'wwmodem_auto'
	option apn '<the card's apn>'
	option pdp_type 'ipv4'
	option auto '1'
```

The reader key — on the borrower, `wwandctl rsim ssh-key root@<relay-host>`
creates `/etc/wwand/rsim/id_dropbear` in the format matching the ssh the
plugin will run (dbclient on OpenWrt) and prints the **restricted
authorized_keys line** for the donor:

```
command="rsim-card --serve 'wwand:*'",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding ssh-ed25519 <key>
```

Append it verbatim to the donor's root `authorized_keys`. The plugin invokes
the reader as `ssh -T -y -K 15 -p <port> -i <key> root@<relay-host>` in the
dropbear flavor (`-y` accepts the donor's host key on first use; `-K 15`
keepalives end the session when the card is gone).

## The relay launcher (on the relay host, unprivileged user)

```sh
#!/bin/bash
# SIM-lending relay: forward <bind>:<port> through <jump-host> to the donor's
# dropbear. Idempotent start; `stop` kills ONLY the pid in our pidfile.
set -u
PIDF="$HOME/rsim-relay.pid"; LOG="$HOME/rsim-relay.log"
DONOR='[fe80::<donor-link-local>%<jump-host-iface>]'
case "${1:-start}" in
  stop)   [ -f "$PIDF" ] && { kill "$(cat "$PIDF")"; rm -f "$PIDF"; }; exit 0 ;;
  status) [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null \
              && { echo "RUNNING pid=$(cat "$PIDF")"; exit 0; }
          echo "NOT-RUNNING"; exit 1 ;;
esac
[ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null && { echo already-running; exit 0; }
setsid nohup ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 \
  -o ServerAliveCountMax=3 -o BatchMode=yes \
  -L <bind-address>:<port>:"$DONOR":22 <jump-host> >>"$LOG" 2>&1 </dev/null &
P=$!; sleep 2
kill -0 "$P" 2>/dev/null && ss -tln | grep -q ":<port> " \
  && { echo "$P" > "$PIDF"; echo "STARTED pid=$P"; } \
  || { echo "FAILED"; tail -5 "$LOG"; exit 1; }
```

Zone-scoped link-locals work as forward targets: with `-L`, the jump host's
sshd dials `fe80::…%<iface>` itself, so the donor can live on a VLAN the
borrower (and even the relay host) cannot reach.

## The two host-side gates (both silent when missed)

1. **Firewall on the relay host.** A default-deny INPUT policy silently
   drops the borrower's connects to the relay port — dbclient hangs with
   **no output at all** (no banner, no error: the SYN dies). Open the scoped
   pinhole, the same pattern every DUT-facing listener on such a host uses:

   `ufw allow in on <iface> from <borrower-subnet> to any port <port> proto tcp`

   A control test **from the relay host itself does not exercise the path**
   (it never crosses INPUT from the DUT segment) — always test from the
   borrower.
2. **The relay is a lane-scoped rig**: it dies with the relay host. Stage it
   as the launcher above (on-disk script, pidfile, log) and re-arm it rather
   than assume it. Nothing on the borrower or the donor needs re-arming —
   both reconnect on their own.

## The modem-side gate: UIM Remote on the borrower

The EG12-EA must have its own UIM Remote switch on before it will consume a
remote card — one command, one modem reset:

```
wwandctl rsim enable --reset
# /nv/item_files/modem/uim/remote/uim_remote_service_enable: 00 -> 01
```

Until then the daemon parks the modem in SIM_BLOCKED with "the modem does
not offer UIM Remote" and retries harmlessly. The switch persists across
reboots. (The donor needs the same switch for the *lending* direction — see
the NR7101 lending doc.)

## Bring-up order that worked

(For the borrower's stack install and its three traps — the deleted `wan`
section, the orphaned uqmi processes, the netifd proto registration — see
`LTE5388-M804-BRINGUP.md`; they all apply here too.)

1. Donor: card in the modem, wwand running, UIM Remote on, the restricted
   key line appended, radio parked automatically while lending.
2. Relay: launcher up, listener bound, **firewall pinhole open**.
3. Borrower: `wan` (proto qmi) deleted, orphaned uqmi killed, netifd
   restarted, wwand stack installed, `wwandctl rsim ssh-key`, modem +
   interface UCI committed, `wwandctl rsim enable --reset`, restart the
   wwand daemon.
4. Watch `wwandctl status`: `remote SIM … in use by the modem · N commands`
   (the count climbs — the modem polls the card), `INTERFACE wwan0 state
   CONNECTED`.

Positive control for the whole donor path, run from the relay host with a
*second* restricted key that is not the borrower's:

```
ssh -p <port> -i <control-key> root@<own-address> 'echo test'
# must be REFUSED by the forced command:
#   rsim-card --serve: not a wwand-rsim command: echo test —
#   this key is for wwand-rsim only
```

That one refusal proves tunnel, authentication and the serve guard in a
single shot — and it does not touch the card.

## Footguns beyond the NR7101 lending doc

1. ufw default-deny on the relay host drops the relay port silently (above).
2. netifd does not rescan `/lib/netifd/proto` at runtime — restart netifd
   after installing wwand, or the interface runs as proto "none".
3. The dead proto-qmi `wan` leaves hung uqmi children holding
   `/dev/cdc-wdm0` — kill them by exact pid.
4. `uci commit` + immediate `ifup` races netifd's async config reload —
   call `ubus call network reload` yourself, then `ifup`.
5. The borrower modem needs `wwandctl rsim enable --reset` (above).
6. `libusb-1.0-0` needs `libatomic1` on mipsel — stage it in the same apk
   transaction.
7. Start (or restart) the wwand daemon only after netifd knows the
   wwand-proto interface, else netifd loops on `no_such_context`.
8. An eSIM refresh over the remote UIM link can fail mid-flight; the daemon
   self-recovers in ~5 min. Do not power-cycle the router through it.

## Verification that counted

```
wwandctl status            # READY · remote SIM in use · INTERFACE CONNECTED
wwandctl slots             # slot 1 [active] (physical slots read absent)
ping -c 3 -W 3 -I wwan0 8.8.8.8
nslookup openwrt.org
uclient-fetch -q -O /tmp/t.html http://example.com
```

…plus the cold-boot proof: `reboot` the borrower and expect all of the above
back with no hands (~5 min on this modem). The EG12-EA displays the remote
ICCID and IMSI correctly (unlike the RG502Q's stale-IMSI quirk in the NR7101
doc); the ICCID, the climbing APDU command count and the donor's "lends its
card" line are the reliable identity signals on both modems.

## Recovery matrix (measured on this rig)

| Event | Observed |
|---|---|
| borrower `reboot` | zero-touch: the full chain back in ~5 min (one eSIM-refresh wobble self-recovered on the way), traffic re-proven |
| relay path loss (tunnel killed) | helper exit noticed within seconds (the reader ssh runs 15 s keepalives); the plugin parks the modem's radio **before** the modem is told ("its remote SIM goes away — switching its radio off first"), retries back off 10→20→40→80 s, the modem stays READY |
| relay path restored | the next retry reconnects (~85 s here), card re-offered, radio handed back, re-registered, context CONNECTED; traffic re-proven |
| donor power loss | NOT tested on this rig — the donor's modem re-enumeration is the risky row; needs its own session with the donor's recovery ladder at hand |

The donor side matches the wwand-rsim design on hardware: radio parked for
the whole lend, "lends its card" in its status, the card goes home when the
proxy session ends — a dropped SSH link included.

## Rollback

- Borrower: `wwandctl rsim disable` (UIM Remote off), `/etc/init.d/wwand
  stop`, revert the network UCI (the reader options and the interface
  section).
- Donor: `/etc/init.d/wwand stop` ends lending (the radio stays parked
  until attach); remove the restricted key line.
- Relay: launcher `stop`; close the firewall pinhole
  (`ufw delete allow …`).
