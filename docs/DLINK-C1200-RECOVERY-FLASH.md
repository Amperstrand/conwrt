# D-Link COVR-C1200 A1 — recovery flash over the loader's own TCP server

Scope: **D-Link COVR-C1200 A1** (ath79, QCA9563, 16 MB NOR). Species-level,
like the rest of this tree: bench rigs, addresses of operator hosts and unit
identities live in the private bench project, not here.

This unit is **not** the one-request server class of
`DLINK-RECOVERY-FLASH-RUNBOOK.md` (COVR-X1860 A1). That runbook's hard rules
are about a uIP server that answers exactly one request; the C1200 bootloader
runs a different stack (the GPL's `qca-legacy-uboot` tcp patches, "tinytcp")
with the opposite habits — several requests per session are fine, a second
*upload* is not. Read this page for this species; read that one only for the
parts about images, ASU and keys.

Evidence: the GPL sources (`package/qca-legacy-uboot/patches/102-add-tcp.patch`,
`120-tcp-html.patch`, `201-tcp-led-blink-timer.patch`), the OpenWrt device
submission (commit `ee69f81ca503`), and one unit on a bench (2026-12-18): a
full flash from the recovery loader with a paced raw-socket uploader, plus
rehearsals of the loader's session behaviour around it.

**Status of the Rust path.** `conwrt recovery-flash` is proven against a
loopback stand-in that follows the GPL's session rules line by line. Its
first run against a real unit is **pending**: rehearse with `--dry-run`, and
expect the first hardware run to be the experiment that confirms or corrects
the trigger shapes below.

---

## 1. What the loader does

One TCP socket on port 80, **one connection at a time**. It comes up when the
unit is powered on with the reset button held, at `192.168.0.50`, with no
DHCP server (the client needs a static `192.168.0.x/24` address, `x != 50`).

| Request | What the loader does |
|---|---|
| `GET /` | serves the boot page (1177 bytes: a form posting to `upgrade.cgi`, field `firmware`) |
| `GET /bgb.jpg` | nothing (no page, no change of state) |
| `POST /upgrade.cgi` | receives the body, checks it, keeps it if the check passes |
| anything else | acknowledges and closes |

Three rules decide everything that follows (all three read from the patch,
all three rehearsed on the unit):

1. **The write starts when the session closes with an accepted image.** The
   state machine reaches `SCLOSE` from exactly two places: `LASTACK` on the
   acknowledgement of its FIN, and `FINWT2` on *any* packet. Nothing else
   flashes — not a FIN while data is still expected, not a reset.
2. **A reset aborts; it never flashes.** An RST puts the socket back to
   `LISTEN`; the accepted image, if there is one, stays in RAM (read from
   the patch; rehearsed on the unit only without an image).
3. **Five seconds of silence put the socket back to `LISTEN`.** The idle
   timer is re-armed by every packet in either direction, in every state.

And one rule the sources do not state, paid for on the unit:

4. **One upload per recovery session.** The loader takes one `POST` per
   boot into recovery. Observed: a second `POST`, minutes after a first one
   that a client-side gate had cut short, was answered with a 942-byte
   page ("Firmware Invalid") in 2 s and wrote nothing. A partial upload
   counts. A retry means a power-cycle first.

An accepted upload is answered with a 1355-byte page ("Upgrade
successfully!") after a 9.4-second pause, then the loader sends its FIN on
the upload connection and waits in `FINWT2` (for at most five seconds) —
from then on any packet on that connection, our FIN included, starts the
write. The image is in RAM
until then: a power-cycle discards it and the unit is simply back in
recovery, untouched.

## 2. What starts the write

| Connection shape | Loader state reached | Starts the write? |
|---|---|---|
| New connection: `GET /bgb.jpg` with the FIN in the **same segment** (`TCP_CORK`) | `LASTACK`, then our kernel's ACK | **Yes — proven on the unit** |
| New connection: `GET /`, read to EOF, then our FIN | `FINWT2`, then our FIN | By the state machine; rehearsed on the unit in a fresh session. In a session left by an interrupted upload the page dance does not start (a pure ACK is answered with a bare ACK) |
| New connection: request, then the FIN in a later segment | `FINWT1` → `CLOSING` → `TIMEWT` | Never |
| Our FIN alone while the loader still expects data | `FINWT1` | Never |
| Our FIN on the upload connection after the success page | `FINWT2` | By the state machine (rule 1) — the last resort of the automatic ladder, not tried on the unit |
| RST | `ABORT` → `LISTEN` | Never (rule 2); the accepted image stays |
| five seconds of silence | timer → `LISTEN` | Never |

`conwrt recovery-flash` walks them in that order (`--trigger auto`, the
default): `lastack`, then `dance`, then the FIN on the upload connection —
each one watched for the unit going dark. `--trigger lastack` or `--trigger
dance` sends that shape and nothing else; the upload connection then ends
with an RST, never with a FIN nobody is watching.

That holds for a run that is interrupted, too. Every socket the command
opens is created abortive (`SO_LINGER` 0) and sends its FIN only through a
named call — the `lastack` shape, the dance's close, the last rung's
`shutdown`. The close that nobody decided (Ctrl-C, a closed terminal, a
dropped future: the kernel closes for the process) is therefore an RST. In
the loader's packet handler the reset check comes before the state switch,
so such a session ends in `ABORT`, never in an unwatched `SCLOSE`.

## 3. Image

The loader wants the **signed `factory.bin`** — OpenWrt's image wrapped in
D-Link's envelope, first bytes `SHRS`. This model has no `recovery.bin`.
Never flash an image for the COVR-X1860 or any MT7621/NAND board: different
SoC, different flash layout.

`conwrt recovery-flash` refuses to run without the sha256 the image is
supposed to have, and checks the envelope before the first packet.

## 4. Procedure

1. **Identify the unit** (label, MAC OUI `0C:B6:D2`, model id
   `dlink-covr-c1200-a1`). Power is USB-C 5 V; a PoE port shows nothing.
2. **Get `factory.bin` and its sha256** (a release image, or an ASU build).
   Bake the current fleet key and the rogue-DHCP settings into an ASU image:
   a default image runs a DHCP server on its LAN.
3. **Arm**: power off, hold the reset button, power on while holding, keep
   holding until the recovery LED pattern shows, release. Give the client a
   static address on `192.168.0.0/24`.
4. **Rehearse** — no packet leaves:

   ```sh
   conwrt recovery-flash --model dlink-covr-c1200-a1 \
       --image openwrt-*-dlink_covr-c1200-a1-squashfs-factory.bin \
       --sha256 <sha256 of that file> --iface <client interface> --dry-run
   ```

5. **Flash**: the same command without `--dry-run`; type `flash` at the
   prompt (or pass `--yes`). `--setup-link` puts the client address and a
   host route on the interface for the run and takes them off afterwards
   (needs `CAP_NET_ADMIN`); without it the link must already be addressed.
   What it finds in place it uses and leaves alone — an address, a route,
   or the neighbor entry it wanted — and it prints what it added, so an
   interrupted run can be undone by hand. `--expect-ip <addr>` waits for
   the new firmware afterwards; what the run added stays until that wait
   is over, so the check can use it.

6. **Wait about 2.5 minutes.** The unit goes dark one second after the
   trigger, its link comes back after about 85 s, OpenWrt answers after about
   150 s. This is *not* the X1860's 25-minute dual-image boot.

Exit codes: `0` the write started; `1` stopped at the prompt; `2` a gate or
transport failure; `3` the loader refused the image; `4` the loader accepted
it but no trigger took; `5` started, but `--expect-ip` did not answer in
time.

### After the flash

- A default image answers on `192.168.1.1` with **root and no password**,
  and with a DHCP server running. Connect it to an isolated segment, install
  a key, and turn password authentication off before it goes anywhere else
  (dropbear accepts an empty password until the root password is set).
- On the first boot the overlay is a temporary RAM filesystem for roughly 80
  seconds (`jffs2 not ready yet, using temporary tmpfs overlay` in the
  kernel log). Anything configured before the switch may be lost: wait for
  an uptime above 90 s.
- The device submission advises a factory reset after a flash from stock
  firmware, so that OpenWrt restores its UCI defaults.

## 5. Timings (one unit, client on a WiFi link)

| Step | Measured |
|---|---|
| upload, 16 MB in 512-byte segments, one ACK each | 89–98 s |
| typical acknowledgement of a segment | a few milliseconds |
| slowest acknowledgement (client-link retransmissions, about 100 per upload) | 1.5 s |
| verdict after the last ACK, image accepted | 9.4 s, then the 1355-byte success page |
| verdict after the last ACK, session already used | 2 s, then the 942-byte "Firmware Invalid" page |
| loader listening again after its last packet | within 5 s |
| trigger → link down | ~1 s |
| trigger → link up | ~85 s |
| trigger → OpenWrt answering | ~149 s |

The uploader's timeouts come from these: 10 s per segment, 75 s for the
final acknowledgement, 30 s for the response.

## 6. When it goes wrong

| What you see | What it means | What to do |
|---|---|---|
| upload stops mid-way, transport error | the session is spent (a partial upload counts) | power-cycle into recovery, then `--ack-power-cycled` with the next flash |
| "Firmware Invalid" after 2 s | this session already took an upload (rule 4) | power-cycle into recovery, `--ack-power-cycled` |
| "Checksum validation failed" or "Update failure" | the loader checked the image and refused it | check the image is this model's `factory.bin`; power-cycle, `--ack-power-cycled` |
| the command is interrupted after "upload accepted" (Ctrl-C, a closed terminal) | nothing was triggered: the connection ended with a reset and the loader aborted the session (section 2) | as for exit 4 — `--trigger-only` once the loader listens again, or power-cycle into recovery and `--ack-power-cycled` to abandon the session. Take off what `--setup-link` said it added |
| exit 4: armed, no trigger took | the image is accepted and still in RAM | once the loader listens again: the same command with `--trigger-only`. Or power-cycle to abandon the session |
| exit 5: started, no answer at `--expect-ip` | the write was triggered; the unit is rebooting or has a different address | find the unit (`192.168.1.1`, link-local IPv6) before doing anything else |

The session marker (`$XDG_STATE_HOME/conwrt/recovery-<server ip>.used`)
encodes rule 4: it is written when the upload starts, says `ARMED` once the
loader accepts, and is cleared only by a confirmed flash or
`--ack-power-cycled`. Delete it by hand only when you know the unit was
power-cycled.

## 7. Not known yet

- The trigger shapes beyond `lastack` have the state machine and loopback
  tests behind them, not the unit. `lastack` is first in the ladder for
  that reason.
- Whether the bootloader answers ARP for its recovery address on every
  link (it did on the bench link). `--neigh-mac <addr>` pre-seeds a
  neighbor entry where it does not; the loader answers ARP as
  `00:aa:bb:cc:dd:ee`, the same on every unit of the model.
- The recovery LED pattern, and whether a serial console exists on this
  board. No serial door is documented for the model.
- The idle timer's behaviour across a slow client link: with about 100
  retransmissions per upload on WiFi the loader still took the image, but
  a link that stalls for five seconds will end the session.
