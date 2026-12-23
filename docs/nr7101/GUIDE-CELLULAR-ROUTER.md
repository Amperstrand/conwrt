# Zyxel NR7101 as a cellular router: from bare box to working internet

*Written 2026-12-09. Every command here was run on real hardware before it was
written down — but read the [honesty section](#what-is-not-proven) at the end
before you buy anything.*

The NR7101 is a Zyxel outdoor 5G CPE running OpenWrt. Out of the box it is a
locked-down ISP device. This is how to make it a normal OpenWrt router with a
working eSIM data path, and how to reproduce it in two commands.

---

## The short version

```sh
git clone https://github.com/Amperstrand/conwrt.git
cd conwrt

make bootstrap       HOST=<router-ip>   # READ-ONLY: proves toolchain + unit
make bootstrap-apply HOST=<router-ip>   # brings up the cellular WAN
```

That is the whole thing, assuming the SIM already has a profile on it. If it
doesn't, see [flashing a SIM](#stage-2--put-a-data-profile-on-the-sim) first.

`bootstrap` changes **nothing**. Run it first — it is the cheapest way to find
out you are missing a dependency or talking to the wrong box.

> `HOST` has no default on purpose. A default address is a default router, and
> on a bench of identical boxes that is how you configure the wrong one.

---

## What you need

| Item | Notes |
|---|---|
| Zyxel NR7101 | OpenWrt 25.12.x, `ramips/mt7621`, `mipsel_24kc`, Quectel RG502Q-EA modem |
| A physical eSIM (9eSIM / 5ber / eSIM.me class) | In slot 2. **Never remove it while powered.** |
| An eSIM activation code | [silent.link](https://silent.link) (data-only, no KYC, never expires) or nadanada (~€1, Lightning, 7-day expiry) |
| Linux host + Ethernet cable | Needs `git`, `make`, `python3`, `ansible-core`, `curl` |
| Internet **on the host** | The router has none until stage 3 — your laptop's uplink does the work |

### Hardware facts worth knowing before you start

- **Serial console is 57600 8N1, not 115200.** Most Zyxel gear is 115200; this
  one is not. Getting this wrong costs an hour.
- **The modem is on `ttyUSB3`** for AT commands on this unit (not `ttyUSB2`).
- **The overlay is ubifs.** This matters if you later want to run software that
  `mmap`s a database — jffs2 cannot, ubifs can.
- **Overlay is small.** ~7.5 MB free on a stock unit. Plan for it.

---

## Stage 1 — Get shell access

If SSH already works (`ssh root@<router-ip>`), skip to stage 2.

Otherwise use the serial console: **57600 8N1**, 3.3 V. Get a root shell, set a
password, and your SSH will work from then on.

First thing after you get in, set the clock — a router that has been unplugged
for months boots with a wrong clock, and TLS will fail in confusing ways:

```sh
date -u -s "2026-12-09 12:00:00"
/etc/init.d/sysntpd restart
```

> `ntpd -q` alone fails across a large clock skew with `Alarm clock`. Set the
> date first, then let the daemon keep it.

---

## Stage 2 — Put a data profile on the SIM

This is the part that eats activation codes if you rush it. **Do the free gates
first.** They exist so that a failure costs you nothing.

### The free gates — run all four before spending a code

```sh
make esim-gates-dry-run HOST=<router-ip>    # read card state, writes nothing
make esim-cold-reset    HOST=<router-ip>    # re-power the card (REQUIRED before a paid attempt)
make esim-dp-reach      DP=rsp-3104.idemia.io   # free: any HTTP status passes
make esim-bogus-proof   HOST=<router-ip>    # free: full protocol, FAKE code, must say "Refused"
```

`esim-bogus-proof` is the important one. It drives the entire download protocol
against the real server with a deliberately invalid code, and expects a refusal.
If it passes, transport, TLS, the GSMA certificate chain and the protocol are
all proven — and *then* spending a real code is a bet, not a guess.

### Why `esim-cold-reset` is not optional

A wedged eUICC is invisible to every read. A stale logical channel looks
exactly like dead hardware: reads succeed, and the first write returns
`SW 6985`. Power-cycling the card clears it. Skipping this is how a code gets
lost on a perfectly healthy card.

### Then install

```sh
make esim-relay HOST=<router-ip> ARGS='profile list'   # expect an empty list
# stage the activation code in a 0600 file on the router, never on a command line
make esim-relay HOST=<router-ip> ARGS='profile download -a <LPA string>'
make esim-relay HOST=<router-ip> ARGS='profile list'   # expect YOUR ICCID, state enabled
```

Verify from the **card**, not from the provider's dashboard.

### Two rules that cost real money

1. **Never `kill -9` lpac.** SIGKILL skips the channel close and orphans the
   logical APDU channel. Everything then fails with `6985` while *reads still
   work* — it looks like a dead card. It isn't. Use SIGTERM.
2. **Leave ~10 seconds between lpac invocations.** Back-to-back runs contend on
   the channel.

---

## Stage 3 — Bring up data

Two supported paths. `wwand` is the recommended one; ECM is the fallback.

### wwand (recommended)

```sh
make bootstrap-apply HOST=<router-ip>
ssh root@<router-ip> wwandctl status
```

You want `state CONNECTED` and a named SIM.

> **`CONNECTED` is not proof of internet.** `wwandctl status` shows byte
> counters that are the **modem's lifetime totals**, accumulated across every
> session ever — a dead link looks busy. The per-session figure is
> `/sys/class/net/wwand0/statistics/rx_bytes`. Check that, and ping.

### ECM (the fallback)

```sh
make ecm-check  HOST=<router-ip>   # parses, contacts nothing
make ecm-wan    HOST=<router-ip>   # switches composition, asserts traffic
make ecm-status HOST=<router-ip>   # read-only read-back
make ecm-rollback HOST=<router-ip> # back to the previous composition
```

ECM gives you `usb0` with DHCP and needs no daemon. Keep it working — it is the
way back if anything else misbehaves.

---

## Stage 4 — Prove it, don't assume it

```sh
make ecm-status HOST=<router-ip>
```

You are looking for an address, a default route, and 0% packet loss. A
playbook reporting `ok=N failed=0` is the playbook's self-report — the
read-back is the evidence.

Then prove a **client** can use it. Statica/ manually configure a laptop:

```
IP 192.168.1.50/24   gateway 192.168.1.1   DNS 1.1.1.1
```

and check DNS, ping, and an HTTPS fetch all work through the router.

> The NR7101's LAN DHCP is deliberately **off** by default. It is a routed
> gateway, not plug-and-play. Turn DHCP on only if you want that.

---

## The make targets

Everything above, as commands.

| Command | What it does | Cost |
|---|---|---|
| `make bootstrap HOST=x` | Prove toolchain, playbooks, unit identity, flash headroom, SIM state; run test suites. **Writes nothing.** | free |
| `make bootstrap-apply HOST=x` | `bootstrap` + configure the cellular WAN + read back | free |
| `make esim-check` | Prove the eSIM role and inventory parse; contacts nothing | free |
| `make esim-gates-dry-run HOST=x` | Read every card gate, writes nothing | free |
| `make esim-gates HOST=x` | Install the pinned bundle if absent, then read gates | free |
| `make esim-cold-reset HOST=x` | Gates **including** the card re-power | free |
| `make esim-dp-reach DP=x` | Prove the SM-DP+ answers from your host | free |
| `make esim-bogus-proof HOST=x` | Full pre-download protocol with a fake code; expects "Refused" | free |
| `make esim-relay HOST=x ARGS='…'` | Run lpac on the router through the host relay | depends on ARGS |
| `make esim-preflight HOST=x` | The full download verdict (host-side; re-powers the card unless `COLLECT_COLD_RESET=0`) | free |
| `make esim-tests` | The hardware-free test suites | free |
| `make ecm-check` | Prove the ECM playbook parses | free |
| `make ecm-wan HOST=x` | Configure the ECM WAN, assert traffic | free |
| `make ecm-status HOST=x` | Read cellular WAN state from the node | free |
| `make ecm-rollback HOST=x` | Restore the previous USB composition | free |

Only the actual profile download costs money. Everything else is free, and most
of it is read-only.

---

## Troubleshooting — the failures that look alike and aren't

**Registered, `CONNECTED`, and 100% packet loss.** Two causes, and they are
indistinguishable without checking:

1. **Zero balance.** The carrier accepts the attach and silently drops data.
   `{"usedMB":1000,"totalMB":1000,"bundleActive":false}` means exhausted —
   nothing on the router fixes that.
2. **Wrong APN.** On our unit the answering APN was whatever the carrier
   assigned, and PDP context 1 was **empty**. Check `AT+CGDCONT?` before
   rewriting anything.

Telling them apart: ping the first hop. If the modem's own gateway answers and
the internet doesn't, it's entitlement or routing — not the radio.

**`SW 6985` on the first write, but reads work.** Stale logical channel from a
killed process. Re-power the card (`make esim-cold-reset`). Not dead hardware.

**"No `usb0` will ever appear, and nothing reports an error."** The modem
composition is `AT+QCFG="usbnet"`. `0` = QMI only, `1` = ECM. It is an AT
command, **not** a sysfs file — there is no `usbnet` file anywhere in sysfs.

**AT commands return garbage.** Once a connection manager is running it owns
the AT ports, and a second reader gets interleaved fragments that look like
corruption. Use `wwandctl`, not raw AT, while the daemon is up.

**Package install fails with `rc=127`.** OpenWrt 25.12 uses `apk`, not `opkg`.

---

## What is NOT proven

Being precise, because it matters:

- **wwand on a funded SIM is untested by us.** The link reaches `CONNECTED` and
  registers, but our test SIM ran out of balance before we could prove traffic
  through it. ECM *was* proven end-to-end (DNS, ping, HTTPS 200 through
  cellular NAT).
- **One unit only.** Everything here is a single NR7101. "Works on other
  people's hardware" is a reasonable expectation, not a measurement.
- **No second carrier tested.** Ours roams on `data.esim`.

If you hit the `CONNECTED`-with-no-traffic case on a SIM that *has* balance,
that is a real bug — please report it.

---

## Why not just install TollGate on it?

If you found this post while looking for a payment gateway: the NR7101 can run
`tollgate-wrt`, but **not with the default build.**

- The payload is 20 MB uncompressed; a stock unit has ~7.5 MB free.
- A `upx-ultra-brute` build is 5.34 MB and *would* fit — but no such build is
  published for `mipsel_24kc` (only for ARM).
- All seven dependencies do resolve on 25.12, including `nodogsplash`.
- No `ramips-mt7621` device has been validated running it yet.

And the economics: this router's uplink is a metered eSIM. Selling access from a
1 GB/€1 line leaves no margin. A toll gate wants an unmetered upstream.

If you want a gate, use a device with a bigger overlay (128 MB NAND class) as
the gate and this one as the uplink.

---

## Reference

- Repo: <https://github.com/Amperstrand/conwrt>
- Onboarding doc: `docs/nr7101/ONBOARDING-FROM-SCRATCH.md`
- The path we actually walked, dead ends included: `docs/nr7101/REPLICATOR-NOTES.md`
- Version pins and hashes: `docs/nr7101/PINNED-STACK.md`
- Decision record for the cellular layer: `docs/adr/ADR-0014-wwand-cellular-layer.md`

*Corrections welcome — especially the "this didn't work on my unit" kind.*
