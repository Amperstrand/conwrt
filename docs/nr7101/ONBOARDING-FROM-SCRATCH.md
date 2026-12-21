# NR7101 from scratch — flash an eSIM and get the router to data

For someone with the same hardware starting from nothing. Every command here
was run against a real unit; where something is unproven it says so.

**Target:** Zyxel NR7101 (OpenWrt 25.12.4, kernel 6.12.87, `mipsel_24kc`,
Quectel **RG502Q-EA** modem). Different modem = different answers; stop and
check `ATI` first.

---

## One command to check, one to apply

```sh
git clone https://github.com/Amperstrand/conwrt.git && cd conwrt

make bootstrap      HOST=<unit-ip>    # READ-ONLY: proves toolchain + unit   (~2 min)
make bootstrap-apply HOST=<unit-ip>   # brings up the cellular WAN          (~3 min)
```

`bootstrap` changes **nothing**. It checks python3/ansible/ssh, parses both
playbooks, verifies SSH works and the board really is `zyxel,nr7101`, reports
flash headroom, reads the SIM and datapath state, and runs the hardware-free
test suites. Run it first — it is the cheapest thing that can tell you you are
on the wrong unit or missing a dependency.

`bootstrap-apply` runs `bootstrap` again, then configures the cellular WAN and
reads the result back **from the node**. It reports `ok=N failed=0` from the
play and that is *not* the evidence — the read-back is.

`HOST` is required with no default, deliberately: a default address is a
default unit, and on a bench of identical boxes that configures the wrong one.

---

## Prerequisites

| Need | Why | Check |
|---|---|---|
| SSH key auth to `root@<unit>` | everything runs over it | `ssh -o BatchMode=yes root@<unit> true` |
| `python3`, `ansible-core`, `ssh`, `curl` | the playbooks and probes | `make bootstrap` checks these |
| OpenWrt ≥ 25.12 on the unit | uses `apk`, not `opkg` | `cat /etc/openwrt_release` |
| ~10 MB free on `/overlay` | binaries; 7 MB is tight but enough | `df -k /overlay` |

If SSH does not work yet, the serial console is the way in — 115200 8N1 is
**wrong** on this model; it is **57600**. See `docs/nr7101/` and conwrt's
`AGENTS.md` ("Verify Serial Baud Rate From Source").

---

## Part 1 — Flash the eSIM

### What you need

An eSIM **activation code** from a provider. Two that work with this flow:

- **nadanada** — pay-per-GB, `esimc_1GB_7D_…` style bundles, SM-DP+
  `rsp-3104.idemia.io`. Expires (7/30 days).
- **silent.link** — DATA.PLUS, Telenor NO, **never expires**, top-up any
  amount. SM-DP+/code/confirmation code on the order page. Cheaper per GB and
  no expiry, which matters if the SIM sits idle.

The code looks like `LPA:1$<sm-dp+ host>$<matching id>` or is given as three
separate fields. **Treat it like cash** — see the warning at the end.

### Never skip these free gates

An activation code is spent on a *successful* download. A failed attempt at the
wrong stage usually costs nothing, but you cannot tell which stage you are at
without these:

```sh
make esim-gates-dry-run HOST=<unit>          # read-only: card state, APDU path
make esim-cold-reset   HOST=<unit>           # re-powers the eUICC (REQUIRED before a paid attempt)
make esim-dp-reach     DP=rsp-3104.idemia.io # free: any HTTP status passes
make esim-bogus-proof  HOST=<unit>           # free: full pre-BPP protocol with a FAKE id, expect "Refused"
```

`esim-bogus-proof` is the important one. It proves transport, TLS, the GSMA
certificate chain and the protocol **end to end** while deliberately failing at
the final step. If that passes, a real code is a defensible bet rather than a
guess. If it fails, fix that first — you have lost nothing.

`esim-cold-reset` matters because a wedged card is invisible to every read: a
stale logical channel looks exactly like dead hardware. Re-powering the eUICC
clears it. Skipping this step is how a code gets lost on a healthy card.

### The install

```sh
make esim-relay HOST=<unit>             # prove the relay path answers
```

Then install with lpac on the unit driven through the host-side relay (the
router has no WAN until a profile is installed, so it cannot reach the SM-DP+
itself — the relay is a prerequisite, not an optimisation):

```sh
# activation code staged 0600 on the unit, never on a command line
make esim-relay HOST=<unit> ARGS='profile download -a <LPA string>'
```

**Do not** `kill -9` lpac — it orphans the logical channel and the next run
sees `6A81`/`6999`. SIGTERM only, and leave ~10 s between invocations.

Expect roughly:

```
es10b_get_euicc_challenge_and_info   code:0
es9p_initiate_authentication         ok
es10b_load_bound_profile_package     ok
profile list                         -> your ICCID, state enabled
```

### Verify, from the card

```sh
make esim-relay HOST=<unit> ARGS='profile list'
```

You want your ICCID with `state: enabled`. Not the provider's dashboard — the
card.

---

## Part 2 — Get data flowing

Two supported paths. **wwand is the recommended one** (see
`docs/adr/ADR-0014-wwand-cellular-layer.md`).

### Path A — wwand (recommended)

```sh
make bootstrap-apply HOST=<unit>
```

Verify:

```sh
ssh root@<unit> wwandctl status
```

```
MODEM wwmodem_auto  (Quectel RG502Q-EA, ncm, ?)
  state       READY
  SIM         imsi … iccid 8935…
  network     nadanada (262/03), roaming, LTE
  apdu        at
  datapath    auto → cdc_ether
INTERFACE wwan0  (netdev wwand0)
  state       CONNECTED
```

**`CONNECTED` is not proof of internet.** Check the netdev, not the daemon's
lifetime counters:

```sh
ssh root@<unit> 'cat /sys/class/net/wwand0/statistics/rx_bytes; ping -c3 -W4 -I wwand0 1.1.1.1'
```

> **Trap that cost a session:** `wwandctl status` reports `data down 830232483
> bytes` — that is the **modem's lifetime**, accumulated across every session
> ever. The per-session figure is `/sys/class/net/<netdev>/statistics`. Reading
> the daemon's number as "this session" makes a dead link look busy.

### Path B — ECM (the fallback)

```sh
make ecm-check  HOST=<unit>   # parses, contacts nothing
make ecm-wan    HOST=<unit>   # switches modem composition, re-enumerates, asserts traffic
make ecm-status HOST=<unit>   # read-only read-back
make ecm-rollback HOST=<unit> # back to the previous composition
```

ECM gives you `usb0` with DHCP and needs no daemon. Keep it working — it is the
documented way back if wwand misbehaves.

---

## The two failures that look identical and are not

**Registered, `CONNECTED`, and 100% packet loss.** The two causes:

1. **Zero SIM balance.** The carrier accepts the attach and silently drops
   data. Check the provider:
   ```sh
   python3 tools/nadanada/nadanada-quota.py --iccid <iccid> --json
   # {"usedMB":1000.0,"totalMB":1000.0,"remainingMB":0.0,"bundleActive":false,...}
   ```
   `bundleActive:false` + `remainingMB:0` = exhausted. Nothing on the router
   will fix this.

2. **Wrong APN.** On this unit the answering APN is **whatever the carrier
   assigned** — `AT+CGDCONT?` showed context 1 with an **empty** APN and the
   carrier supplying `mobile.sky`. Do not assume `data.esim`: check what is
   actually there before rewriting it.

To tell them apart: `ping` the first hop. If the modem's own gateway answers
and the internet does not, it is entitlement or routing, not the radio.

---

## Pitfalls that cost real time

- **`opkg` does not exist** on 25.12 — it is `apk`.
- **`scp` needs `-O`** — dropbear has no sftp-server.
- **AT port contention.** Once wwand runs it holds the AT ports; a second
  reader gets interleaved fragments that look like garbage, not an error. Use
  `wwandctl`, not AT, while the daemon is up.
- **`AT+QCFG="usbnet"` is the composition.** `0` = QMI (no `usb0` will ever
  appear, and **nothing reports an error**), `1` = ECM. It is an AT command,
  not a sysfs file — there is no `usbnet` file in sysfs.
- **No `CFUN=1,1`.** Use `--uim-power-off/on` or a host power cycle.
- **Read state back from the node.** A playbook's `ok=N` is a self-report.

---

## Handle the activation code like cash

- Never put it in a command line (it lands in shell history and `ps`).
- Stage it in a `0600` file **on the unit**, and have the remote shell read it.
- Never paste it into a chat, an issue or a commit.
- If one leaks, treat it as spent and ask the provider to reissue.
- An install **that fails before the download** does not usually consume it —
  but you cannot prove that from the dashboard alone. Check the card.

---

## What is proven, and what is not

Honest status from the reference unit (2026-12-09):

- ✅ eSIM **install** — profile installed, enabled, survives reboot, registers
- ✅ **wwand** drives the modem; `wwandctl status` reports `CONNECTED`
- ✅ **ECM** path proven carrying real traffic (ping/DNS/HTTPS through cellular NAT)
- ⚠️ **Data on a funded SIM** was proven on ECM. On wwand the link reaches
  `CONNECTED` with a `/32` and zero throughput — consistent with an exhausted
  bundle, **not yet proven with a funded SIM**. If you have balance and see
  this, report it: it would be a real wwand datapath bug on this hardware.
- ❌ **Not tested on a second unit.** Everything above is one router.
