# NR7101 onboarding — from a bare router to working internet

**For:** someone with the same hardware (Zyxel NR7101, Quectel RG502Q-EA) who wants to reproduce what we have, without re-walking our dead ends.
**Written:** 2026-12-09. Every command below was run on hardware before being written down.
**Deep detail lives elsewhere** — this is the one-page path; each stage links to the doc that owns the subject.

> **Shareable version:** [GUIDE-CELLULAR-ROUTER.md](GUIDE-CELLULAR-ROUTER.md) is
> this same path written for an outside reader — send that one to someone who
> just bought the hardware. It carries the make-target table and an explicit
> what-is-not-proven section.

---

## What you need

| Item | Notes |
|---|---|
| Zyxel NR7101 | OpenWrt 25.12.4 (`ramips/mt7621`), modem RG502Q-EA, USB `2c7c:0800` |
| A 9eSIM (5ber/eSIM.me-class) | Physical eSIM card, slot 2. **Never remove it while powered.** |
| An eSIM activation code | **silent.link** (data-only, no KYC) or **nadanada** (~$0.94, Bitcoin/Lightning, no KYC) |
| Ethernet cable + a Linux host | The host needs `git`, `make`, `python3`, `ansible` |
| Internet on that host | **The router has no internet until Stage 3. The host's uplink does the work.** |

Two warnings before you start, both of which cost us real money and time:

- **A wrong attempt can burn your activation code.** Gate before you spend — `make esim-cold-reset` and `make esim-bogus-proof` are free and exist precisely for this.
- **Never `kill -9` an `lpac` process.** SIGKILL skips the AT channel close and orphans the logical APDU channel; afterwards the card returns `SW 6985` on the first STORE DATA *while reads still succeed*. It looks like a dead card. It isn't.

---

## Stage 0 — get the repo and prove the tooling

```sh
git clone https://github.com/Amperstrand/conwrt.git
cd conwrt
```

```sh
make esim-check     # playbook + role parse; contacts nothing
make ecm-check      # ECM playbook parses; contacts nothing
make esim-tests     # the hardware-free suites
```

**Expect:** both `-check` targets print `OK: ... nothing was contacted.`, and `esim-tests` reports
`127 passed`. If those fail, stop — your checkout or your `ansible` install is wrong, and nothing
below will work.

---

## Stage 1 — reach the router, then prove which one it is

The factory image brings `br-lan` up at `192.168.1.1/24`. That is the unit's **default LAN
address on a direct link**, not an identity: on any shared segment the same address can belong to
some other box. Measured 2026-12-28: while the bench had no unit, `192.168.1.1` answered as a
**TollGate portal** on the house LAN (`<title>TollGate Portal</title>`, a different SSH host key).
So the literal below is only for the very first cable-in login — prove the box before you point a
`make` target at an address.

The image has **no password** on first boot over the factory config, so log in and install your
key **immediately**:

```sh
ssh root@192.168.1.1      # no password prompt on a factory image
```

Then, from your host:

```sh
ssh-copy-id root@192.168.1.1
```

Confirm the unit is the one you think it is — on a bench with several identical boxes this matters:

```sh
ssh root@192.168.1.1 'cat /tmp/sysinfo/board_name; cat /tmp/sysinfo/model; cat /sys/class/net/eth0/address'
```

**Expect** `zyxel,nr7101` (or similar), a model string and a MAC. Check the MAC against your own
record. **Only then** bind the address you proved to a variable, and use that variable everywhere
below — the snippets assume it is exported in your shell:

```sh
export UNIT=192.168.1.1       # the address you JUST proved, not a copied default
```

The failover playbook repeats that proof from the node: its first task refuses anything whose
`board_name` is not `zyxel,nr7101`, and the first line a run prints is
`unit-identity: board=... model=... address=...`. If that line names a box you did not intend,
stop — every measurement after it is about that box.

---

## Stage 2 — the eSIM, gated and free (do this BEFORE buying anything)

All of these are **free** — no card mutation, no code spent. Do them in order; each one catches a
different failure that would otherwise waste a paid attempt.

```sh
# 1. Is the card present and answering? Reads only.
make esim-gates HOST="$UNIT"

# 2. Cold re-power: proves the card comes back cleanly from a full power cycle.
#    This is the single best predictor of a successful install.
make esim-cold-reset HOST="$UNIT"

# 3. Can your host reach the SM-DP+ at all? (TLS + routing; any HTTP status passes)
make esim-dp-reach DP=rsp-3104.idemia.io

# 4. Does the pre-download protocol work end to end, with a DELIBERATELY BOGUS
#    matching ID? It must end in "Refused" — that is the PASS condition.
make esim-bogus-proof HOST="$UNIT"
```

**Expect:** gates `PASS`, cold reset `PASS` with a state sequence, `dp-reach` printing an HTTP
status (403/405 is fine — it proves TLS), and `bogus-proof` reaching
`initiateAuthentication 200 → authenticateClient 200 → Refused`.

**If `esim-dp-reach` fails with a TLS error, your host cannot reach the DP — fix that before
spending a code. Do not skip to the download.**

### The one command that spends money

There is **no `make` target for the paid download**, deliberately: a target is something people
type twice. Run it by hand, once, after the four gates above are green:

```sh
lpac profile download -s <sm-dp+> -m <matching-id> -i <imei>
```

Get `<imei>` on the router (`uqmi -d /dev/cdc-wdm0 --get-imei`) — but only if nothing else holds the
QMI device; check first. `<sm-dp+>` and `<matching-id>` come from your activation code; nadanada
issues them at `rsp-3104.idemia.io`.

**The consumption rule:** a failure *before* `getBoundProfilePackage` leaves the code usable.
After it, assume the code is **spent**. This is the point of no return — which is why Stages 2's
gates exist.

Then confirm the profile is installed and enabled:

```sh
make esim-relay HOST="$UNIT" ARGS='profile list'
```

**Expect** your profile listed as `enabled`. If it says `disabled`, enable it before Stage 3.

---

## Stage 3 — the cellular data path (one command)

```sh
make ecm-wan HOST="$UNIT"
```

This switches the modem's USB composition to ECM, creates a DHCP WAN interface on `usb0`, adds it
to the WAN firewall zone, and **asserts on the node** that an address, a default route and real
traffic exist. The play's own report is not the evidence — the assertion is.

**Expect** the run to pass with the traversal from `--check` earlier, and then:

```sh
make ecm-status HOST="$UNIT"
```

**Expect:** `usb0` with a `192.168.225.x` address, a `default via 192.168.225.1 dev usb0` route,
and `2 packets transmitted, 2 received`.

If it fails, undo cleanly and investigate — do not leave the unit half-configured:

```sh
make ecm-rollback HOST="$UNIT"
```

---

## Stage 4 (optional) — a second uplink over 2.4 GHz

The NR7101's radio can run a **STA uplink and an AP at the same time** on one channel
(`#channels <= 1`). We use a phone hotspot or a nearby AP as a second, independent path.

Two hard-won details:

- **Do NOT use bare `wifi` or `wifi up`.** Those are `network.wireless down` → reload → up, and they
  destroy and rebuild *every* vif. On our unit that produced no interface at all.
  Use a targeted reload instead: `ubus call network reload`.
- **Give the second leg a worse (higher) metric** than the primary, or traffic will keep preferring
  a dead leg. We measured exactly this: with a spent cellular plan at metric 10 and a working STA at
  metric 20, `ip route get 1.1.1.1` still chose the dead leg.

```sh
uci set wireless.sta=wifi-iface
uci set wireless.sta.device=radio0
uci set wireless.sta.mode=sta
uci set wireless.sta.ssid='<your-ssid>'
uci set wireless.sta.encryption=psk2
uci set wireless.sta.key='<your-psk>'
uci set wireless.sta.network=wwan
uci commit wireless

uci set network.wwan=interface
uci set network.wwan.proto=dhcp
uci set network.wwan.device=phy0-sta0
uci set network.wwan.metric=20
uci commit network

uci add_list firewall.@zone[1].network=wwan     # or clients cannot use this leg
uci commit firewall
fw4 reload
ubus call network reload
```

**Verify** rather than assume:

```sh
ip -4 addr show phy0-sta0 | grep inet
ip route | grep '^default'
ip route get 1.1.1.1          # which leg does it ACTUALLY choose?
ping -c 3 -I phy0-sta0 1.1.1.1
```

---

## Stage 5 — verify you are done

```sh
make ecm-status HOST="$UNIT"
```

Plus the two things `ecm-status` cannot tell you:

- **The node's own internet:** `ssh root@$UNIT 'ping -c 3 1.1.1.1'`
- **A LAN client's internet:** point a laptop at an NR7101 LAN port and browse. Nothing substitutes
  for this — a working router is not the same as a working gateway.

### Heads-up: the LAN is silent by default

Our units run **DHCPv4 and RA disabled on `br-lan`** on purpose, so the router never competes as a
DHCP server on a shared segment. **Clients must be configured statically** (address in
`192.168.1.0/24`, gateway `192.168.1.1`) unless you deliberately turn DHCP back on.

This is a design decision, not a fault. If you want plug-and-play, enable DHCP on `br-lan` — but
know that you are changing the design, and scope it to the interface you mean.

---

## One-page command summary

```sh
# 0 — tooling (free)
make esim-check && make ecm-check && make esim-tests

# 1 — reach the unit, prove the box, then export UNIT=<proven address>
ssh-copy-id root@192.168.1.1

# 2 — free gates, in order (NO code spent)
make esim-gates       HOST="$UNIT"
make esim-cold-reset  HOST="$UNIT"
make esim-dp-reach    DP=rsp-3104.idemia.io
make esim-bogus-proof HOST="$UNIT"

# 3 — the paid step (manual, once, after all four gates pass)
lpac profile download -s <sm-dp+> -m <matching-id> -i <imei>
make esim-relay HOST="$UNIT" ARGS='profile list'

# 4 — the data path (one command)
make ecm-wan    HOST="$UNIT"
make ecm-status HOST="$UNIT"
```

**Rollback:** `make ecm-rollback HOST="$UNIT"` restores the previous USB composition and removes
the WAN config. It does not touch your eSIM profile.

---

## Traps that cost us real time

| Trap | What actually happens |
|---|---|
| `kill -9` on `lpac` | Orphans the logical APDU channel; later writes fail `SW 6985` while reads succeed. Looks like dead hardware. |
| `wifi up` / bare `wifi` | Tears down and rebuilds every vif. Produced no interface at all on our unit. Use `ubus call network reload`. |
| Second uplink at a *lower* metric | Traffic keeps using the broken leg. `ip route get` tells you the truth. |
| `dev usb0` in a route check | Matches the *subnet* route, which exists as soon as a lease lands. Anchor on `^default`. |
| Two DHCP clients on one netdev | Address churn that reads as a modem fault. Check `ps w \| grep "[u]dhcpc"` — and note `grep -c udhcpc` counts itself. |
| `apk search` returning nothing | Often a truncated/missing index, not a missing package. Try `apk update` first, then a direct URL. |
| A `default route` with no traffic | The gateway answering is not the internet working. Ping past it. |

---

## Where the deep docs live

| Topic | Doc |
|---|---|
| The full on-ramp, three SIM modes | `docs/nr7101/NR7101-ZERO-TO-DATA.md` |
| eSIM end to end, and the dead ends | `docs/NR7101-ESIM-PLAYBOOK.md` |
| What the paid nadanada flow looks like | `docs/nr7101/NADANADA-NR7101-PLAYBOOK.md` |
| Pins, hashes, why each version | `docs/nr7101/PINNED-STACK.md` |
| What replicators get wrong (read before debugging) | `docs/nr7101/REPLICATOR-NOTES.md` |
| The WWAN stack decision | `docs/adr/ADR-0014-wwand-cellular-layer.md` |
| The cellular/multi-WAN roadmap | `docs/roadmap/nr7101-cellular-roadmap.md` |

---

## Honest scope

- Stages 0–3 are **bench-proven on our unit**, including real client traffic through cellular NAT.
- The 2.4 GHz uplink (Stage 4) works — we measured 5/5 pings at 21 ms through it — but a clean
  *client-side* proof of failover is **not yet done**; that is tracked on the roadmap.
- **wwand** is the strategic stack (`ADR-0014`) but is not yet adopted on hardware; ECM is what
  Stages 3 uses and stays the documented fallback.
- We have only done this on **one unit**. Treat "works on mine" as strong evidence, not a guarantee
  on yours.
