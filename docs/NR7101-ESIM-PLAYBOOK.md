# NR7101 eSIM Playbook — OpenWrt + silent.link/nadanada on a 9eSIM, reader-free

> **Deployment counterparts:** the supported SIM modes — local 9eSIM,
> physical ice+ card, and an Android phone over Bluetooth SAP — are in
> [NR7101-SIM-MODES.md](NR7101-SIM-MODES.md). That guide owns the UCI plans,
> the phone pairing/permissions and the recovery steps; this playbook is the
> eSIM download/enable deep dive.
>
> **Provisioning order, and what transfers to another modem:**
> [ESIM-GATE-ORDER.md](ESIM-GATE-ORDER.md) states the gate order as a
> contract pinned against `tools/nadanada/nr7101-esim-gates.sh`, and names
> what a second model (for example the GL-E750) must establish before any
> paid attempt.

**The pitch:** provision a current OpenWrt image on the Zyxel NR7101, then buy
and provision eSIM profiles (nadanada $0.99, silent.link) onto a physical **9eSIM
(ECP3 eUICC)** seated in the NR7101's SIM slot — **using only the NR7101's own
modem as the smartcard reader**. No external reader, no SIM removal.

**Free profiles are production profiles, not test profiles**: the "free"
options (BetterRoaming, Speedtest Travel) are real commercial profiles with
zero data entitlement — they connect to a real tower, get a real IP, resolve
DNS, then block data transit until you buy a plan through the provider's
account/payment page. They prove the chain (card → transport → auth →
download → install → enable → attach) but don't give you internet. The
cheapest real data test is **nadanada $0.99**. See
[nr7101/NR7101-ZERO-TO-DATA.md](nr7101/NR7101-ZERO-TO-DATA.md) §Stage 4
for the full profile-source table. The
profile download + enable path is **proven end-to-end on hardware**
(nadanada, 2026-10-23); the silent.link payment→activation flow is automated
and its audit is linked below.

If you were handed this document with "with this and opencode you should be
able to provision the latest OpenWrt and get silentlink/nadanada working on a
9esim using only the card reader in the nr7101" — this is the map. Everything
below cites the exact commits that were tested and separates them from
improvements that landed since and are still pending hardware re-validation.

## Gate 0 — card state, BEFORE anything else (2026-11-24)

**Species lesson (paid for with a lost profile):** when a modem dies
mid-UIM-session, it can drive VALID destructive profile operations on the
way down — during a 2026-11 incident the dying modem executed three ES10c
DeleteProfile ops through the still-open session, and the seated eUICC
carried them out. The paid profile was lost conclusively (single-use
activation code consumed; SGP.22 has no un-delete). The card itself
survived HEALTHY (ISD-R, crypto, and cert chain all fine afterward).

What this means for you:

1. **Diff the card state before and after every session** — profile map
   vs expectation (`lpac profile list` / `wwandctl sims`). A silent
   profile-store wipe is a real failure mode and diffing is the only
   detector.
2. **Never seat an eUICC in a modem that is not just-proven-stable**, and
   never mid-experiment. An abnormal session termination is not
   necessarily passive — the card may execute whatever the dying modem
   sends.
3. **A wiped card is not a dead card.** "No profiles / placeholder ICCID"
   after an incident is consistent with a fully healthy ISD-R; recovery is
   re-provisioning (activation code), not card repair.
4. Species-level card-state gate: [MODEM-AS-READER-PLAYBOOK.md](MODEM-AS-READER-PLAYBOOK.md)
   §"Universal gates" gate 0 — run it first on every card, every time.

## The chain

    silent.link / nadanada purchase (host)
        │  activation code (SMDP host + matching ID)
        ▼
    lpac (host) ── SGP.22 ──► pcscd ──► libifd_modemifd.so (ifd-modemifd)
        │                                       │  ssh:// (dropbear exec) — chosen
        ▼                                       │  legacy: TCP :7002 + socat bridge
    9eSIM (ECP3 eUICC) ◄──── AT+CSIM ◄──── modem AT tty (/dev/ttyUSBx)
    seated in the NR7101 modem              OpenWrt (built by conwrt)

## Transport decision — on-device lpac (at_csim) now; ssh:// was 24.10-era and is REMOVED

**CURRENT (2026-11-20+): on-device `lpac` with `LPAC_APDU=at_csim`** —
lpac runs ON the router, driving the modem's own AT tty directly. No
host-side relay, no stty, no socat, no network in the card path. The
HTTP leg (SM-DP+ download) uses the esim-http-relay (lpac
`LPAC_HTTP=stdio` piped through an interneted host) when the router has
no data of its own. Full matrix: conwrt-bench `docs/nr7101/REMOTE-ESIM-TOOLBOX.md`.

> **The `ssh://` transport below is 24.10-era and BROKEN on 25.12.x**
> (#856): the busybox relay requires `stty` (absent on 25.12.x default
> images — the tty stays canonical+echo, producing AT ERROR storms),
> `timeout` (absent — no watchdog), and the docs' `opkg` snippets
> predate the apk era. The section is kept for the historical record
> and for 24.10.x units that still carry the applet.

**Historical: `ssh://` exec transport** (ifd-modemifd v3.5, PR #22,
`a02d669`). The driver opens a BatchMode, host-key-pinned dropbear session
and execs a busybox relay (`stty -F <tty> raw -echo; exec 3<><tty;
cat <&3 & exec cat >&3`) that owns the modem AT tty directly.
> **ifd-modemifd is NOT deprecated** — it's a separate project
> (Amperstrand/ifd-modemifd) that remains useful for PC/SC tooling
> (pySim, OpenSC), non-eSIM smartcards, other modem species, and
> 24.10.x targets. It's just no longer the recommended transport for
> THIS workflow (NR7101 + 9eSIM + 25.12.x) — see
> [MODEM-AS-READER-PLAYBOOK.md](MODEM-AS-READER-PLAYBOOK.md) §"ifd-modemifd's
> ongoing role" for the full boundary.

### The driver rule (2026-12-01 — learned from a replication's failed paid attempt)

**Use `LPAC_APDU=at_csim` (AT+CSIM) for the NR7101 eSIM spike. Not `at` (AT+CGLA).**

- Upstream marks the `at` backend **"FOR DEMO PURPOSES ONLY"** and plans its
  **removal in lpac 3.0** (estkme-group/lpac#479); the maintainers are actively
  hardening `at_csim` (#482, #471, #468). The AT-only static build carries both.
- **The proof is on `at_csim`**: the production install this playbook documents
  (7823 B IDEMIA BPP, install `code:0`) ran on it. A replication on `at` failed
  at `loadBoundProfilePackage` with `unknown,unknown`, and until 2026-12-04 this
  page read that as the `at` driver's ~530-character `AT+CGLA` line failing on
  the RG502Q. **Withdrawn.** No status word was captured in that run, so its
  cause is not known (conwrt #919, 2026-12-04). The same unit had already
  carried a real load 29 APDUs deep on `at`, `9000` on every block, and on the
  bench unit both drivers read at the same speed (`chip info`: 0.129 s on
  `at_csim`, 0.119 s on `at`). `at_csim` is the rule for the reason above, not
  because `at` was shown to fail. **`at` passes reads** (`chip info`,
  `profile list`) — which proves nothing about the load. The long-block
  behavior of `at` on this modem is unverified here; treat it as the
  legacy/demo fallback only.
- The public harness (`tools/nadanada/`) already hardcodes `at_csim`.

Why this beats the alternatives:

| Option | Verdict | Why |
|---|---|---|
| Plaintext TCP + socat listener (old) | **retired** | Unauthenticated raw AT console on the network; security depends entirely on firewall discipline; the service dies with every reflash/config churn (exactly the 2026-10-24 outage) |
| Local TCP over WireGuard only | rejected middle step | Re-adds a listener without adding authentication — if we have a tunnel, we can have SSH through it |
| **SSH exec (chosen)** | **now** | Zero listeners; zero router-side software (dropbear is base image, already key-only); encrypted + host-key-pinned; topology-independent (LAN/VLAN/WG); remote side is busybox ash + cat, nothing to cross-compile |
| On-device pcscd + direct tty | destination | No network in the card path at all — see below |

SSH's known limits, accepted deliberately: one session per reader (no
multiplexing — keep exactly one reader open); a new SSH handshake per
reconnect (fine at pcscd cadence); the pinned `/dev/ttyUSBx` can go stale
when the modem shuffles ports (re-pin or probe after modem resets — the
port-shuffle finding is in ifd-modemifd's README).

> **25.12.x note (2026-11-26): the APDU and HTTP legs can be split.** `lpac`'s
> APDU driver and HTTP driver are independent, so a router with **no WAN** can
> still provision: keep `LPAC_APDU=at_csim` on the router against the local tty
> (fast — **`at_csim`, not `at`: see the driver rule below**), and set
> `LPAC_HTTP=stdio` so only the HTTPS bodies are relayed to a
> host that has internet. `driver/http/stdio.c` is always compiled in and
> speaks a small JSON protocol, so the AT-only static build already contains
> it — no curl, no NAT, no fleet uplink, and the router's wrong clock stops
> mattering because TLS terminates on the host. Do **not** tunnel the APDU
> instead: a profile transfer is hundreds of APDUs at the modem's 8 s dwell and
> will not finish over an ssh pty. Detail and the relay driver:
> `docs/NR7101-HANDOVER-2026-11-26.md`; the hang that makes transport choice
> urgent is issue #862.

**The destination: run it all on the router.** The end state is pcscd +
ifd-modemifd on the NR7101 itself, opening `/dev/ttyUSBx` directly — no
network in the card path; clients reach it via a WG/SSH-forwarded pcscd
socket or a small API. Why we lean **more heavily into Rust** for that
future: the driver is already std-only Rust with zero external crates
(trivially cross-compiles for the router's target), lpac ships OpenWrt
packages, and v3.5's `ModemLink` trait is deliberately the on-ramp —
`tcp://` (legacy) → `ssh://` (now) → direct `tty` (on-device) are three
implementations of one interface, same AT engine, same tests (the fake
relay already speaks stdio, which *is* the on-device shape). The two
frictions to plan for: `/overlay` headroom on this species is a few MB
(packages must be lean; kmod-usb-serial already resident) and direct tty
needs termios, i.e. adding `libc` for the unix target when that third
impl is built.

## Tested state — "I tested this at commit X, Y, Z" (2026-10-23)

| Component | Repo | Tested commit | What was proven that day |
|---|---|---|---|
| OpenWrt image, flash flow, AT bridge scripts | Amperstrand/conwrt | `fe4a66f` (HEAD at the time) | NR7101 running the conwrt image; modem AT port bridged to TCP 7002 (procd `modem-at-bridge`, ttyUSB auto-detect) |
| pcscd IFD driver (the reader) | Amperstrand/ifd-modemifd | **`3a475eb` (v4.0)** | **Full SGP.22 profile download + enable + notification through the modem reader, one-shot, ~60 s, zero transport errors** (nadanada → 9eSIM). Plus: pySim-shell full-card soak (~60 EFs), 300/300 small-APDU, 150/150 BPP-shaped STORE DATA. See its README "Status" evidence table |
| silent.link checkout/payment automation | Amperstrand/silentlink-lib | `acddfc1` | BTC-LN checkout flow (stock→fee→trocador→discount→checkout→BTCPay status polling) + `parse_order.sh` (activation code) + `provision_order.sh`. **First hardware run pending** (audit: `docs/BENCH-GAP-REPORT.md` in that repo once merged) |
| The card | — | 9eSIM (ECP3 eUICC) | a paid nadanada profile downloaded + enabled through the modem reader, registered and passing live traffic (the physical card's current profile/allowance state is unit-level — track it in the operator's private registry, not here) |

## Tested state — the 2026-11-29 campaign (lpac split transport, production SM-DP+)

A second full-chain hardware validation, this time through the **on-device
lpac + `LPAC_HTTP=stdio` host relay** (the transport this playbook's "current"
section prescribes) against a **production IDEMIA SM-DP+** with a real
purchased profile:

| Component | Repo | Tested state | What was proven |
|---|---|---|---|
| lpac | Amperstrand/lpac @ `a78a498` (branch `converge/no-cancel-plus-replay` — the formal convergence of the fork's two lines; the live-fire binary was the same feature set, MSS 255 disassembly-proven) | the 9-spec-fix build + the order-preserving no-cancel + the `-b` replay | **install `code:0` on a real production BPP (7.8 kB) at MSS 255** (proven by disassembly of the deployed libeuicc.so, not just the source claim); PIR delivered (204 acks, `-r` semantics documented); the address verification vs the GSMA bundle through lpac's own HTTP driver; the IMEI carried+accepted in initiateAuth |
| The transport | conwrt-bench `tools/esim-http-relay/relay.py` + the GSMA CA bundle | live all night | mutual auth → BPP → install → PIR, production IDEMIA, twice |
| Optional direct path | conwrt-bench `tools/build-openssl-libcurl-mipsel.sh` | hardware-proven | an OpenSSL-backed `libcurl.so.4` (deployed via `LD_LIBRARY_PATH`, reversible) re-opens on-router verified TLS to production SM-DP+ |
| Purchase tooling | conwrt-bench `tools/nadanada-buy.py` | live (Lightning, 43 s to paid) | the vendor's public OpenAPI → checkout → bolt11 QR → poll → activation code |

> *2026-12-07: the relay, the CA bundle and the purchase tool named above are
> public in conwrt since 2026-12-01 (`93e514e2`) — `tools/nadanada/esim-http-relay/relay.py`,
> `tools/nadanada/gsma-ci-bundle.pem`, `tools/nadanada/nadanada-buy.py` — with the
> gates and the provisioner beside them. The conwrt-bench paths are where they
> were run that night.*

Species-level operational rules from that campaign (all live-paid-for;
unit-level evidence lives in the operator's private bench repo):

1. **The stock 25.12 mipsel mbedTLS cannot parse ECDSA-signed certificates**
   (X.509 `-0x2080`) — and every production SM-DP+ chain is GSMA-mandated
   ECDSA. The stock stack cannot do on-router TLS to ANY production SM-DP+,
   even with verification disabled. The split-transport relay is
   architecturally required; the openssl-libcurl build above is the optional
   on-router alternative. (#921)
2. **Treat `getBoundProfilePackage` as the activation code's point of no
   return**: failures BEFORE the BPP fetch leave the code fully usable;
   failures after it should be assumed spent (live evidence both directions).
3. **The eUICC channel-wedge (SW=6A81)** — leaked logical channels from
   sessions that died after their MANAGE CHANNEL open (AT-timeout'd, starved
   or killed) block both the AT and QMI paths and survive warm reboots.
   Two leaks and every open answers `6A81`; **one leak is quieter** — the
   open still succeeds, one id higher, and the ISD-R SELECT on the new
   channel answers `6999`, because the applet takes one channel
   (2026-12-07, AT path).
   Recovery: close each leaked channel on the basic channel
   (`AT+CSIM=10,"0070800NN00"`, 2026-12-04); for a channel that QMI-UIM
   opened, through the same door —
   `uqmi --uim-channel-close --uim-slot=<slot> --uim-channel-id=<id>`
   (2026-12-07; on a wwand unit only inside a window); or the SIM slot
   toggle (slot 2 → 45 s →
   slot 1; the card cold re-powers and re-registers in ~60 s).
4. **`lpac notification process` needs `-r` to REMOVE** — without it the PIR
   is delivered (204) but stays on the card's queue forever (upstream design
   that every operator hits).
5. **The enable leaves the modem's USIM session stale** ("card error") —
   a router `reboot` (never `AT+CFUN=1,1`) re-reads the card and brings the
   data session up.
6. **A settle gap (~10 s between lpac process exits) avoids the AT
   channel-open contention class**; back-to-back sessions flaked twice live.

The card-safety doctrine that governed that run (and must govern yours):
Amperstrand/ccid-firmware-rs `AGENTS.md` §"Card-Handling Doctrine" — never
loop secure-channel-class commands, one-shot provisioning discipline,
sacrificial SIM for anything soak/fault-injection shaped.

## Reproduction runbook

> *2026-12-07: this runbook is the record of the first install. Its pcscd +
> ifd-modemifd + `ssh://` steps (2, 3, 4 and 6) are the 24.10-era path; on
> 25.12.x use what the rest of this playbook does — lpac on the unit with
> `at_csim`, one command at a time through
> `tools/nadanada/esim-http-relay/relay.py` or the whole download through
> `tools/nadanada/nadanada-provision-lpac.sh`
> (`docs/nr7101/NADANADA-NR7101-PLAYBOOK.md`), and on a unit that runs
> wwand a `tools/nadanada/wwand-window.sh` window around every card
> session. Those tools did delete → notice → download end to end on
> 2026-12-07, on a free profile.*

1. **OpenWrt on the NR7101** — use conwrt's own flow:
   `recipes/zyxel/nr7101/` + `docs/NR7101-FLEET.md` (flash, network, modem
   AT cookbook). Build the image conwrt currently targets; don't hand-roll.
2. **Transport up** — **preferred: none needed.** v3.5's `ssh://`
   transport requires zero router-side services: dropbear (base image,
   key-only) is the whole story. Ensure the host's SSH key is in the
   router's `authorized_keys` and IP reachability exists (LAN/VLAN/WG).
   *Legacy fallback* (only if ssh:// is unavailable): a socat TCP
   bridge the operator must build and pin — there is NO shipped service:
   install `socat` on the router, expose the modem AT port, and lock the
   listener to the bench host:
   ```
   opkg/apk: socat
   socat TCP-LISTEN:7002,fork,reuseaddr,range=<bench-host-ip>/32      FILE:/dev/ttyUSB2,raw,echo=0,b115200     # tty via the auto-detect probe below
   ```
   plus a uci firewall rule allowing 7002 from the bench/VPN source
   ONLY — never the wan zone (the historical whole-wan exposure was the
   finding that retired this path; the 2026-09-27 spike writeup in
   AGENTS.md documents the full bridge shape, including the procd
   wrapper that auto-detects the AT tty).
3. **Driver** — build ifd-modemifd and install:
   `cargo build --release` → `target/release/libifd_modemifd.so` →
   `/usr/local/lib/`. reader.conf.d entry:
   `DEVICENAME ssh://root@192.168.1.1/dev/ttyUSB2` (v3.5, recommended —
   see "Transport decision") or `DEVICENAME 192.168.1.1:7002` (legacy
   bridge). Optional: `IFD_MODMIFD_SSH_KEY=/path/to/id` for a dedicated
   identity. Use **`3a475eb`** for the bit-identical hardware-proven
   build, master tip for v3.4+ hardening and the SSH transport
   (software-tested; first live validation pending).
4. **Validate before anything one-shot** — `tests/hardware/validate.sh` in
   ifd-modemifd (phased, read-only gate: channel behavior, PIN state without
   retry consumption, APDU shapes). Do not skip this on a fresh bench.
5. **Pay** — silentlink-lib `checkout.sh` (BTCPay BTC-LN; prints the invoice
   and polls up to 900 s) → `parse_order.sh <order_urltoken>` → SMDP host +
   matching ID. For nadanada: their web flow gives the same activation code.
6. **Provision** — lpac against the pcscd reader (select the reader by
   friendly name, never first-found): profile download with the activation
   code, then enable, then let the notification go out. The v4.0 run did
   exactly this in one shot through the modem reader.
7. **Switching profiles (nadanada ↔ silent.link)** — lpac `profile disable`
   (old) + `profile enable` (new) on the eUICC, then refresh the modem's SIM
   session (AT+CFUN cycle, or slot re-select) so the modem re-reads. The
   eUICC-side steps are standard ECP3 behavior and the driver path is the
   same one already proven; **the combined switch procedure has not yet been
   exercised on hardware** — run `validate.sh` first and treat the first
   switch as the experiment.

## Improvements since the tested commits (software-verified, hardware-pending)

Landed on ifd-modemifd master *after* `3a475eb`, all mock-tested, **not
yet re-validated on the NR7101**:

- `a02d669` (PR #22) **v3.5 — `ssh://` exec transport**: encrypted,
  key-authenticated modem access with zero router-side software; the
  socat bridge becomes unnecessary (see "Transport decision"). Suite
  33/33 green incl. an end-to-end exchange through the pipe link.
- `fa42259` **v3.4 — no-resend transport semantics + strict CSIM framing**:
  an AT+CSIM whose line was fully written is never silently re-sent
  (duplicate-APDU elimination for GP/eSIM/PIN flows); declared-length
  validation (TS 27.007 §8.45); echo-correlated parsing (stale-response
  aliasing bounded); 8 KiB read cap; transport failures surface as
  COMM_ERROR instead of synthetic 6F00.
- `2d50e52` **v3.4.1 — APDU log security**: logging off by default, 0600,
  no-symlink, APDU hex behind its own opt-in.

Same campaign, other reader (not in this chain): ccid-firmware-rs PR #457
(nucula host driver: frame-bounds P0, retry semantics, response decode).

In flight (branches, see the tracker in ccid-firmware-rs
`docs/ENGINEERING_HARDENING_TRACKER.md` §session-2): Phase-3 IFDHandler
conformance tests, the sacrificial-SIM suite + `validate.sh` split (Class-A
zero-risk vs eSIM-provisioning gate), release-gate docs, silentlink-lib
bench-gap audit.

## Current bench state / known gaps

- **(2026-11-24) Card-state discipline is Gate 0 above** — the specimen
  card's profile store was wiped by modem-driven deletes during a modem
  death (paid profile lost; card healthy and since re-proven end-to-end).
  The items below this line are the 2026-10-24 record, kept for history.
- The NR7101's AT bridge is **down right now** (unit was reconfigured during
  unrelated failover testing; no socat service running). Step 2 restores it.
- Dual-SIM slot switch command for this RG502Q-EA firmware: identify via
  read-only `AT+QUIMSLOT=?` / `AT+QSIMCFG=?` probes when the box is free —
  never guess AT syntax against a live modem.
- First silent.link end-to-end run = real money + one-shot provisioning
  discipline: owner-gated, after `BENCH-GAP-REPORT.md` lands.

## Reading order for a newcomer

1. This playbook.
2. **`docs/nr7101/REPLICATOR-NOTES.md`** — the field notes from an install done
   on a *different* unit by someone who had not done one before. Read this
   second: it collects the wrong turns (relay side, gate traps, the unexplained
   `6985`) that the playbook, written from the successful path, does not make
   visible.
3. Amperstrand/ifd-modemifd `README.md` — v4.0 evidence table + "Modem
   findings baked into the driver" (basic-channel A4/B0 filter, CSIM pacing,
   CGLA swallow — these will save you days).
4. Amperstrand/silentlink-lib `README.md` + `PROJECT_WRITEUP.md`.
5. conwrt `docs/NR7101-FLEET.md` + `recipes/zyxel/nr7101/notes.md`.
6. ccid-firmware-rs `AGENTS.md` — the card-safety doctrine, before any
   hardware session.

## The current-flow runbook (2026-11-30 — everything needed, public-only)

> **For the remote-unit lane (felixfelix-bot) and anyone without the private
> bench repo**: this section + the lpac fork's releases + the linked issues
> are the COMPLETE kit. Nothing below requires private material.

### 0. The binary — fetch it, don't build it

The formal convergence build is a public release on the fork. Use **r3** —
the first cut whose bundled HTTP (curl) driver actually loads on a clean
unit:

```
gh release download v2.3.0-amperstrand-converge-a78a498-r3 \
  --repo Amperstrand/lpac --pattern '*.tar.gz'
sha256sum lpac-25.12.4-ramips-mt7621-mipsel-r3.tar.gz
# 4b88e2d922e0d5551c5902a0a85cc627310bbbaf08ab4f6722bae95a3b4abdba
scp -O lpac-25.12.4-ramips-mt7621-mipsel-r3.tar.gz root@<router>:/tmp/
ssh root@<router> 'cd / && tar -xzf /tmp/lpac-25.12.4-ramips-mt7621-mipsel-r3.tar.gz'
```

Source commit `a78a498712fa3e16413db0a7afaae5ea06facb75` (Amperstrand/lpac,
branch `aiexperimentalslop` — pin the tag or the commit, never the branch
tip, which moves). MSS 255, the ES10b debug (`LPAC_DEBUG_ES10B=1`), the
order-preserving no-cancel, the `-b` replay, the 9 spec fixes.

**Prove the bundle is whole before you trust it** — one line, on the router:

```sh
d=/usr/lib/lpac/driver/driver_http_curl.so
ldd "$d" >/dev/null 2>&1 && LD_PRELOAD="$d" /bin/true; echo $?   # 0, and nothing else printed
```

Two tests, in that order, and both halves of the last line are the evidence.
`ldd` refuses a driver that is not there or is not an ELF shared object (exit
1), and names a missing dependency. The preload then makes the loader
relocate the driver, the step that failed on r2: status 127, `Error relocating
driver_http_curl.so: libatomic.so.1: ...`. The `ldd` half is not optional. On
musl a preload that cannot be loaded is skipped in silence with status 0
(measured on 25.12.6, 2026-12-04: #966, #981), so `LD_PRELOAD=... /bin/true`
on its own prints `0` for a bundle that was never extracted, and for a driver
file that is not one.

Why this check exists: every bundle published before r3 (r1 and r2 of this
release, the r483 and r484 releases, the three 11-02 cuts) ships a curl
HTTP driver that cannot load on a clean unit. The r483, r484 and 11-02 cuts
carry dangling `libcurl.so.4`/`libnghttp2.so.14` symlinks as well; none of
them shipped the `libatomic.so.1` that the bundled `libssl.so.3`/`libcrypto.so.3` need.
The symptom is `No HTTP driver found` the moment anything needs HTTPS on the
router (#933). The `LPAC_HTTP=stdio` relay path never loads the curl driver,
which is why the bench did not catch it. r3 = r2 + exactly that one file (the
official `libatomic1` package's `libatomic.so.1`); the other 19 files are
byte-identical to r2. Stuck on r2 with egress? `apk add libatomic1` is the
equivalent quick fix.

`conwrt esim-bundle` performs both halves itself now. `--verify-only` reads
every ELF in the tarball and refuses the bundle unless each library it needs
is inside the tarball or provided by the base image — all eight release
assets published before r3 are refused (r1/r2: `libcrypto.so.3 needs
libatomic.so.1`; r483, r484 and the 11-02 cuts: dangling symlinks as well);
r3 passes with 16 ELF files / 65 lib refs closed. `--push` then runs the
one-line probe above on the unit for every driver and, if a required driver
does not load, prints the loader's own error text and the undo instead of
calling the install done. `lpac version` proves nothing here: on a clean
unit r2 prints its version while the curl driver is dead.

Ordering with the ddimension feed: `wwand-lpac` installs `/usr/lib/lpac` as a
regular file. Install the feed packages FIRST and lay this bundle down
AFTERWARDS, or `apk add` fails with `failed to commit usr/lib/lpac: Is a
directory`.

Verify after install with the cheap read (below) BEFORE any profile
operation.

### 1. The gates (in order — each is free)

```sh
# the cheap read: proves APDU + transport before anything costs anything
ssh root@<router> 'LPAC_APDU=at_csim LPAC_APDU_AT_HEX=UPPER \
  LPAC_APDU_AT_DEVICE=/dev/ttyUSB2 lpac profile list'
```

- **Settle ≥10 s between lpac invocations** (back-to-back sessions on the
  modem tty flake — the channel-open AT-timeout class, hit repeatedly).
- **Never run lpac in a loop against the AT port** — on a unit that runs
  wwand, lpac shares it (§5, "ONE reader per AT port"); a loop is how the
  bench locked its own card for 15 minutes on 2026-12-04.
- **A failed cheap read with `SW=6A81` or a silent AT port = the channel
  wedge** — recover BEFORE proceeding (the ladder, §5; rung 1 first).

### 2. The purchase (nadanada, no KYC, Lightning)

Manual: https://nadanada.me/esim → pick the $0.99 data plan → Lightning at
checkout → pay → the activation code (`LPA:1$…$…`) appears. The vendor's
API is public (`/api/v2/openapi.json`) if you want to automate; the flow is
POST /esim/purchase → bolt11 → pay → POST /esim/complete.

### 3. The download (the split transport)

APDU on-router + HTTP relayed to an interneted host (`LPAC_HTTP=stdio`);
the host relay does TLS against the GSMA RSP2 Root CI1 — `relay.py` verifies
the chain and the host name against the bundled `tools/nadanada/gsma-ci-bundle.pem`
and pins the SM-DP+'s SPKI (the #1355 fold: a pinned host must match on first
use, an unpinned one is refused under `NADANADA_RELAY_REQUIRE_PIN=1`) — and
the default system store CANNOT verify the SM-DP+ chain. The provisioner
passes the matching ID as the `@@CODE@@` sentinel, substituted on the unit
from a 0600 file staged over ssh's stdin: the credential never appears in an
argv, a command line, or a transcript.

```sh
lpac profile download -s <smdp> -m <matching-id> -i <imei>
# the IMEI for -i is read on the router: `ubus call wwand status` on a wwand
# unit; `uqmi -d /dev/cdc-wdm0 --get-imei` ONLY where nothing else holds the
# device. The provisioner asks the gates first (qmi_owners) — one reader per
# QMI control device (#970).
```

**Before the paid step, the verdict**: the provisioner's Phase 4b runs
`sh tools/nadanada/nr7101-esim-gates.sh preflight --collect-cold-reset` (the
one pre-flight surface, #1355): the cold re-power with attempt-scoped
evidence, the bundle closure, the uqmi verbs and the HTTP path, all decided
by the verdict module — `BLOCKED` stops the run before the code is spent.

**THE CONSUMPTION RULE**: with this build, failures before
`getBoundProfilePackage` leave the code usable (the order is preserved);
after the BPP fetch, assume spent. Never run a paid download on an unfixed
lpac (auto-cancel terminal-kills the order — conwrt #896).

### 4. After the install

```sh
lpac notification process -a -r   # deliver the PIRs AND remove them (-r is mandatory)
lpac profile enable <iccid>       # then:
reboot                            # the enable leaves the modem's USIM session stale
                                 # ("card error"); the reboot re-reads the card.
                                 # NEVER AT+CFUN=1,1 (the crash-loop class)
```

### 5. The recovery ladder (the wedge classes, proven)

1. **Close the leaked channel on the basic channel** — the targeted fix, and
   the one that needs no uqmi: `AT+CSIM=10,"0070800NN00"` (MANAGE CHANNEL close,
   `NN` = the channel id, two hex digits). 2026-12-04: after two leaked
   channels the lines for `03` and `02` were written to the port, and the
   next session, seconds later, opened channel 2 where every open had failed
   with `6A81` for 15 minutes. The card's answers to those lines were not
   captured (the reader competed for the same port), so the recovery is known
   by what followed, not by a `9000`. `AT+CCHC=<n>` is the same close in AT
   form where the modem has it; on this modem `AT+CCHO`/`AT+CCHC` are
    disabled (2026-10-24). **Close only the ids lpac opened** (they are in
    that run's `[APDU]` trace): a channel someone else holds is not yours to
    close.
   The same rung for a channel that QMI-UIM opened, through the door that
   opened it (2026-12-07): `uqmi -t 8000 -d /dev/cdc-wdm0
   --uim-channel-close --uim-slot=1 --uim-channel-id=2`, on a wwand unit
   only inside a window. The gate `gate_slot_identity` had opened channel 2
   and returned on a false FAIL without closing it; every session after was
   given channel 3 and its ISD-R SELECT answered `6999`. The close returned
   0, and the next session was back on channel 2 with code 0. **One leak is
   quieter than two**: the open still succeeds, one id higher; the `6999` on
   the SELECT is its signature. (conwrt #1021 makes the gate close its
   channel on every path.)
2. `wwandctl reattach` — QMI detach/re-attach (no full reset)
3. Router `reboot` — clears the modem's UIM state, NOT the card's channel state
4. **The SIM slot toggle** — the full recovery: `uci set
   network.wwmodem_auto.sim_slot="2"; uci commit network; ubus call wwand
   reload` → 45 s → back to `"1"` → reload. The card cold re-powers; both
   channel and session state clear; re-registration ~60 s.

The tooling hygiene that prevents the wedge: never `kill -9` an lpac
session (SIGTERM first — every SIGKILL mid-session risks an orphan);
the `tmo` tool (conwrt #913) is the right shape for images without `timeout`.

**ONE reader per QMI control device (#970).** Never run `uqmi` on a unit
where wwand holds `/dev/cdc-wdm0` — not even a "read-only"
`--uim-get-sim-state`. The driver hands each reply to whichever reader reads
first, so the probe both loses its own replies (it prints `Failed to connect
to service`) and takes the daemon's; on 2026-12-04 three such probes most
likely cost wwand two UIM channel opens, and the eUICC answered `6A81` to
every MANAGE CHANNEL until rung 4 cleared it. `sh nr7101-esim-gates.sh
qmi_owners` lists the holders, and every `uqmi` in the gates goes through that
check. G3's cold re-power is uqmi too: on a wwand unit the documented re-power
is rung 4, and the provisioner stops before the paid step — open the
daemon-stop window (`tools/nadanada/wwand-window.sh`, restart armed first) so
the collector can run; the old `NADANADA_SKIP_REPOWER=1` bypass is gone
(#1355): an unproven load session is not a spendable state.

**ONE reader per AT port (#977).** On a unit that runs wwand, lpac is the
second reader by design: `ubus call wwand status` reports `at_tty:
/dev/ttyUSB2`, the port lpac opens, and the daemon polls it every 60 s. A
session that overlaps a poll gets no echo and no answer for its whole
deadline (`AT command timeout (30000 ms)`: 2 of 65 back-to-back reads at
5–6 s spacing on 2026-12-04; the next session is always fine). If the starved
session had already sent its MANAGE CHANNEL open, **it leaks that channel**
(rung 1): the next session opens one id higher, so the open had reached the
card while its reply never reached lpac. Two leaks and every open answers
`6A81`. On such a unit:

- 10–15 s between sessions, and never lpac in a loop — a retry loop, or a
  watchdog that restarts it.
- no third reader either: a second lpac, a raw `AT` probe.
- after a session that starved or was killed: run one cheap read with
  `LPAC_APDU_DEBUG=1`. A higher channel id than the session before means a
  leak; rung 1.
- to see which reply a starved session lost, and whether the daemon's reader
  took it: `tools/nadanada/at-session-verdict.py` on the session's output
  (`LPAC_APDU_AT_DEBUG=1`) and a `logread` capture:
  [Did this card session lose a reply?](nr7101/AT-SESSION-VERDICT.md)
  (2026-12-05).
- for a paid download the session is longer than a read, so the chance of
  overlapping a poll is about its length in seconds over 60. Stop the daemon
  for the install window (`/etc/init.d/wwand stop`, start it again after;
  the relay carries the HTTP, so the unit's own uplink is not needed for the
  install). That is the logical fix, **not live-verified here** — or do not
  run the paid step on that unit until it is.
- the daemon's ubus surface has no pause or lock, and there is no passive
  way to see a poll from outside (`fdinfo` `pos` does not move for the tty;
  `logread` has no per-poll line). The race-free path is lpac sending APDUs
  through wwand (`modem_apdu`), which is not built.

**Correction, 2026-12-05: the window is live-verified, and the race is not the
poll.** Three statements above are superseded by a day of sessions on a unit
that runs wwand:

- The daemon's reader is registered for the life of its process and reads
  whenever data arrives on the port. It is not the 60 s poll. Of eight short
  read sessions run beside it, four lost at least one reply — "the session's
  length in seconds over 60" understates it. There is no safe moment, and no
  spacing between sessions that helps.
- A taken reply IS visible from outside: the daemon logs what it read
  (`logread | grep 'urc\[at\]: +CSIM'`). Count those lines before and after a
  session; a difference of one or more means a reply was taken.
- The daemon-stop window is live-verified, six times in one day — for a
  delete, a notification delivery and a full download. Arm the restart first
  (`setsid sh -c 'sleep 240; /etc/init.d/wwand start' &`, and cancel it by
  its PID afterwards), `/etc/init.d/wwand stop`; the port is free within 4 s
  and a card session runs clean in about a second; `/etc/init.d/wwand start`;
  the line is back within 5 s. The card keeps its state across the stop and
  start (same profiles, same states, same notification queue).

The gates enforce it now. `sh nr7101-esim-gates.sh at_owners` prints `free`,
`held` or `unknown` and names the holder; every `lpac` in the gates — and
`run_all`, before its first card read — stops while the port is held, with no
override. The provisioner asks the same question before its first card read
and keeps the answer in its evidence directory (`at-owners.txt`).

### The line's real capacity (2026-11-30, measured)

A single-stream speedtest on this line reads ~2 Mbps — **that is a
TCP-window/RTT artifact (~780 ms RTT), not the line's capacity**. Parallel
streams scale to broadband class: 4 concurrent = ~72 Mbps, 8 = ~115 Mbps
(still scaling). Any throughput-critical flow (bulk transfer, a workload,
a deliberate drain) must run MULTI-STREAM. Other measured facts: v4-only
PDP (no global IPv6), CGNAT (100.102.x wwan → the 51.198.x public pool,
session-stable), clean DNS (proper NXDOMAIN, no captive-portal hijack),
MTU 1388 (the QMAP overhead).

### Where the evidence lives (all public)

- conwrt #919 (the unblock thread; the 2026-12-04 corrections comment),
  #896 (the cancel-semantics reconciliation), #912 (the wedge classes + the
  recovery ladder; its "card/session-state wedge" reading of `6985` is
  withdrawn, see `nr7101/OFFLINE-BPP-REPLAY.md`), #970 and #977 (one reader
  per control device: QMI and AT), #866/
  #865/#862 (the lpac bug closures), #921 (the mbedTLS/ECDSA species
  finding), #923 (the ubus IMEI path)
- The fork's release notes (this build's exact contents)

## The data-line accounting observation points (species-level, 2026-11-30)

For studying how the provider's data accounting compares with reality, the
NR7101 exposes these independent ledgers (the design is that each isolates
a different drift source):

- **A**: the vendor's quota API — the provider's CDR accounting (lags ~1 h)
- **B**: `wwand0` (the netifd device) — the OS's demuxed IP byte counters
- **B′**: `wwan0` (the raw QMAP parent) — the modem/USB-transport view; B′−B
  = the aggregation framing overhead (measured ~0.7% live)
- **C**: dedicated nft `quota_ledger_*` chains — the IP bytes BY CLASS
  (forwarded up/down vs router-local up/down)
- **D**: the urb transfer count (`wwandctl status`) — the USB-activity proxy
- **E**: conntrack per-flow counters — the WHO (which connections)

**Species finding**: the modem's own QMI WDS per-call counters
(`GET_PACKET_STATISTICS` rx/tx_bytes_ok) are **architecturally zero** on this
modem family (the QMAP/rmnet offload bypasses them; wwand's context monitor
latches its netdev fallback — see its source comments). Do not build an
accounting flow on them; the QMAP parent (B′) is the closest-to-modem ledger
that counts.

## The daemon-stop window as a command (`tools/nadanada/wwand-window.sh`, 2026-12-05)

This supersedes two things in §5: the advice to "stop the daemon for the
install window … **not live-verified here**", and the hand-run form of the
recipe (`setsid sh -c 'sleep 240; /etc/init.d/wwand start' &`, cancelled by
its PID). Both are true as far as they go. The window is live-verified, and
the script is the same recipe with the parts a hand-run leaves to memory
made into checks.

Nothing is installed on the unit. The script is streamed, one command per
ssh call:

```
ssh root@<unit> 'sh -s -- open X1 480'  < tools/nadanada/wwand-window.sh
#   the card session, inside the window (a relay on the LAN carries its HTTP)
ssh root@<unit> 'sh -s -- close X1'     < tools/nadanada/wwand-window.sh
```

- **`open <tag> <240|480|600>`** arms a deadman first — a process group of
  its own that runs `/etc/init.d/wwand start` when the limit passes — and
  stops the daemon only once everything it checks holds: every modem READY,
  every context CONNECTED, the port it watches being the daemon's own
  `at_tty`, and the port held by the daemon and nothing else. The cellular
  line is down from here.
- **`close <tag>`** starts the daemon and ends only when it has proven three
  things: every modem READY, the same contexts CONNECTED as before the
  window, and the port held by the daemon and nothing else. Then, and only
  then, is the deadman cancelled — as a process group, and its group proven
  empty.
- **`status [<tag>]`** reads only: the window file, the modem, the line, who
  holds the port, and the deadman: `armed`, `fired` or `gone`.

What it refuses, and why each refusal is the safe side:

| Situation | What it does |
|---|---|
| A session still holds the port at `close` | Starts nothing, names the holder, leaves the deadman armed: the daemon comes back by itself when the limit passes |
| A second `open` while a window is open | Refuses |
| The line is down, or a modem is not READY, at `open` | Refuses: `close` could not prove the line came back |
| Someone other than the daemon holds the port | Refuses and names it; stops nothing |
| The holder scan sees no file descriptor at all | Refuses: unknown is never free |
| The daemon does not let go of the port within 45 s | Starts it again; cancels the deadman only once the daemon holds the port |
| The line is not back at `close` | Fails, keeps the window file, leaves the deadman armed |
| The deadman had already fired | Says so, also while its start is still running: a session that ran under the restarted daemon may have lost replies — check its result before trusting it |

What it costs: about 10 s of line down when nothing else happens in between
(the port is free when `stop` returns; the daemon is READY 5 s after
`start`, the line a second later — NR7101, 2026-12-05). The card keeps its
state across the stop and the start. The LAN is not affected, and management
over it keeps working inside the window. A session that needs the unit's own
uplink does not fit in the window; one that talks to a relay on the LAN does.

Limits to know. One window at a time. The limit is one of three fixed
values, so that a typo cannot choose one shorter than the session. The
window file, the deadman's pid file and the log (`/tmp/wwand-window.*`) live
in RAM: a reboot clears them, and starts the daemon as it always does. The
script watches one AT port (`NADANADA_AT_DEVICE`, `/dev/ttyUSB2` by default)
and refuses when it is not the daemon's `at_tty`: a modem whose port is
elsewhere needs the variable set.

Why the deadman is a process group, and other things the unit taught
(the tests pin each):

- On the unit a deadman is two processes, a shell and its `sleep`. Killing
  the shell by PID, which is all a hand-run recipe does, leaves the sleep.
- BusyBox's builtin `kill` refuses `--` in `kill -TERM -- -PGID` ("invalid
  number") and leaves the group alone; dash refuses it too. The form that
  works on BusyBox ash, dash and bash is `kill -TERM -PGID`.
- ash runs the last command of a `sh -c` string by exec-ing it. A deadman
  body that ends in the sleep, or in the init script, stops being a shell,
  and its command line — the marker that tells it from any later process
  with the same pid — is gone. The body ends in a builtin.
- `sh` reads its script from stdin here, so nothing in the script may read
  stdin: every external command gets `</dev/null`.
- A scan for `/usr/sbin/wwand` over `/proc/*/cmdline` finds itself under
  ash: the pattern is on the grep's own command line, and the grep's own
  entry is among the files it reads. Written `[/]usr/sbin/wwand`, the
  pattern does not match its own text.
- `jsonfilter` takes `@.modems[*].state` and the other wildcard forms on
  this unit; BusyBox `sleep` takes whole seconds only.
- "Fired" is a fact the deadman writes into the window file when its limit
  passes, and `close` and `status` read it from there. The first version
  concluded it from the deadman being gone plus a line in the log, so a
  close that arrived while the deadman was still running its start was told
  "cancelled", without the warning. CI taught that one, with a flaky test on
  a runner slower than the host the suite was written on.

How it was verified. A hardware-free suite (`tests/test_wwand_window.py`)
runs the real script against a fake unit — stub `ubus`, `jsonfilter`, init
script and `sleep`, a fake `/proc` — under `sh`, and where the shell matters
under `busybox sh`, which is the unit's shell family. The deadman in those
tests is a real process group on the host. On a unit that runs wwand
(2026-12-05) two cycles ran with no card command inside: a plain
`open`/`close`, and one where the daemon was started by hand before `close`.
Both were read back independently of the tool's own words: the new daemon
the sole holder of the AT port, modem READY, context CONNECTED, no process
of the deadman left, the line passing traffic. A third cycle let the deadman
fire for real (limit 240 s, nothing inside the window): it started the daemon
by itself, `status` said `deadman=fired`, and `close` took the path it takes
when the daemon is already back. Read back the same way. The refusal paths
have the suite for evidence, not the unit.

Relationship to the gates (#987): `at_owners` answers the same question this
script asks before it stops anything — who holds the port — and the gates
refuse lpac beside a holder. This script is how the holder is moved out of
the way for a session, and moved back.

## The unit's read-back as one command (`tools/nadanada/wwand-doctor.sh`, 2026-12-06)

What it is. The read-back list a session ends with — is the daemon back,
does it hold the port, is the modem READY and registered, is the context
CONNECTED with an address, a default route and DNS, did a reply get taken,
is a window left open — as one command. It is read-only by construction:
without `--probe` it sends nothing through the line and writes nothing
anywhere. It is not installed on the unit; it is streamed, as the gates are:

```
ssh root@<unit> 'sh -s -- --now '"$(date +%s)" < tools/nadanada/wwand-doctor.sh
```

What it prints. One line per finding, `[doctor] PASS|WARN|FAIL|UNKNOWN|NOTE`,
then a `VERDICT` line. The notes are the facts a reader wants without being
findings (uptime, the address sitting on the l3 device, the log buffer's
span, lines in the log that look alarming and are not). The exit code is the
verdict for a script: `0` normal, `1` something failed, `2` nothing failed
but something could not be examined, `3` warnings only, `4` usage.

Options:

- `--probe` — opt-in traffic: three pings to a public address through the
  line's own device and one DNS lookup put to the line's own resolver. Only
  the ping is bound to the device, so only the ping is the line's verdict:
  `3 of 3` passes, `1` or `2 of 3` is a warning, `0 of 3` is a failure with
  the hint that ICMP may be blocked and a TCP test bound to the device is the
  next rung. The doctor binds the ping to the netdev netifd names for the
  line (never a hardcoded `usb0`), reports BusyBox `ping: bad address` as
  `UNKNOWN` (exit `2`) — a gate error, not a line verdict
  ([#1103](https://github.com/Amperstrand/conwrt/issues/1103)) — and the
  `ping -I usb0` form belongs to the ECM fallback only (`make ecm-status`).
  The lookup is not bound — the image has no `nslookup -I`, and
  binding it would be a write — so the kernel routes it by its preferred
  default, which on a unit with two defaults need not be this line's. It is
  reported on its own line, with a `NOTE` when `ip route get` says the kernel
  sends it another way, and an answer is never counted as the line carrying
  traffic ([#1097](https://github.com/Amperstrand/conwrt/issues/1097)). The
  gateway is not pinged — on the network this unit is on the gateway and the
  resolver answer no ping while everything else passes (the first `--probe`
  run said "nothing passes" while a name resolved).
- `--full` — no mask. For the operator's eyes only.
- `--now <epoch of the host>` — lets the script judge the unit's clock: the
  log's stamps are read against it, and a unit that is off by minutes makes
  a session's evidence hard to line up.

What it never prints. The EID, ICCIDs, the IMEI, a holder's command line
(a reader's command line can carry an activation code), a line of the log.
Addresses are masked unless `--full`. The card is reported as a count of
profiles and the provider of the enabled one.

What it said on the unit (2026-12-05, read-only, no card command): every
check passed but two warnings — the daemon's own config checker reporting
two options in its config that it ignores (dead lines: they do nothing,
and are worth removing in a window). With `--probe`, the resolver answered
and the public address answered three of three.

How it was verified. `tests/test_wwand_doctor.py` runs the real script
against a fake unit (stub `ubus`, `jsonfilter` with the semantics read on the
unit, `logread`, `ip`, `ping`, `nslookup`, a fixed clock, a fake `/proc`),
streams it exactly as `ssh … 'sh -s'` does, and pins three things on the
output: the call set without `--probe` is exactly the read calls, nothing
is written, and the default output names nothing that identifies the unit
or its card. Thirty-two changes to the script — the mask off, a FAIL that
exits 0, a window file ignored, a blind scan that passes — each turn at
least one pin red. On Ubuntu, `busybox sh` runs its own applets for any
applet name whatever `PATH` says, so the suite runs under `dash` and
compares the lines that read no applet with what `ash` says; the unit runs
are the evidence for the rest.
