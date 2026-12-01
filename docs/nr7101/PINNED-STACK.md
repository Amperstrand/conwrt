# PINNED-STACK — the NR7101 eSIM flow, reproducibly

The answer to "this works for me but I don't remember exactly how":
every component below is pinned to an exact, fetchable artifact. If a
component is not pinned here, a working run with it is NOT a
reproducible result — pin it before claiming it.

## The pinned stack (2026-11-27, the bench-proven set)

| Component | Pin | Proven by |
|---|---|---|
| OpenWrt (eSIM bench unit) | **25.12.6, r33311-981c978eff**, ramips/mt7621, mipsel_24kc | `/etc/openwrt_release` on the live unit (the eSIM test bed — unit identity in the private inventory) |
| OpenWrt image (flash target) | 25.12.6 sysupgrade sha256 `4a5cc305…` (the campaign's E2/E4 image) | #841 E2; verified sha at transfer |
| lpac | **Amperstrand/lpac @ `b8f921b4`** (branch `fix/no-cancel-on-error`, build r484 — no-cancel gate + `-b` replay + MSS 250) — release `v2.3.0-amperstrand-r484` on **Amperstrand/lpac** (the public fork; artifact sha256 `da92ec79…`), non-invasive bundle layout | the live no-cancel proof (zero cancelSession on a refusal); r483 lineage: #856's e2e endgame + #857's on-target proof + the esim-dryrun 7/7 |
| lpac build toolchain | OpenWrt SDK 25.12.4 ramips/mt7621 (sha-verified per the #859 recipe); musl ABI compatible with 25.12.6 runtime | build-lpac-openwrt-25.12.sh (the fork's `build/openwrt-sdk` branch), clean builds r482–r484 |
| AT-tty resolver | `lpac-at-tty` (conwrt-bench, deployed /usr/bin/lpac-at-tty on the bench shape — the distill into public conwrt is tracked) | the dry-run's shuffle gate |
| eSIM flow harness | `esim-dryrun.sh` + `esim-http-relay/relay.py` + `lpac-at-tty` (conwrt-bench a151869) | 7/7 gates + the expected-outcome debrief |
| SM-DP+ TLS trust | the GSMA RSP2 CI bundle (`/root/vpcd-nr7101/ci-bundle.pem` — the relay's `CTX`) | the TLS gate; the default CA store CANNOT verify the SM-DP+ chain (8.1.1's sibling lesson) |
| 9eSIM card | EID `89086030…62` (the full EID lives in the private inventory), production GSMA CI (euiccCiPKId `81370f51…`) — no free/public code is obtainable for it (EID-locked family + empty pools + SGP.26 PKI mismatch: see FREE-PROFILE-AVAILABILITY.md) | felixfelix-bot #868 |

## The wwand question — resolved (2026-12-01): the fork is upstream; pin the feed

The OpenWrt **feed** ships upstream ddimension/wwand, and that is now
the whole story. The **Amperstrand fork** existed for the BENCH flow —
`wwandctl sims` (the authoritative card↔seat map), `slot <n>` (the
daemon-managed seat switch — the only clean way we found off the
post-profile-flip seat), `reset` (the GPIO modem reset door — the cure
for the sim_transport wedge class), the recovery watchdogs, the MF286D
port entries, and the rsim/remote-SIM system — and **all of it is
merged upstream**: the fork's tip (`8e0f8690`) is an ancestor of the
feed's own pin, and every door above is in the tree at that pin
(`sims`, `slot`, `rsim`, the MF286D `LOCAL_PORTS` entry, the TX-stall
watchdog). There are no forward-PR candidates left to gate. A stock
single-card user needs none of these doors (lpac at_csim + the modem's
own tty); the bench flow needs them and gets them from the feed.

**The pin** (built 2026-12-01 from the ddimension openwrt-repo feed
Makefile in the ramips/mt7621 SDK 25.12.4; kmod DEPENDS stripped for
the kernel-less SDK — the unit already runs those modules):

| Package | Version | Source | sha256 |
|---|---|---|---|
| wwand | 1.10.0_pre35-r1 | ddimension/wwand @ `748ee4a3ca8a40ac9a4b9ab02a0eff71e098da69` (the feed's own `PKG_SOURCE_VERSION`) | `079a1559d6f4c2f7767db19cba2f5dea3ffa0584e586662f81096177a306b3f6` |
| wwand-qmi | 1.10.0_pre35-r1 | same | `2f6cf1bc8e6b9c7d034dcb3a23e438db887adc8055b97eeb80ee34703f353177` |

The same build emits the rest of the set (mbim, ncm, esim, gps, mhi,
the datapath variants). The artifacts and the pin record are banked in
the private bench records (`wwand-upstream-pin-20261201/`).

**Caveat on the earlier reading.** This file long described the fork
as "~54 commits ahead", and it was once miscounted as 856 — both were
shallow-clone ancestry artifacts. Run `git fetch --unshallow` before
trusting any fork/upstream count.

**Deployed-binary caveat (still true, owner-gated):** the wwand daemon
+ wwandctl on the eSIM bench unit are an **October 17 2026 build at an
untracked commit** (raw scp'd, no package). The pin above is the
reproducible replacement — but the only unit running the daemon is a
live production deployment whose data session an upgrade would bounce,
so the install waits for a maintenance window. Until then "do not
trust" applies to the *deployed* binaries, not to the supply.
`wwand-lpac-2.3.0-r4` on the unit is the feed's package (tracked).

## Rule for every future run

Pins drift. The preflight (`esim-dryrun` gate set) checks the pins it
can (lpac build id, resolver presence, reachability) — extend it when
you add a component. A green preflight with an unpinned component is
only evidence for THIS machine, TODAY.
