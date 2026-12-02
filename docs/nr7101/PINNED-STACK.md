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

## The wwand question (resolved 2026-12-01: the fork is upstream — pin upstream)

wwand ships from **ddimension's own package feed** — not the official
OpenWrt `packages` feed and not the 25.12.x release repositories (verified
2026-12-02: no `net/wwand` on the feed's `openwrt-25.12` branch, no wwand
apk under `downloads.openwrt.org/releases/25.12.{4,6}/packages/mipsel_24kc/`).
The bench runs that same upstream: the **Amperstrand fork is fully landed
upstream.** After
`git fetch --unshallow`, `git rev-list --count origin/main..amperstrand/main`
is **0** and the merge-base is the fork's own tip — there is no fork-only
commit left. Earlier readings of "54+/856 commits ahead" were
**shallow-clone artifacts**: never trust an ancestry count from a depth-1
clone. The bench doors the eSIM test bed depends on are therefore
*upstream* doors at the pin below — `wwandctl sims` (the authoritative
card↔seat map), `slot <n>` (the daemon-managed seat switch — the only
clean way we found off the post-profile-flip seat), `reset` (the GPIO
modem reset door — the cure for the sim_transport wedge class), the
recovery watchdogs (the zero-rx / TX-stall family), the MF286D port
entries (`19d2:1485`, if3 AT / if4 AT2), and the rsim/remote-SIM system
(all in `src-ucode/` at `748ee4a3`). A stock single-card user (felix's
flow: lpac at_csim + the modem's own tty) needs none of them.

The fork's *other* branches are not in upstream, and were checked one by
one: `feat/nr7101-rg502q` carries 5 non-upstream commits — the RG502Q
CTL `GET_VERSION_INFO` best-effort patch (**superseded**: upstream's
`modem_init_qmi.uc` now continues on an unanswered version query —
"optional services are probed by allocation" — so the daemon drives this
modem without the patch), a `datapath_rmnet_nss` ucode-compat change and
its own revert (net zero), and two fork-only docs. `upstream/rg502q-ctl-timeout`
is the same patch against a base 88 commits stale. **No functional delta
the bench needs remains outside upstream.** The one residual: the
standalone QMI prober (`main.uc` `step_version`) still fails hard on this
modem's unanswered version query — a CLI cosmetic, not the data path,
and a tiny forward-PR candidate if anyone wants it.

**The pin (replaces the October 17 untracked raw-scp'd binaries):**

| Package | Version | Source | sha256 |
|---|---|---|---|
| wwand | 1.10.0_pre35-r1 | ddimension/wwand @ `748ee4a3ca8a40ac9a4b9ab02a0eff71e098da69` (the feed's own `PKG_SOURCE_VERSION`) | `079a1559d6f4c2f7767db19cba2f5dea3ffa0584e586662f81096177a306b3f6` |
| wwand-qmi | 1.10.0_pre35-r1 | same | `2f6cf1bc8e6b9c7d034dcb3a23e438db887adc8055b97eeb80ee34703f353177` |
| wwand-mbim | 1.10.0_pre35-r1 | same | `9e11088846f899e49102ad3186d979b993d82a656086d66556461ae30f85dc06` |

Build record (reproducible): the ddimension feed `wwand/Makefile` in the
ramips/mt7621 **SDK 25.12.4**, `./scripts/feeds update packages &&
./scripts/feeds install ucode libubus libjson-c libblobmsg-json` first
(the libucode dev files come from the feed, not the SDK), then
`CONFIG_WWAND_UCODE_SOURCE=y` + `make defconfig` — the package ships the
readable `.uc` sources instead of precompiled bytecode (the Makefile's
own documented opt-out; the unit's ucode interpreter runs them, and the
25.12 package repository carries the interpreter version they need).
The only local patch is the kmod `DEPENDS` strip for the kernel-less SDK
flavor (the unit already runs those modules). Full set built: wwand,
-qmi, -mbim, -ncm, -esim, -gps, -mhi, -apntest, the datapath variants.

**Install route without an SDK build (verified 2026-12-02, read-only):**
ddimension publishes built packages at `https://ddimension.github.io/openwrt-repo/`
in two channels per release/arch — `stable/` (tagged releases only;
`wwand-1.9.0-r1` at check time) and `main/` (development). For
`openwrt-25.12/mipsel_24kc` the `main` channel carries
**`wwand-1.10.0_pre35-r1` and `wwand-qmi-1.10.0_pre35-r1`** — the pin: the
feed commit that built them (`6f8f5622`) has `PKG_SOURCE_VERSION = 748ee4a3…`,
the same source as the table above — alongside `pre39` and `pre44` (feed
`main` at check time: `1.10.0_pre44` @ `33abd5ec`), which are newer than
the pin and unverified on the RG502Q by us. The feed build compiles bytecode
(`CONFIG_WWAND_UCODE_SOURCE` off, its default — 340,614 B) where the local
build above ships the `.uc` sources (664,629 B): same commit, different bytes.

```sh
apk --allow-untrusted \
  -X https://ddimension.github.io/openwrt-repo/main/openwrt-25.12/mipsel_24kc/packages.adb \
  add ddimension-feed
apk update
apk add wwand=1.10.0_pre35-r1 wwand-qmi=1.10.0_pre35-r1   # wwand-qmi depends on kmod-rmnet
```

Pin the version in the `apk add`: on the `main` channel a bare `apk upgrade`
follows the feed to the next pre-release. Not verified by the bench: the
feed-built `pre35` bytes have not run on a bench unit (the production unit
runs a different build of the same commit), and the no-profile status text
of a fresh install has not been captured. If `apk add` names a dependency
the unit's release cannot satisfy, stop there — do not force it.

**Deployed (verified live 2026-12-01, read-only SSH):** the production
unit already runs the feed's `wwand-1.10.0_pre35-r1` and
`wwand-qmi-1.10.0_pre35-r1` — installed 2026-11-25 20:36 as packages
from the bench package mirror, `apk audit` clean on the binaries (no
raw-scp'd overrides left). Same source commit as the pin; a different
*build* than the local apk table above (the binaries differ in size and
hash — build-host difference, same source), so the table is the
reproducible supply, not the bytes on the unit. The bench's
non-production unit runs no wwand. Upgrading the production unit's
modem daemon bounces the real data session, so any *future* bump of
this pin is owner-gated — this one is already in place.

## Rule for every future run

Pins drift. The preflight (`esim-dryrun` gate set) checks the pins it
can (lpac build id, resolver presence, reachability) — extend it when
you add a component. A green preflight with an unpinned component is
only evidence for THIS machine, TODAY.
