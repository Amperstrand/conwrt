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
| lpac bundle self-containment | every bundle published before converge **r3** (r483 `91de1216…`, r484 `da92ec79…`, the three 11-02 cuts, converge r1/r2) ships a curl HTTP driver that cannot load on a clean unit — dangling `libcurl.so.4`/`libnghttp2.so.14` symlinks (the five oldest: r483, r484 and the 11-02 cuts) and no `libatomic.so.1` (all of them). Harmless for this stack (driven through the `LPAC_HTTP=stdio` relay, which never loads the curl driver), fatal for on-router direct HTTPS (`No HTTP driver found`, #933). First self-contained bundle: **converge r3**, `lpac-25.12.4-ramips-mt7621-mipsel-r3.tar.gz`, sha256 `4b88e2d9…` | the closure gate in `build-lpac-openwrt-25.12.sh` (lpac-openwrt) run against each published artifact; live A/B on a clean 25.12.6 unit (as shipped → driver fails to relocate; + `libatomic.so.1` → TLS 200, verification passing) |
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

**Install from the feed — no SDK build (live-verified 2026-12-02).** ddimension
publishes built packages at `https://ddimension.github.io/openwrt-repo/` in
two channels per release and arch: `stable/` (tagged releases only —
`wwand-1.9.0-r1` at check time) and `main` (development). The `main` index
is cumulative: every version ever published stays installable after the
channel moves on (`pre39` and `pre44` were the newest at check time,
unverified by us). The feed build compiles bytecode
(`CONFIG_WWAND_UCODE_SOURCE` off, its default — 340,614 B) where the local
build above ships the `.uc` sources (664,629 B): same commit (`6f8f5622` pins
`PKG_SOURCE_VERSION = 748ee4a3…`), different bytes. The table above is the
from-source reproduction; this is the route with silicon behind it.

**What the production unit runs** (read-only audit 2026-12-02 — every file of
every package below hashed on the unit and compared with the feed's apk):

| Package | Version | Bytes on the unit |
|---|---|---|
| wwand | `1.10.0_pre35-r1` | the feed's, plus one line in `/etc/init.d/wwand` (below) |
| wwand-qmi | `1.10.0_pre35-r1` | the feed's, identical |
| wwand-esim | `1.9.0_pre49-r1` | the feed's, identical |
| wwand-ipa | `0.2.0_p3-r1` | the feed's, identical |
| wwand-ipad | `0.2.0_p2-r1` | the feed's, except `/usr/lib/wwand/ipad` — a local build |
| wwand-lpac | `2.3.0-r4` | bookkeeping only: `/usr/bin/lpac` is an Amperstrand/lpac build and `/usr/lib/lpac/` its bundle directory, neither from this package |

Installed from the bench package mirror, whose copies are byte-identical to
the feed's. The package files' mtimes are the source commit's time (the feed
builds reproducibly), so they do not date the install; the feed lists these
apks as published 2026-11-26. The init line (2026-11-29) and the lpac
bundle directory (2026-11-30 … 12-01) are later edits.
Note the mixed lines: the daemon is `1.10.0_pre35`, the eSIM plugin
`1.9.0_pre49`. That is the combination the unit carries, and apk resolves it
in one transaction — no dependency ties the plugin to the daemon's line. The
line-matched `wwand-esim-1.10.0_pre35-r1` is in the feed as well; we have
not run it.

apk sha256 of the six, as fetched from `main` on 2026-12-02 (the feed's
`versions.json` records commit, run and size per apk, no hashes):

```text
e2bc145adbcefbb4fa1a4f1fe72d8ef6c2f4e4a2c50737a85de1be4619ad162c  wwand-1.10.0_pre35-r1.apk       340614
ddd7f18cb64331a8f030fcd4ac93e2b0b1754f2f28c4cf7f239fef95bdb1883b  wwand-qmi-1.10.0_pre35-r1.apk   43927
0a50302912de1f8d14d215c8aa490a7d253675dc009bd19efd0739ac60d4a779  wwand-esim-1.9.0_pre49-r1.apk   20239
2ce6ca90b143851b1eb97fd88a7a5dea9388b317619ac3a40408358ac8ddb505  wwand-ipa-0.2.0_p3-r1.apk      20805
3382cfb94176197a44f4618d9cb26bd6e230ea2938203b0e4272d7ef88ec68d2  wwand-ipad-0.2.0_p2-r1.apk    306476
1321fd1c84be1d72c366cb0e11605c1e98c392a08581ee22df81e6fc828bbb4f  wwand-lpac-2.3.0-r4.apk      471291
```

**The line the packages do not carry.** In `/etc/init.d/wwand`, inside
`start_service`, right after `procd_set_param command /usr/sbin/wwand`:

```sh
	procd_set_param env LPAC_HTTP_CURL_CAINFO=/usr/lib/lpac/etc/ssl/certs/ca-certificates-gsma.crt
```

Why: `esim_bridge` spawns lpac with `LPAC_APDU=stdio LPAC_HTTP=curl`
(wwand `docs/architecture.md`) and the child inherits the daemon's
environment. Nothing in wwand sets a CA path, and the variable is not
upstream lpac's: it is read by our fork's curl backend (Amperstrand/lpac,
`driver/http/curl.c`), which verifies the SM-DP+ certificate by default and
takes the bundle from `LPAC_HTTP_CURL_CAINFO` — here the GSMA bundle the
stack table pins. Upstream lpac verifies nothing at v2.3.0, and on `main`
(its #452) only on opt-in, through `LPAC_HTTP_SSL_VERIFY` and
`LPAC_HTTP_TRUST_STORE`. So the line matters only together with the fork's
lpac: with the feed's stock `wwand-lpac` it is inert. The fork and upstream
also read `LPAC_HTTP_SSL_VERIFY` with opposite defaults — reconcile that
before the fork is rebased. With this one line the script hashes exactly as
the production unit's
(`bd43b5bfc3b0c8a0a1f7ccc4a6bd12892d3d2bddf86ef12943357d4071aab4fe`): it is
the package's file plus nothing else. Two properties to know: apk does not
report the edit (`/etc/init.d` is a protected path, `apk audit` is silent —
diff the file against the package's copy instead), and `apk del wwand`
leaves the edited script behind.

**The procedure, as run on a clean unit** (a second NR7101 on stock 25.12.6,
no wwand, restored to baseline afterwards):

```sh
# 0. The unit needs egress, a correct clock, and its own release repos
#    reachable — apk pulls ucode-mod-struct and kmod-rmnet from them.
# 1. One-time trust bootstrap: the only --allow-untrusted in the flow.
#    It installs /etc/apk/keys/ddimension.pem and two repository lists.
apk --allow-untrusted \
  -X https://ddimension.github.io/openwrt-repo/main/openwrt-25.12/mipsel_24kc/packages.adb \
  add ddimension-feed
# 2. Check what landed before relying on it, then refresh.
sha256sum /etc/apk/keys/ddimension.pem   # a7c3ffb3838b0a810a50e95d3239d62cff3806ec8d87c34c17fb41ca1cde4f3e
apk update                                # no "UNTRUSTED signature" line
# 3. The production set, version-pinned.
apk add wwand=1.10.0_pre35-r1 wwand-qmi=1.10.0_pre35-r1 \
        wwand-esim=1.9.0_pre49-r1 wwand-ipa=0.2.0_p3-r1 \
        wwand-ipad=0.2.0_p2-r1 wwand-lpac=2.3.0-r4
# 4. The daemon starts during step 3, before its backend exists.
/etc/init.d/wwand restart
# 5. The gate — this exact banner. "backends: NONE" means step 4 was skipped.
logread | grep 'wwand 1.10.0_pre35-r1; backends: qmi'
```

For the eSIM stage, add the init line above and restart again. The check is
the daemon's environment, not the log (the process is named `ucode`, so
`pidof wwand` finds nothing):

```sh
/etc/init.d/wwand restart
p=$(ps w | grep '[/]usr/sbin/wwand' | awk '{print $1}')
tr '\0' '\n' < /proc/$p/environ | grep LPAC_HTTP_CURL_CAINFO
```

The path it names must exist: that is the lpac bundle of the stack table,
and the feed's `wwand-lpac` does not put it there. On the clean unit the
line was applied and the environment verified; the lpac replacement itself
was not redone there.

What the run also showed:

- **Plan:** 8 packages — the six plus `ucode-mod-struct` and `kmod-rmnet`
  from the official repos — 10.4 → 13.2 MiB, six version-pinned world
  entries. No init script and no config file comes from the eSIM-side
  packages.
- **The restart is not optional:** started mid-install the daemon logs
  `backends: NONE — install wwand-qmi, -mbim or -ncm` and never recovers on
  its own.
- **A fresh install reports `no modems managed`** (`wwandctl status`), and
  that is not a failure: the daemon blocklists the device the stock `wan`
  claims (`/dev/cdc-wdm0 (interface wan, proto qmi)`). Managing the modem is
  the Stage-2 interface change in NR7101-CELLULAR-GUIDE.md.
- **The pin holds:** `apk upgrade --simulate` proposed only a dnsmasq
  revision bump, for the base pair and for the full set alike, and
  `apk upgrade --available --simulate` (base pair) same-version replacements
  of rebuilt official packages plus that bump. `apk list --upgradable` lists
  the newer feed versions, but it is not a plan. Only an explicit
  `apk add wwand=<version>` moves the pin.
- **Trust is enforced on the device:** with the feed's list present but its
  key removed, `apk update` refuses the index (`UNTRUSTED signature`, exit
  1) and `apk extract` refuses the package (exit 99).
- **Without egress,** every fetch fails with
  `wget: Failed to send request: Operation not permitted` and apk installs
  nothing. That text is a routing problem, not a permission one.
- **Not verified:** reboot persistence (the service is enabled, S19/K84),
  modem-managed operation on the clean unit, the eSIM verbs, and the lpac
  override.

Egress: apk fetches with uclient-fetch, which behind an `http_proxy` sends a
plaintext absolute-form request and never CONNECTs — on 25.12 there is no TLS
between apk and a proxy, so do this only over a network you trust; the
device-side signature check above is what protects the packages. A unit
without a clock source needs its date set before the first fetch (the clean
unit was six weeks behind).

Upgrading the production unit's modem daemon bounces the real data session,
so any *future* bump of this pin is owner-gated — this one is already in
place.

## Rule for every future run

Pins drift. The preflight (`esim-dryrun` gate set) checks the pins it
can (lpac build id, resolver presence, reachability) — extend it when
you add a component. A green preflight with an unpinned component is
only evidence for THIS machine, TODAY.

