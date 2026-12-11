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
| lpac (what the role installs) | **Amperstrand/lpac @ `a78a498712fa3e16413db0a7afaae5ea06facb75`**, release `v2.3.0-amperstrand-converge-a78a498-r3` on **Amperstrand/lpac** (the public fork) — asset `lpac-25.12.4-ramips-mt7621-mipsel-r3.tar.gz`, sha256 `4b88e2d9…`; no-cancel gate + `-b` replay + MSS 250, self-contained, non-invasive bundle layout. The four values the `nr7101_esim` role verifies are its defaults (`ansible/roles/nr7101_esim/defaults/main.yml`); the three other bundles of the same line are in "lpac bundles" below | r3's release notes (the closure fix for #933) and the self-containment row below. It replaces `b8f921b4` / `v2.3.0-amperstrand-r484` (`da92ec79…`), an ancestor of the same line whose bundle cannot load its curl driver |
| lpac build toolchain | OpenWrt SDK 25.12.4 ramips/mt7621 — the script hash-checks the SDK tarball, the `libatomic1` apk and the file inside it before it builds; musl ABI compatible with 25.12.6 runtime | `build-lpac-openwrt-25.12.sh` in **Amperstrand/lpac-openwrt**, `main` at `60de4245eee9b78f4728fa18d037fd377b2894ae` (sha256 `25ff42a2…`). The first three published bundles were built with its `5ce81f72ff6f1f5043af90e2ade94fe031ca723a` version (sha256 `5f6a8535…`); r5 with the `60de4245` one, which also checks the feed pins the SDK carries and the lpac source pin (lpac-openwrt#18) |
| lpac bundle self-containment | every bundle published before converge **r3** (r483 `91de1216…`, r484 `da92ec79…`, the three 11-02 cuts, converge r1/r2) ships a curl HTTP driver that cannot load on a clean unit — dangling `libcurl.so.4`/`libnghttp2.so.14` symlinks (the five oldest: r483, r484 and the 11-02 cuts) and no `libatomic.so.1` (all of them). Harmless for this stack (driven through the `LPAC_HTTP=stdio` relay, which never loads the curl driver), fatal for on-router direct HTTPS (`No HTTP driver found`, #933). First self-contained bundle: **converge r3**, `lpac-25.12.4-ramips-mt7621-mipsel-r3.tar.gz`, sha256 `4b88e2d9…`; the three bundles published after it are self-contained too | the closure gate in `build-lpac-openwrt-25.12.sh` (lpac-openwrt) run against each published artifact; live A/B on a clean 25.12.6 unit (as shipped → driver fails to relocate; + `libatomic.so.1` → TLS 200, verification passing) |
| AT-tty resolver | `lpac-at-tty` (conwrt-bench, deployed /usr/bin/lpac-at-tty on the bench shape — the distill into public conwrt is tracked) | the dry-run's shuffle gate |
| eSIM flow harness | `esim-dryrun.sh` + `esim-http-relay/relay.py` + `lpac-at-tty` (conwrt-bench a151869) | 7/7 gates + the expected-outcome debrief |
| SM-DP+ TLS trust | the GSMA RSP2 CI bundle (`/root/vpcd-nr7101/ci-bundle.pem` — the relay's `CTX`) | the TLS gate; the default CA store CANNOT verify the SM-DP+ chain (8.1.1's sibling lesson) |
| 9eSIM card | EID `89086030…62` (the full EID lives in the private inventory), production GSMA CI (euiccCiPKId `81370f51…`) — no free/public code is obtainable for it (EID-locked family + empty pools + SGP.26 PKI mismatch: see FREE-PROFILE-AVAILABILITY.md) | felixfelix-bot #868 |

## lpac bundles: which is which, and which one is pinned (2026-12-05; r5 added 2026-12-06)

Four bundles of the `converge/no-cancel-plus-replay` line are published on
Amperstrand/lpac. All four are in the non-invasive layout (`usr/bin/lpac`,
`usr/lib/lpac/…`), 17 files and 3 symlinks each, built with the SDK and the
script of the toolchain row above:

| Release | Source commit | Asset | Asset sha256 | Status |
|---|---|---|---|---|
| `v2.3.0-amperstrand-converge-a78a498-r3` | `a78a498712fa3e16413db0a7afaae5ea06facb75` | `lpac-25.12.4-ramips-mt7621-mipsel-r3.tar.gz` (2,348,014 B) | `4b88e2d922e0d5551c5902a0a85cc627310bbbaf08ab4f6722bae95a3b4abdba` | **What the role installs.** Its exact tarball has not been rebuilt from source |
| `v2.3.0-amperstrand-converge-a78a498-r4` | the same commit | `lpac-25.12.4-ramips-mt7621-mipsel-r4.tar.gz` (2,345,908 B) | `8b855f0b348502a1fbd7bcb5830cf06e4ac5fa995662ba346cf1aa502760bc4c` | The content of r3, rebuilt from source: all 20 manifest entries equal. The "latest" release. The role does not install it |
| `v2.3.0-amperstrand-converge-b3b9789-r1` | `b3b9789fbc3fb96b3979cc437d04d42b7f1d8735` | `lpac-25.12.4-ramips-mt7621-mipsel-b3b9789-r1.tar.gz` (2,345,033 B) | `e3889be8c017a9f7e9e661c1e06d892eb5dca5cd4a024a4aef085bcd71365250` | Pre-release. One file differs from r4: `usr/bin/lpac`, 44,352 B, `1f2a65ae650e78967b249da69e860b7545fd611faf6475d6cc26eb4c66f3e653` — `--help` without a card (#857). Nothing is installed from it |
| `v2.3.0-amperstrand-converge-568ca9e-r5` | `568ca9e778e2cd9827a4552cb1d3d87bb55808a5` | `lpac-25.12.4-ramips-mt7621-mipsel-r5.tar.gz` (2,347,737 B) | `6ab9095441f4746863239d51b60eb658a6bc1c1efcbdbe4141c8299051affac5` | Pre-release. The line's tip: r3 plus four code changes — the AT driver ends a command on a modem's final result (Amperstrand/lpac#25), `--help` without a card (#857), the class-guard cleanup, es10b keeping its response on an error (#17). Four of the 20 entries differ from r4: `usr/bin/lpac`, both AT drivers, `libeuicc.so.2`. Built twice to the same bytes. Proven on the built bytes, host-side only: qemu-user against a fake modem. No unit runs it. The role does not install it |

`usr/bin/lpac` in r3 and r4 is `61d5162e7f6702ff945e6f2fc386299a2a97bd8193be34f1e9cd8376aa068df3`
(42,160 B). In r5 it is
`a4c1ac9d8767d0d3e4d8ddaade1c79404ca253f558fe5e52c00709b9867f9276`
(44,352 B).

**What is proven for each** — each release's notes carry the detail:

- r3: the exact tarball, extracted at `/` on a clean 25.12.6 unit. All five
  drivers relocate, `lpac version` prints `2.3.0.r489.a78a498712fa`, the
  stdio-bridge invocation reaches the APDU stage with `LPAC_HTTP=curl`, and
  HTTPS to two hosts returns 200 with verification passing.
- r4: not installed on a router as this tarball. Its files are r3's, and it
  was rebuilt to the same bytes on Ubuntu 24.04, Debian 12 and Debian 13.
- `…-b3b9789-r1`: on a unit without a SIM, as that tarball — per-file hashes
  after extraction, every driver loaded by the unit's own loader, `lpac
  version`, 21 of 21 help forms; with the same content on a unit with a live
  eUICC — `chip info` and `profile list`.
- r5: nothing on a router. Under qemu-user, on the published bytes, against a
  fake modem: with no card seated, r4 exits after 10.02 s on `AT command
  timeout (10000 ms)` and r5 after 0.02 s on `AT final result: +CME ERROR: 0`;
  with a card seated, `chip info` and `profile list` print the same output; the
  r3 kit's 34-cell load-path matrix gives 32 cells equal and the two
  `cme-error` cells no longer waiting; `lpac --help` exits 0 without an APDU.
  The published tarball was downloaded back and compared with the build:
  identical. No cell exercises #17 on a card.

None of the four notes records a download, enable, disable or delete as run.
Read the notes before relying on a write to a card that they do not list.

**The pins the role enforces** (`ansible/roles/nr7101_esim/defaults/main.yml`):

```yaml
nr7101_esim_lpac_release: "v2.3.0-amperstrand-converge-a78a498-r3"
nr7101_esim_lpac_asset: "lpac-25.12.4-ramips-mt7621-mipsel-r3.tar.gz"
nr7101_esim_lpac_sha256: "61d5162e7f6702ff945e6f2fc386299a2a97bd8193be34f1e9cd8376aa068df3"
nr7101_esim_asset_sha256: "4b88e2d922e0d5551c5902a0a85cc627310bbbaf08ab4f6722bae95a3b4abdba"
```

The role does not download. An operator stages the asset at `/tmp/<asset>` on
the host; the role checks the tarball's sha256 before the transfer and the
binary's after extraction, and refuses a staged bundle that is not the pinned
asset (`nr7101_esim_allow_unpinned_bundle: false`). It installs under
`/opt/converge-r3`. The role README and `docs/NR7101-ESIM-PLAYBOOK.md` carry
the same release, asset and tarball sha256.

Before staging anything, two host-side checks:

```sh
sha256sum lpac-25.12.4-ramips-mt7621-mipsel-r3.tar.gz   # must print 4b88e2d9… — the role's pin
conwrt esim-bundle --artifact lpac-25.12.4-ramips-mt7621-mipsel-r3.tar.gz --verify-only
```

The second is the dynamic-closure and write-set check: every ELF's needed
libraries resolve inside the bundle or in the base image, and nothing extracts
outside `/usr/lib/lpac/`, `usr/bin/lpac` and `usr/bin/curl-ossl`. A sha256
cannot see that class — every bundle before r3 passed a hash check and could
not load on a clean unit.

**Moving the role to r4** is three default values — the `…-r4` tag, the
`…-r4.tar.gz` asset, the `8b855f0b…` tarball sha256 — and the two documents
that repeat them. The installed files do not change. It still waits for one
run of the role on a unit with the r4 asset staged, because the values the
role verifies against change (AGENTS.md, "Test Before You Commit"). Moving it
to r5 is those three plus the binary's own sha256 (`nr7101_esim_lpac_sha256`:
the installed `usr/bin/lpac` changes), so the same rule applies: one run on a
unit with the r5 asset staged first. What r5 changes is in its row.

**The source line, past the bundles.** The line's tip is
`568ca9e778e2cd9827a4552cb1d3d87bb55808a5`: `b790592` plus Amperstrand/lpac#25,
the AT driver ending a command on a modem's final result, `+CME ERROR` and
`+CMS ERROR`. Before it, the driver took the line for data and waited to its
deadline — ten seconds on the NR7101. `b790592` is `b3b9789` plus
Amperstrand/lpac#17: when a STORE DATA fails mid-stream, the response
accumulated so far is kept, and a complete ProfileInstallationResult in it is
reported instead of `unknown,unknown` (Amperstrand/lpac#12). Bundle r5 is built
from the tip, so both fixes are in a published bundle. **No unit runs either**:
what is proven is host-side (r5's row above), and none of it should be said to
have silicon behind it. Four at-driver fixes sit on their own unmerged
branches and are in none of the four bundles: `536c9906`
(`fix/at-csim-close-on-init-failure`), `4122a8a7` (`fix/at-csim-uppercase-hex`),
`aeb4951` (`fix/at-channel-table-20`), `9ec586cb` (`fix/pcsc-uint8-truncation`).

## The wwand question (resolved 2026-12-01: the fork is upstream — pin upstream)

**2026-12-06:** the production unit no longer runs the pin table and the
"what the production unit runs" table below — both were moved to the
`pre60` line on that day. They stay as the 2026-12-02 record; the current
set, the bump procedure and its gate changes are in the dated section at
the end of this chapter.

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

**The stable pin the NR7101 runs now (2026-12-09) — ADR 0014 Q1 answered.**
The bench unit was moved from the from-source `1.10.0_pre35` tree to the
`stable` channel: no `main`-channel fix is required for adoption, so it does
not take a pre-release. Installed from
`https://ddimension.github.io/openwrt-repo/stable/openwrt-25.12/mipsel_24kc/packages.adb`
(already in `/etc/apk/repositories.d/ddimension.list`), fetched with `apk fetch`
and hashed on the unit:

| Package | Version | Bytes | sha256 |
|---|---|---|---|
| `wwand` | `1.9.0-r1` | 306,197 | `9aff62b21029f9ac9386d3ee6295db1ab83a8506ab6c0bdbfdff59df9b0849f4` |
| `wwand-ncm` | `1.9.0-r1` | 21,606 | `fc990ae33217bac7adf09738dc361e09bd72da80eb95764262642c4440aec7a3` |
| `wwand-qmi` | `1.9.0-r1` | 42,117 | `b0f4fd5e0b89dce233bf21d794ff37dad25ea98ae610bed1019977f6bba0b30c` |

`wwand-esim` is not installed on this unit (that is N2). The install record,
the boot trace and the two defects it exposed are in
[NR7101-WWAND-ADOPTION](NR7101-WWAND-ADOPTION.md). Note that the feed's apk
index is `packages.adb`; `apk fetch` fails until `apk update` populates it.

**A version pin cannot be fetched on the unit (measured 2026-12-10).** With the
index populated, `apk fetch wwand=1.9.0-r1` fails on apk-tools 3.0.5
(`wwand: unable to select package (or its dependencies)`), and so does
`apk fetch wwand=1.8.0-r1` — a version that is *not* installed — while
`apk fetch wwand` (bare, no `=version`) downloads `1.9.0-r1`. So the pin-form
fetch above is history, not a procedure ([#1088](https://github.com/Amperstrand/conwrt/issues/1088)).
What reproduces the pin is the artifact URL, hashed off the unit:

```text
https://ddimension.github.io/openwrt-repo/stable/openwrt-25.12/mipsel_24kc/wwand-1.9.0-r1.apk
  9aff62b2…49f4   306197 B
…/wwand-ncm-1.9.0-r1.apk   fc990ae3…aec7a3    21606 B
…/wwand-qmi-1.9.0-r1.apk   b0f4fd5e…0b30c     42117 B
```

Re-downloaded 2026-12-10: all three byte-identical to the table above. The
same rule as `main`, then — fetch the URL, check the hash — and the version
selector is not an option on this unit.

**A `main`-channel pin is fetched by exact URL, never by package name
(measured 2026-12-09).** `stable` serves `wwand 1.9.0-r1`; `main` has moved to
`1.10.0_pre61-r1` and its `index.json` no longer lists `pre35`. The artifact
is still there and still hash-identical (re-downloaded:
`e2bc145a…162c`, 340,614 bytes), but `apk add wwand=1.10.0_pre35-r1` fails,
and an install that trusts the index silently gets a different build than
this pin. Fetch the URL, check the hash. For a unit that must stay up, prefer
`stable` — see [ADR 0014](../adr/ADR-0014-wwand-cellular-layer.md) Q1.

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

## 2026-12-06 — the wwand pin moved: the production unit runs the pre60 line

**Status after 2026-12-09.** This section is the record of the 2026-12-06
move and of what a bump changes on a unit. The set the NR7101 runs since
2026-12-09 is the `stable` channel one, in "The stable pin the NR7101 runs
now" at the top of this chapter and in
[NR7101-WWAND-ADOPTION](NR7101-WWAND-ADOPTION.md).

Owner-directed the same day; applied at 14:26Z and re-checked to T+335 min
(20:02Z: same daemon pid throughout, no respawn; at T+88 min a 274 KB fetch
through the modem was byte-identical to the host's copy; DNS answered
and ICMP lost 0 % in every check that ran them, the last at T+335 min).
The tables above are the 2026-12-02
record and stay as written. This section is the state since then, plus the
parts of a *bump* that the clean-unit procedure above never exercises.

| Package | Was (12-02) | Now | apk sha256 |
|---|---|---|---|
| wwand | `1.10.0_pre35-r1` | `1.10.0_pre60-r1` | `2ebcdaecf63f34bd936cd08a173d55faa95214bf0d33a615cec20c72c0680fec` |
| wwand-qmi | `1.10.0_pre35-r1` | `1.10.0_pre60-r1` | `76c20f1548ec2c587134c944ef544efee458eaca714aaa9574247b1cebf60de8` |
| wwand-esim | `1.9.0_pre49-r1` | `1.10.0_pre60-r1` | `8771718d55cfe8179c94b18274c370fec416975b8a3321839401deae6ced8cde` |
| wwand-ipa | `0.2.0_p3-r1` | `0.2.0_p4-r1` | `01da5050599caf03e8cf5a0a58844c62c99440a34ff79737bfb60797c9cc4246` |
| wwand-ipad | `0.2.0_p2-r1` | unchanged | — |
| wwand-lpac | `2.3.0-r4` | unchanged | — |

Daemon, backend and eSIM plugin are on one line for the first time: wwand
source `96360d5c9a0b2f9408c99ff899f3ffc3a10e19b0` — 25 commits after the
`748ee4a3` of the pin table — and `wwand-ipa` source
`451b7cc84e58a74bcd5b855e66836be21d0f70d8`, both from the feed's `main`
index published 2026-12-06T11:31:31Z (feed commit
`723556e18ef3e0e21fe30901eb37da1c34212391`). `/etc/apk/world` now carries
the four `name=version` pins. The two untouched entries keep the meaning the
12-02 table gives them: `wwand-lpac` is bookkeeping, and the lpac on the
unit is the fork's bundle.

What the 25 commits change for a single-card QMI unit: read from the diff,
then watched on the wire — nothing in the data path (QMAP v5 over rmnet,
same before and after) or the eSIM path (lpac as a stdio child of the QMI
APDU bridge; same three profiles, `SGP.22 2.2.2`). The robustness fixes land
on their own: a plugin's throw no longer ends the daemon (`f63ef05`), spawn
children get SIGPIPE back (`344388d`), a partial upgrade is named as such
(`08e11b0`). The rest is MBIM, MHI and PCIe work, LuCI role plumbing and
docs.

**The host suite, before and after.** Run on the host, the source suites of
both lines end with one red suite: `test_fcc_fibocom: 16 checks, 4
failures` (pre35: 70 suites, 8390 checks, 69 green; pre60: 72 suites,
8662 checks, 71 green). It is the host, not the line: the suite reads the
machine's own SMBIOS table and its checks assume one without a type-133
entry (`tests/test_fcc_fibocom.uc:48`); a host that has one — this one
does — fails four checks on both lines. Compare the *set* of red suites
before and after a bump, not the exit code: it is non-zero on both.

**Three things a bump has that a clean install does not.**

1. **The transaction does not restart the daemon.** apk ran the four
   `post-upgrade` hooks and left the old process alone — pid unchanged, old
   code still serving — until an explicit `/etc/init.d/wwand restart` 36 s
   later. The data session bounces at the restart, not inside the
   transaction, so the restart is its own step and its own choice of
   moment (not while `ipa: polling the eIM` is in the log).
2. **The edited init script is carried over, not upgraded.** `/etc/init.d`
   is a protected path: apk left the edited pre35 script in place and wrote
   the package's new script as `/etc/init.d/wwand.apk-new`. The pre60 script
   is not the pre35 one — it adds `_host_shutdown()` to the shutdown hook
   (the modem is told last, inside one deadline under procd's 15 s) — so
   keeping the old script would have run a pre35 hook against a pre60 daemon.
   The anchor line is unchanged, so the CA line goes onto the NEW script:
   take `wwand.apk-new`, insert the line after
   `procd_set_param command /usr/sbin/wwand` (exactly one match), install
   the result over `/etc/init.d/wwand`, remove `.apk-new`. Gate on hashes:
   the package's script is `27c23a274ffc1cb9a192ac190c59f8026c822fa03cec542857cd415063a55f9c`,
   the script with the line is
   `8e4a193bd5b0f4b10ab8e8a0aaa0a10d0a1ed7d244b9f94581ab80145991f4ee`; then
   the daemon's environment shows the variable after the restart.
3. **Trust is in the index — and the way back is not.** On the feed,
   `packages.adb` is signed (key id `5e3ddb99df9b4426373ee1de4991dac4`, the
   `ddimension.pem` of step 1) and the `.apk` files are not. Three
   consequences, each run on the unit in a RAM scratch root with a copy of
   the package database:
   - a loose file without `--allow-untrusted` is refused:
     `ERROR: <file>: UNTRUSTED signature`;
   - by index, apk checks each package file against the digest the signed
     index records before it installs anything (apk-tools 3.0.x,
     `src-database.c`: the install path passes the index record's digest to
     `apk_extract_verify_identity()` before extracting). One flipped byte:
     `ERROR: <pkg>: file integrity error`, exit 1, database unchanged. The
     bump therefore needs no `--allow-untrusted` at all;
   - the same flipped byte is refused as a loose file too:
     `--allow-untrusted` forgives a missing signature, never a bad checksum.

```sh
# <repo> holds the feed's packages.adb and the apks beside it, under their feed names;
# <keys> holds ddimension.pem — the unit does not need the feed in repositories.d for this
apk --keys-dir <keys> --repository <repo>/packages.adb --no-network \
    add wwand=1.10.0_pre60-r1 wwand-qmi=1.10.0_pre60-r1 \
        wwand-esim=1.10.0_pre60-r1 wwand-ipa=0.2.0_p4-r1
# gate: exit 0, four "Upgrading" lines, no UNTRUSTED line, the world's four pins
# then step 2 above, then — as its own step — /etc/init.d/wwand restart
```

The previous set was staged beside it, sha256 recorded on the host before
the transaction, and a watchdog on the unit held the rollback
(`apk add --no-network --allow-untrusted --force-non-repository <the four
old apks>`, then the old init script and a restart) until the checks passed
and it was cancelled by hand. That path is file-based by necessity: the
current index no longer lists `wwand-esim-1.9.0_pre49-r1`, so the mixed set
has no index-trusted way back — one more reason the line-matched set is the
one to keep.

**The gate line is not what step 5 says.** The banner lists every *loadable*
backend and prints `name (version)` for one that is not at the daemon's
version; that suffix is the one-line test for a mixed line. Grep the prefix,
not the whole list — `logread | grep 'wwand 1.10.0_pre60-r1; backends:'` —
then check that no backend name carries ` (`.

**Files with no owning package.** 32 files under `/usr/share/ucode/wwand/`
on the unit belong to no package: a `main.uc` byte-identical to pre35's,
`modem_mbim.uc`/`modem_ncm.uc` that are neither pre35's nor pre60's, with
their codecs, apntest, gps, and the hand-copied rsim plugin. The entry
points are the packages' compiled bytecode (`/usr/sbin/wwand`,
`/usr/bin/wwandctl`), so the orphan `main.uc`
is not what runs — but the orphan backends are why the banner reads
`backends: qmi, mbim, ncm` with only `wwand-qmi` installed, and the rsim
plugin is November code inside a pre60 daemon. `apk info -W <file>` names
the owner or says there is none; the 12-02 audit hashed package files only,
so add that check before the next bump (#1012).

**What the first hour showed.**

- **eIM poll:** `wwand-ipa`'s plugin polled six minutes after the daemon's
  start (one observation), then after each failure retried later: 10
  minutes, then 20, then 40 (failures at 14:35, 14:47 and 15:10Z; retries
  at 14:45, 15:07 and 15:50Z; the next is due an hour after its failure).
  `connect failed (-68)` is the eIM living on a network the unit
  has no address on — the old daemon failed the same way at 13:55Z, an
  hour before the bump. The daemon survives the failed polls; nothing
  about them is a regression. Through T+335 min the cadence held at one
  failed run an hour (eight in a row).
- **The old daemon faults at exit.** Every `wwand restart` or `stop`
  observed since at least 2026-12-05 logs one kernel line, `sending SIGSEGV
  to ucode for invalid read access` with the program counter in
  `libucode.so.20230711`, as the old process tears down. Fourteen in
  `dmesg`, thirteen of them before the bump; the fourteenth is the bump's
  own restart. It happens after shutdown, the new process is unaffected,
  and it predates the bump. Not reproduced in standalone ucode (pending
  timers, handles, 112K objects of churn, a published ubus object with a
  request in flight): a reproducer is the open item (#1011), and what an
  upstream report would need first.
- **Config warnings:** the modem section carries `startup_delay` and `apn`;
  pre60's parser reports both as `unknown option … (ignored)` at start.
  Neither is a modem option in the pre35 source either, so the bump dropped
  nothing — they are inert options in the unit's own configuration.

## Rule for every future run

Pins drift. The preflight (`esim-dryrun` gate set) checks the pins it
can (lpac build id, resolver presence, reachability) — extend it when
you add a component. A green preflight with an unpinned component is
only evidence for THIS machine, TODAY.

A bundle is "the same" when its content manifest says so, line by line —
not when its name is one letter on. r4 against r3: 20 of 20 entries equal.
`…-b3b9789-r1` against r4: 19 equal, `usr/bin/lpac` different. r5 against r4:
16 equal, four different. And a source commit is not a bundle: a unit can be
said to run only what a published artifact's manifest shows. The line's tip
`568ca9e…` has one, r5 — and no unit runs it.
