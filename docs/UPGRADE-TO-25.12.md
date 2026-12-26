# Moving to OpenWrt 25.12: what it takes

Written 2026-12-11 for the 17 species then pinned to 24.x. Since 2026-12-26
(U0b) **25.12.7 is the minimum supported release** — anything below it is
refused by the planner, the flow render, `source-image` and the ASU path —
and the vanilla image pins moved to 25.12.7; the current census is 15
species below the minimum by qualification (see
`docs/DEPRECATION-24.10.md`). `glinet-mt3000` moved on 2026-12-23 — see
"Moved off 24.x" below.
Scope: what has to be true before a unit, or a whole species, moves from
24.10.x to 25.12.x, in which order, and what has already caught us. No
upgrade was performed for this page and no version pin was changed by it: a
species pin moves in its own per-model PR, after a real 25.x flash and apply
(#607).

## Short version

- 25.12.7 is the minimum supported release (owner ruling 2026-12-25). The
  planner, the flow render and the ASU path **refuse** every species still
  qualified below it (`openwrt.version` 24.x or `snapshot`), unless
  `CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1` is set. The per-profile floors, such
  as MPTCP bonding needing 25.12, stay (#606, #607).
- All 15 species still below the minimum have images in the official
  25.12.7 tree (their `openwrt.release` pins are there; table below). None
  is waiting for an image. What is missing is a verified 25.12.7 flash and
  apply, per species — which is exactly what moves `openwrt.version`.
- **A unit already on 25.12.7 of a species still labelled 24 is served
  through the doors** until the record moves: `--version 25.12.7` on `flow`,
  `lan-migrate`, `conwrt plan` and `flash --request-image`, or
  `CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1` (`docs/DEPRECATION-24.10.md`, "A
  species refused on its own line").
- **A unit below the minimum is refused by what runs against it**: `conwrt
  apply` and `profile run` judge the release the device reports, and
  `flow run` reads it over SSH first. The NR7101 fleet on 25.12.4 is
  refused by `profile run` until each unit is upgraded to 25.12.7 (its
  ansible assets are pinned to 25.12.4 as well — the artifact and the unit
  move together).
- Two moves get confused. The **species pin** is `openwrt.version` in
  `models/*.json`, and it is a claim that the species was qualified on that
  release. The **specimen** is one physical unit; its actual firmware lives
  in the private bench registry (`docs/version-pins-ssot.md`).
- Per unit the job is: identify the specimen, count the doors, back up, pick
  the exact image, record the installed packages (they do not carry over),
  flash, verify, reinstall, record.

## What changes for the unit

| Change | Effect on the unit | Where it is already recorded |
|---|---|---|
| `opkg` becomes `apk` | `.ipk` files no longer install. Packages installed by the user never survive an upgrade: a plain `sysupgrade` carries configuration only. Kernel modules must match kernel 6.12 and come from the kmods feed | `docs/openwrt-version-compat.md`; local packages on an initramfs or tmpfs root need `apk add --allow-untrusted --force-non-repository` (AGENTS.md, AP3915i lesson 4) |
| Kernel 6.6 becomes 6.12 | Anything built against the old kernel (out-of-tree modules, locally built tools) must be rebuilt. MPTCP is enabled by default | #606: OpenWrt floors per profile and kernel-patch verification (CVE-2026-98432) |
| netifd default netmask | An `ipaddr` written without `netmask` becomes /32 (it was /24): the box answers ARP and nothing else | `docs/postmortem-2026-10-12-x1860-sysupgrade.md`; the builder emits the netmask since #152 |
| BusyBox applets | Some applets present on 24.10 are missing on 25.12.x | `docs/LPAC-OPENWRT-UPDATES.md`, "Missing Busybox Applets on 25.12.x" |
| Interface names | Some devices renamed interfaces to match their labels | `docs/version-testing-strategy.md` (reported there, not measured by us) |

## What it changes in conwrt

A unit on 25.x can only use the flows whose package steps know `apk`. These
do not:

- **OpenClash**: the install gate is `opkg`-only, so on a 25.x unit the flow
  stops at its own precondition failure (#59) instead of installing
  (`scripts/use_cases/openclash.py`, mirrored byte-for-byte in
  `crates/conwrt-core/src/plan/planners.rs`).
- **The dnsmasq-full swap**: guarded by `opkg list-installed` and installs a
  `.ipk`, so on a 25.x unit the guard is false and the swap is silently
  skipped (`crates/conwrt-core/src/plan/planners.rs`).
- **Fieldlab fingerprints and capture**: package counts and installs go
  through `opkg` and come back empty on 25.x
  (`scripts/fieldlab/fingerprint_cmd.py`, `inspect_cmd.py`, `capture_cmd.py`).

Already version-aware: the tollgate flow (branches on `.apk` or `.ipk`), the
VPN providers' `jq` install (`apk add`, then `opkg`), the planner's own
package steps (written for `apk`), and the artifact keying described in
`docs/openwrt-version-compat.md`. The x86 oracle boots 25.12.5
(`tests/integration/_pins.py`).

So a species that uses one of the three opkg-only steps needs that step fixed
before its units move. A species that does not can move today.

## Per-species status

Species still below the minimum by qualification in `models/`
(`openwrt.below_minimum`), with the image types listed for each profile in
the official 25.12.7 indexes (checked 2026-12-26; the column was read on
25.12.6 on 2026-12-11 and the types did not change). "Nothing recorded"
means the model file holds no 25.x observation: the move needs one 25.12.7
flash and apply on real hardware, then the PR that sets `openwrt.version`.

| Species | Target | Documented path | 25.12.7 images | Still needed |
|---|---|---|---|---|
| `asus-lyra-map-ac2200` | ipq40xx/generic | stock SSH (initramfs, then mtd), sysupgrade | initramfs, sysupgrade | Nothing recorded |
| `extreme-networks-ws-ap3915i` | ipq40xx/generic | stock tools: CFG1 environment and `boot_openwrt`, initramfs over TFTP, sysupgrade | initramfs, sysupgrade | Re-verify flash-boot on 25.12. Our records show 6.12 images booting via `tftpboot` and failing via `sf read` + `bootm`; a later correction (2026-11-18) blamed the load address (0x83600000), and the corrected recipe is in the model file. A 25.12 flash-boot with that recipe is not recorded there. `fw_setenv` is unavailable on this species and `kmod-mtd-rw` is fetched with `opkg` today |
| `glinet-gl-ar150` | ath79/generic | sysupgrade from OpenWrt | sysupgrade | Nothing recorded |
| `glinet-gl-ar300m-lite` | ath79/generic | U-Boot HTTP recovery (pepe2k), sysupgrade | sysupgrade | Nothing recorded |
| `glinet-gl-ar300m-nand` | ath79/nand | U-Boot HTTP recovery, sysupgrade, NOR recovery partition | factory, sysupgrade | Nothing recorded. Keep the boot arguments generic: the NAND-only default panics a NOR kernel |
| `glinet-gl-ar300m-nor` | ath79/nand | U-Boot HTTP recovery, sysupgrade | sysupgrade (no factory image in 25.12.7) | Nothing recorded. Confirm which file the recovery step takes |
| `glinet-mt6000` | mediatek/filogic | U-Boot HTTP recovery, sysupgrade | factory, sysupgrade | Nothing recorded |
| `linksys-mx4200-v1` | qualcommax/ipq807x | sysupgrade; JNAP upload or `alt_kernel` | factory, sysupgrade | Two boot partitions: check both after the move (`docs/device-recovery-status.md`) |
| `linksys-whw03-v1`, `linksys-whw03-v2` | ipq40xx/generic | sysupgrade from OpenWrt | factory, sysupgrade | Nothing recorded |
| `raspberrypi-4b` | bcm27xx/bcm2711 | SD or USB image, netboot rescue | factory and sysupgrade, ext4 and squashfs | Nothing recorded |
| `ubnt-edgerouter-x` | ramips/mt7621 | sysupgrade from OpenWrt | sysupgrade, initramfs. **No factory image** | A unit still on stock firmware cannot go straight to 25.12.7: take it to 24.10.x with the factory image, then sysupgrade. The species itself is in use on 25.12 (`docs/gotchas.md`, 2026-12-07) |
| `virtual-x86-64` | x86/64 | sysupgrade | combined images, ext4 and squashfs, BIOS and EFI | Pin only: the oracle already boots 25.12.7 |
| `zyxel-ex5700-telenor` | mediatek/filogic | sysupgrade from OpenWrt | sysupgrade | Nothing recorded |
| `zyxel-gs1920-24` | realtek/rtl839x | — | **no profile in 25.12.7** (the model is on `snapshot`) | In no stable release: the species stays below the minimum until upstream ships it |
| `zyxel-wx5600-t0` | mediatek/filogic | serial and TFTP (`-ubootmod` variant), sysupgrade; a stock-restore path is recorded | sysupgrade, initramfs factory and recovery, preloader, BL31/U-Boot | Bootloader writes are part of the path: brick-zone audit before anything (AGENTS.md) |

### Moved off 24.x

| Species | Now | Evidence on file |
|---|---|---|
| `dlink-covr-x1860-a1` | `openwrt.version` `25`, `openwrt.release` pinned to `25.12.6` | Its model file: a 25.12.5 recovery flash with the configuration applied (2026-10-08) and a 25.12.6 recovery flash (2026-12-07). On 2026-12-11 a unit was sysupgraded to 25.12.6 through `conwrt flash` and came back as a mesh peer (#1139), and an ASU bake at 25.12.6 passed the first-boot run of `docs/FAST-TEST-IMAGES.md` (section 8) |
| `glinet-mt3000` | `openwrt.version` `25`, `openwrt.release` pinned to `25.12.7` | A unit was flashed and configured on 25.12.7 (2026-12-22); the `mt3000-ssid-gate` preset was then run live on that image (2026-12-23) with USB-blackhole failover, conditional-SSID hide/restore, and status readback recorded in `docs/MT3000-SSID-GATE.md` |

## Procedure for one unit

1. **Identify the specimen.** Read `board_name` and the MAC on the unit and
   match them against the registry. A model name is not enough on a bench
   with several units of the same kind (AGENTS.md, "Verify the SPECIMEN").
2. **Count the doors** before changing anything: two independent ways back
   in (key SSH, serial, recovery mode). Fewer means attach the console first
   (AGENTS.md, "Escape-Hatch Discipline").
3. **Stage the way back**: a `sysupgrade -b` backup, the known-good image
   with its sha256 verified at download time, and the recovery command
   written next to the upgrade command.
4. **Check the overlay** if the unit has been reset or power-cycled a lot
   (`dmesg | grep -i jffs2`). Do not stack an upgrade on a sick overlay.
5. **Record what is installed.** The package list of the old system is the
   reinstall list for the new one. `.ipk` files and opkg-only feeds need an
   apk equivalent or get dropped.
6. **Pick the image** for the exact target and profile (table above) and
   verify its sha256 on both sides. If `sysupgrade` rejects the image, the
   image is wrong for the hardware. Never `-F` (AGENTS.md).
7. **Flash** by the documented path of the species. When conwrt can
   reproduce the configuration, prefer `sysupgrade -n` (fresh overlay) and
   re-apply, so that no 24.10-era configuration reaches 25.12 untested.
   Keeping the configuration is reasonable with the backup in hand and a
   console attached.
8. **Verify the first boot** the way the postmortem learned. ARP-alive but
   IP-dead points at the address configuration (netmask, routes), not at the
   boot. Keep IPv6 enabled on the probe host and solicit a router
   advertisement instead of listening.
9. **Bring the unit back**: packages with `apk`, configuration read back by
   value (`uci get`, not a textual diff), LAN and WAN reachability, then the
   shared-segment rules (`dhcp.lan.ignore='1'` and the rest, AGENTS.md,
   "Rogue-DHCP Discipline").
10. **Record**: the unit's new version in the bench registry. A species that
    passed becomes a per-model PR that bumps `openwrt.version`, run through
    `make validate-models`, `make check-pins` and
    `pytest tests/test_default_release.py`. No test pins a model's version,
    so the model file is the whole change when `openwrt.release` moves with
    it; a pin left on another line fails that suite.

## Suggested order

1. **The one with 25.12 evidence already on file**: `virtual-x86-64` (the
   oracle already boots 25.12.5). `dlink-covr-x1860-a1` was the other and
   has moved.
2. **Units already on OpenWrt, sysupgrade path, no bootloader step**: the
   remaining GL.iNet and Linksys WHW03 species.
3. **Paths that touch the bootloader or carry an open question**: AP3915i
   (flash-boot on 25.12), MX4200 (two partitions), WX5600 (`-ubootmod`),
   EdgeRouter X starting from stock firmware (no 25.12 factory image).

## What this page does not do

- No upgrade, and no pin change by this page. #607 sets the rule: one
  per-model PR per species, after a real 25.x flash and apply.
- No unit identifiers. Which physical units run which version is in the
  private bench registry; `make check-pins` prints the species census.
- Not a changelog. `docs/version-testing-strategy.md` has the release table
  and the use-case matrix; the upstream release notes have the rest.

## Sources

- `docs/version-pins-ssot.md` (which layer owns a version),
  `docs/openwrt-version-compat.md` (package managers and artifact keying),
  `docs/version-testing-strategy.md` (release table, use-case matrix)
- `docs/postmortem-2026-10-12-x1860-sysupgrade.md`
- #606 (OpenWrt floors, 24.x deprecation warning), #607 (deprecation plan)
- `models/*.json` for the species above: the 15 still below the minimum
  (`openwrt.below_minimum`), and the two that moved
- Image types: the `profiles.json` of each target under
  `https://downloads.openwrt.org/releases/25.12.6/targets/`, read on
  2026-12-11
