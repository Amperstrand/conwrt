# OpenWrt 24.10 is deprecated

OpenWrt 25.12 is conwrt's default line. OpenWrt 24.10 is deprecated: it still
works, nothing is refused for being on 24.10, and every path that sources a
24.10.x image says so. Written 2026-12-11. The web wizard is the one place
that left the line outright: it offers 25.x only ("The wizard offers 25.x
only", #1433). The staged plan behind this page is #607; what it takes to
move a unit is `docs/UPGRADE-TO-25.12.md`.

## What changed

| | Before | After |
|---|---|---|
| Repo default for a vanilla image (`DEFAULT_RELEASE`) | `24.10.2` | `25.12.6` |
| Models without `openwrt.release` | sourced `24.10.2`, whatever line they were qualified on | source the default, `25.12.6` |
| Species qualified on 24.x that had no pin | sourced `24.10.2` by inheritance | carry an explicit `openwrt.release` pin to `24.10.2`, so they source the same image as before |
| Sourcing a 24.10.x image | silent | a deprecation warning, before anything is downloaded |

`DEFAULT_RELEASE` lives in two places that must agree:
`scripts/conwrt/image_source.py` and `crates/conwrt-image/src/vanilla.rs`.
`scripts/gen_status.py` reads both literals and refuses to generate the
README's status block when they differ.

25.12.6 was the newest 25.12.x on `downloads.openwrt.org`, and the first entry
of ASU's `latest.json` (`["25.12.6", "24.10.8"]`), on 2026-12-11. The last
24.10 release is 24.10.8.

## Why

24.10 is past end-of-support (September 2026). Its 6.6 kernels carry unpatched
CVEs, among them CVE-2026-98432, fixed at 6.6.159 (README, "Security &
platform floors"). The QEMU oracle already boots 25.12.5
(`tests/integration/_pins.py`).

## What you see

- `conwrt flash` on a model that resolves to 24.10.x logs
  `WARNING: OpenWrt 24.10.2 is DEPRECATED: …` before fetching the image.
- `conwrt source-image` (and `make source-image`) prints the same line on
  stderr, then downloads.
- `conwrt plan` and `conwrt apply` against a model with `openwrt.version`
  `24`/`24.10` carry a plan-time warning. That one predates this change
  (#606) and is not changed here.

The warning depends on the release, not on how it was chosen: an explicit
`--release 24.10.8` is honoured and warned the same way.

## The wizard offers 25.x only

The web wizard (`docs/wizard.html`) shows what `docs/wizard-bundle.json`
holds, and `python3 scripts/generate_site.py` bakes that file. Since
2026-12-24 (#1433) the bundle carries the 25.x track alone: `versions` is
`["25"]`, the line of `DEFAULT_RELEASE` (`offered_line()` in
`scripts/generate_site.py`), and every render it holds names 25.12.7 (baked
2026-12-25).

The 14 species whose `openwrt.version` is a 24.x track are still listed
("Who is on what" counts 15 by the image they source: `zyxel-gs1900-24e`
is qualified on 25 and sources 24.10.2). What the page shows for
them is the 25.12 recipe, and it says so next to the recipe: "This model is
qualified on OpenWrt 24, which this wizard does not offer. The recipe below
is rendered for OpenWrt 25 and has not been run on this model." No
`openwrt.version` was changed to get there: that field is a claim of
qualification, not a preference. Before, the bundle held a `24` and a `25`
render for every species alike, and the page could switch between them
without saying which one the species had been run on.

**The command line is not changed.** `conwrt flow` still renders a species
on the track its `openwrt.version` names — the newest 24.10.x, with `opkg`
in the header, for `extreme-networks-ws-ap3915i` — and prints no
deprecation warning of its own: the warning under "What you see" is on the
paths that source an image and at plan time, not on `flow`.

**What it costs, offline.** When the downloads listing cannot be read, the
committed bundle stands in for it (`latest_openwrt_version` in
`scripts/profile/target.py`), and it now records the 25.x line only:

- `conwrt flow` on a species qualified on 24.x, without `--version`, is
  refused instead of rendered from the bundle's record:
  `track "24" names no release — https://downloads.openwrt.org/releases/
  could not be read, and wizard-bundle.json records no 24.x release. Pass a
  full release (--version N.M.K).` Online nothing changes: the listing
  decides.
- `conwrt asu-preview` leaves such a species' track as asked and marks the
  row `unresolved` (`resolve_asu_version` in
  `scripts/firmware-manager.py`). The live `flash --request-image` is not
  affected: it asks ASU's `latest.json`, which listed 24.10.8 on 2026-12-11.

A species gets its own recipe back by leaving 24.10 ("How a species leaves
24.10"): once `openwrt.version` says `25`, the next bake records it on the
offered line.

## Who is on what

Read from `models/*.json` with `DEFAULT_RELEASE` applied; every model's
resolution is asserted in `tests/test_default_release.py`.

**15 species are pinned to 24.10.2.** Each was sourcing that image before, so
nothing changes for them today. A pin means "not requalified on 25.x yet",
never a preference:

`asus-lyra-map-ac2200`, `extreme-networks-ws-ap3915i`, `glinet-gl-ar150`,
`glinet-gl-ar300m-lite`, `glinet-gl-ar300m-nand`, `glinet-gl-ar300m-nor`,
`glinet-mt6000`, `linksys-mx4200-v1`, `linksys-whw03-v1`,
`linksys-whw03-v2`, `raspberrypi-4b`, `ubnt-edgerouter-x`, `virtual-x86-64`,
`zyxel-gs1900-24e`, `zyxel-wx5600-t0`.

14 of the 15 declare `openwrt.version` `24`/`24.10`. `zyxel-gs1900-24e`
declares `25` and is the one deliberate exception: 25.12 renames its image
profile to `zyxel_gs1900-24e-a1`, so without the pin `source-image` would ask
for a file that no longer exists. It moves when profile and version move
together in its own PR.

**8 species pin a 25.12.x release** and none is on the deprecated line:
`comfast-cf-wr632ax` and `glinet-gl-e750` (`25.12.5`);
`dlink-covr-c1200-a1`, `dlink-covr-x1860-a1`, `glinet-mt3000` (`25.12.7`);
`zte-mf286d`, `zyxel-ex5700-telenor`, `zyxel-lte3316-m604` (`25.12.6`).
All eight declare `openwrt.version` `25`.

`dlink-covr-x1860-a1` was the first species to leave 24.10 by the procedure
below. Its flash-and-apply runs on 25.12 were already on file — a 25.12.5
recovery flash with the configuration applied (2026-10-08), a 25.12.6
recovery flash (2026-12-07), and 25.12.6 sysupgrades after which the mesh came
back (#1139; `docs/FAST-TEST-IMAGES.md`, section 8) — while
`openwrt.version` still said `24`. That disagreement had a cost: the ASU path
bakes the `version` branch, so `conwrt flash --request-image` would have built
this species a 24.10 image (#1139).

`glinet-mt3000` followed on 2026-12-23: a unit was flashed and configured on
25.12.7, and its live uplink-failover + conditional-SSID gate is recorded in
`docs/MT3000-SSID-GATE.md`.

**6 species follow the default** and moved with it, from `24.10.2` to
`25.12.6`. The five with a `25` qualification had been sourcing an image from
a line they were not qualified on; that is corrected, not broken:

| Species | Effect of the move |
|---|---|
| `zyxel-nr7101` | Was sourcing a working 24.10.2 image; now sources a working 25.12.6 one |
| `zyxel-gs1900-8hp-a1`, `zyxel-gs1900-8hp-b1` | Their profile names do not exist in 24.10.2, so `source-image` found nothing before; it finds the 25.12.6 image now |
| `ubnt-edgerouter-6p` | No working default either way: its image is `…-squashfs-sysupgrade.tar` on both lines, so it needs `--image-suffix` |
| `zyxel-gs1920-24` | Qualified on `snapshot`; its profile is in neither full release, so `source-image` cannot serve it on either line |
| `zyxel-lte5388-m804` | Qualified on `25`; follows the default (25.12.6) |

### Pins whose image the default suffix does not match

`source-image` looks for `<profile>-squashfs-sysupgrade.bin` unless the model
sets `openwrt.image_suffix`. These three pinned species have no such file in
24.10.2, so `source-image` does not work for them without `--image-suffix`.
That was already the case before this change and the pin keeps it as it is:

- `raspberrypi-4b`: images are `…-rpi-4-squashfs-factory.img.gz` and
  `…-rpi-4-squashfs-sysupgrade.img.gz`.
- `virtual-x86-64`: images are `…-generic-squashfs-combined.img.gz` and the
  EFI variant.
- `zyxel-wx5600-t0`: the `-ubootmod` profile and its
  `…-squashfs-sysupgrade.itb` image exist only in 25.12.

Giving them an `image_suffix`, or moving them, belongs to their own per-model
PRs. A per-species view of what each still needs is the table in
`docs/UPGRADE-TO-25.12.md`.

## How a species leaves 24.10

One PR per species, after a real 25.x flash and apply on hardware (the unit
procedure is `docs/UPGRADE-TO-25.12.md`; a species whose flows use one of the
three `opkg`-only package steps needs #1109 first):

1. Flash and apply on a unit, and record it.
2. In `models/<species>.json`, set `openwrt.version` to `25` and either remove
   `openwrt.release` (the species follows the default) or pin a full 25.12.x.
   Both fields move together: `version` is the qualification, `release` is
   the image.
3. Run `make validate-models`, `make check-pins` and
   `pytest tests/test_default_release.py`. If the species was in
   `KNOWN_2410_PINS_OFF_24X`, remove it there.

Do not bump a model without the flash and apply. The version field is a claim
of qualification, not a preference.

## What keeps this true

- `tests/test_default_release.py`: the default is on the 25.12 line; a model
  without `openwrt.release` is qualified inside the default's family; every
  model resolves to its pin or the default; a 24.10 pin on a species declared
  off 24.x matches the documented exceptions; a `release` pin is on the line
  the species is qualified on, so `version` and `release` cannot disagree
  (#1139).
- `tests/test_image_source.py` and the Rust tests in
  `crates/conwrt-image/src/vanilla.rs`: the warning predicate and its text,
  held to one golden (`tests/fixtures/parity/deprecation_warning_24.10.2.txt`).
- `apps/conwrt-cli/tests/cli_source_image.rs`: the real `conwrt source-image`
  against a mocked download server, for a pinned model, an unpinned one and an
  explicit override.
- `scripts/check_version_pins.py` (`make check-pins`): prints the census of
  24.x species and how many of them pin `openwrt.release`.
- `tests/test_generate_site.py`: the bundle offers the default's line only;
  a species qualified on another line is listed, has no option of its own,
  and the page says so next to the recipe ("The wizard offers 25.x only").
  `tests/test_profile_target.py::test_offline_a_line_the_bundle_does_not_record_is_refused`
  and `tests/test_asu_preview.py::TestOffline::test_all_models_resolves_offline`
  hold the two offline consequences.

## Not part of this change

- No refusal. #607's last step turns the planner's warning into a refusal once
  the oracle and the models are on 25.x.
- No `openwrt.version` bump for any species, and no hardware was flashed.
- `scripts/firmware-manager.py` kept its own offline fallback table for ASU
  branch tracks. That table is gone since #1390 (2026-12-24): the ASU path
  resolves a track from ASU's `latest.json`, or from the committed wizard
  bundle (`docs/version-pins-ssot.md`).
