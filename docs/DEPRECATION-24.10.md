# OpenWrt 24.10 is unsupported — below the minimum

OpenWrt **25.12.7 is the minimum supported release** everywhere in conwrt
(owner ruling 2026-12-25: "we should focus on 25.12.7 or later since it has
important security updates in effect making any previous version no longer
interesting"; "set 25.12.7 as a minimum version across all amperstrand
projects because of the security issue"). Anything below it — 25.12.0 to
25.12.6, every 24.10.x, older — is not a target here. Since 2026-12-26 (U0b)
it is **refused**, where it used to be deprecated with a warning.

This page keeps its name because the model schema, the README and the
planner's messages point at it. It is the record of the 24.10 line: what is
refused and where, which species are still below the minimum and why, and
how a species leaves. The statement of the floor is
`docs/version-pins-ssot.md` ("Minimum supported release", "Policy floors").

## What is refused, and where

| Path | Below 25.12.7 |
|---|---|
| `conwrt plan`, `conwrt apply` (Rust planner, `conwrt-core::plan`) | **refused** — the model's `openwrt.version`, or the release the device reports when it reported one |
| `conwrt profile …` (Rust desired profiles, `conwrt-profiles`) | **refused** — the device's reported release, else the model's claim |
| `conwrt flow` (every render and deploy; `derive_target_profile`) | **refused** — a track is resolved to its release first, then judged |
| `conwrt flow run` | **the unit is read first**: its `DISTRIB_RELEASE` over SSH is judged before anything runs. Below the minimum: refused, nothing run. No OpenWrt release reported (stock or other firmware): proceeds — there is no OpenWrt version to judge. The read fails: nothing runs, whatever the override says |
| `conwrt source-image`, `conwrt flash --source-image`, `make source-image` | **refused** before anything is fetched — pin, env or `--release`, alike |
| `conwrt flash --request-image`, `firmware_manager.py request`, `conwrt asu-preview` | **refused** before the config is loaded, the cache consulted or ASU asked — and a track is judged again by the release it resolves to |
| `conwrt image` (the Rust CLI's own request to a builder) | **refused** before the defaults file is read, the cache consulted or the builder asked. An explicit `--release` is any release (the generic refusal); without one, the species' own line by name. A branch track is sent as asked — the builder resolves it |
| `conwrt setup-nor-recovery` | **refused** before the NOR firmware is downloaded, hashed or written (also under `--dry-run`); its pin is the 25.12.7 image |
| the three `recipes/*/flash-openwrt.sh` (ASUS Lyra, Linksys WHW03, Linksys MX4200) | an old `--version` (or positional release) is **refused** before the first download, through the shell copy of the rule (`scripts/lib/openwrt-minimum.sh`) |

Refused the same way: a version that names **no stable release** —
`snapshot`, `SNAPSHOT`, `25.12.7-rc1`, `25.12-SNAPSHOT`, a git-describe
string (`r28739-d6b9…`, what a local build reports). A security floor cannot
be verified against a version that names no release. A bare track is its
newest stable release: `25` and `25.12` are supported while the newest 25.x
is at least 25.12.7; `24` and `24.10` are not.

### The message, and the way out

One wording on every path and in both implementations:

```
OpenWrt 24.10.2 is below the minimum supported release 25.12.7 (owner ruling 2026-12-25: earlier releases lack its security updates and are not supported here). Refusing. To proceed anyway, set CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1: it warns and continues.
```

`CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1` — exactly `1` — is the one way past
the floor: the plan, the render or the download proceeds, and the same
sentence is said as a warning first (`WARNING: CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1 is set: proceeding anyway. …`).
Nothing else lifts it: no flag, no model field. A deliberate exception is
one environment variable, visible in the shell history and the transcript.
The goldens are `tests/fixtures/parity/unsupported_openwrt_{24.10.2,snapshot,override_24.10.2}.txt`
— the Rust and the Python tests include the same files, so a rewording on
any side fails all of them.

### A species refused on its own line, by name

`openwrt.version` is a species' qualification claim. When that line is still
`24`, `24.10` or `snapshot`, the species is refused **as its record** — not
as whatever its track resolves to — on every path that judges the model's
label: `flow` without `--version`, `lan-migrate`, `request-image`, Rust
`plan` and `conwrt image` without `--release`. The refusal says what is known
about it:

```
glinet-gl-ar150 is qualified on OpenWrt 24, below the minimum supported release 25.12.7 (owner ruling 2026-12-25: earlier releases lack its security updates and are not supported here): conwrt does not plan, render or build for it on that line. A 25.12.7 image is published for its profile (its openwrt.release pin). Requalification pending: see docs/UPGRADE-TO-25.12.md. To go on now: `--version 25.12.7` targets the species unqualified (what it runs is then your call), or set CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1 to proceed on the qualified line, with a warning.
```

**A unit of that species that already runs 25.12.7 is served only through
the doors until the species' record moves:**

- `--version 25.12.7` — on `flow`, `lan-migrate`, `conwrt plan` and
  `flash --request-image`; `--release 25.12.7` on `conwrt image`, whose flag
  is named as the door. It targets the species *unqualified*: the plan is
  for the release named, and what the unit runs is then the operator's call.
  (`apply` and `profile run` judge the release the device reports and need
  no flag; `profile …` has none.)
- `CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1` — proceeds on the qualified line,
  with the same reason said as a warning. On the commands without
  `--version` it is the only door, and their refusal says so.

The record moves with a flash and apply on hardware ("How a species leaves
24.10"), never by editing the label. Goldens:
`tests/fixtures/parity/unsupported_model_label{,_no_flag}.txt`.

## Why

24.10 is past end-of-support (September 2026). Its 6.6 kernels carry
unpatched CVEs, among them CVE-2026-98432, fixed at 6.6.159 (README,
"Security & platform floors"). 25.12.7 carries the security updates that
make every earlier release "no longer interesting" in the owner's words; a
25.12.0–25.12.6 image is as refused as a 24.10 one.

## Who is on what

Read from `models/*.json` with `DEFAULT_RELEASE` applied; every count and
name here is asserted against the corpus by `tests/test_docs_census.py`, and
every resolution by `tests/test_default_release.py`.

**24.10.2 pins: 1 species.** `zyxel-gs1900-24e` declares `openwrt.version`
`25` but keeps its 24.10.2 pin: 25.12 renames its image profile to
`zyxel_gs1900-24e-a1`, so the minimum release publishes no image under the
profile it names. `source-image` refuses the pin. It moves when profile,
version and pin move together, in its own PR.

**25.12.x pins: 22 species**, all at or above the minimum: 20 moved to
`25.12.7` on 2026-12-26, after the release's own `profiles.json` and
`sha256sums` were read for each — `dlink-covr-c1200-a1` and
`dlink-covr-x1860-a1`, `zte-mf286d`, `zyxel-ex5700-telenor` (from 25.12.6);
`comfast-cf-wr632ax`, `glinet-gl-e750` (from 25.12.5); and the 14 that were
pinned to 24.10.2: `asus-lyra-map-ac2200`, `extreme-networks-ws-ap3915i`,
`glinet-gl-ar150`, `glinet-gl-ar300m-lite`, `glinet-gl-ar300m-nand`,
`glinet-gl-ar300m-nor`, `glinet-mt6000`, `linksys-mx4200-v1`,
`linksys-whw03-v1`, `linksys-whw03-v2`, `raspberrypi-4b`, `ubnt-edgerouter-x`,
`virtual-x86-64`, `zyxel-wx5600-t0`. `glinet-mt3000` was already there.
One pin stays below the minimum: `zyxel-lte3316-m604` keeps 25.12.6 — no
25.12.x release lists its profile — and is refused until an image exists.

**Following the default: 6 species** — `ubnt-edgerouter-6p`,
`zyxel-gs1900-8hp-a1`, `zyxel-gs1900-8hp-b1`, `zyxel-gs1920-24`,
`zyxel-lte5388-m804`, `zyxel-nr7101` — which is 25.12.7.

**Below the minimum: 17 species** carry `openwrt.below_minimum` with the
reason. For 14 it is the qualification: `openwrt.version` still says `24`
or `24.10` — `asus-lyra-map-ac2200`, `extreme-networks-ws-ap3915i`,
`glinet-gl-ar150`, `glinet-gl-ar300m-lite`, `glinet-gl-ar300m-nand`,
`glinet-gl-ar300m-nor`, `glinet-mt6000`, `linksys-mx4200-v1`,
`linksys-whw03-v1`, `linksys-whw03-v2`, `raspberrypi-4b`, `ubnt-edgerouter-x`,
`virtual-x86-64`, `zyxel-wx5600-t0` — and `zyxel-gs1920-24` says
`snapshot`. Their vanilla image pin is 25.12.7 (the image the upgrade path
flashes), but the planner and the ASU path refuse them until they are
requalified. The other two are the image pins above (`zyxel-gs1900-24e`,
`zyxel-lte3316-m604`). `make check-pins` prints this census and fails on a
missing or a stale note.

### Pins whose image the default suffix does not match

`source-image` looks for `<profile>-squashfs-sysupgrade.bin` unless the model
sets `openwrt.image_suffix`. These species publish no such file in 25.12.7,
so `source-image` does not work for them without `--image-suffix`. That was
already the case before the minimum and the pin keeps it as it is:

- `raspberrypi-4b`: images are `…-rpi-4-squashfs-factory.img.gz` and
  `…-rpi-4-squashfs-sysupgrade.img.gz`.
- `virtual-x86-64`: images are `…-generic-squashfs-combined.img.gz` and the
  EFI variant.
- `ubnt-edgerouter-6p`: its image is `…-squashfs-sysupgrade.tar`.
- `zyxel-wx5600-t0`: the `-ubootmod` profile's image is
  `…-squashfs-sysupgrade.itb`.

Giving them an `image_suffix`, or having `source-image` read the release's
own listing, belongs to their own PRs (#1446). The wizard already reads the
listing (`profiles.json`), so its firmware URL is right.

## How a species leaves 24.10

One PR per species, after a real 25.12.7 flash and apply on hardware (the
unit procedure is `docs/UPGRADE-TO-25.12.md`; a species whose flows use one of
the three `opkg`-only package steps needs #1109 first):

1. Flash and apply on a unit, and record it. Until then the species is
   served on a unit that already runs 25.12.7 through `--version 25.12.7`
   (`flow`, `lan-migrate`, `plan`, `request-image`), `--release 25.12.7`
   (`conwrt image`), or the override.
2. In `models/<species>.json`, set `openwrt.version` to `25` and remove
   `openwrt.below_minimum`. Keep `openwrt.release` at 25.12.7 or remove the
   pin (the species follows the default): both fields are then on one line.
3. Run `make validate-models`, `make check-pins` and
   `pytest tests/test_default_release.py tests/test_docs_census.py`. Remove
   the species from `BELOW_MINIMUM_QUALIFICATION` in
   `tests/test_default_release.py` and from the lists on this page and on
   `docs/UPGRADE-TO-25.12.md`.

Do not bump `openwrt.version` without the flash and apply. The version field
is a claim of qualification, not a preference — that is why 2026-12-26 moved
the image pins and left the qualifications alone.

## The wizard offers 25.x only

The web wizard (`docs/wizard.html`) shows what `docs/wizard-bundle.json`
holds, and `python3 scripts/generate_site.py` bakes that file. Since
2026-12-24 (#1433) the bundle carries the 25.x track alone, and every render
it holds names 25.12.7. A species still qualified on 24.x is listed, and the
page says next to its recipe: "This model is qualified on OpenWrt 24, which
this wizard does not offer. The recipe below is rendered for OpenWrt 25 and
has not been run on this model."

**The command line refuses instead.** `conwrt flow` on a species qualified
on 24.x, without `--version`, is refused by the minimum (online and offline
alike). `conwrt asu-preview --all` marks such a row `below`; the live
`flash --request-image` on its own track is refused the same way.

## What keeps this true

- `tests/test_version_pins_minimum.py`: the doc row, the ucode pin, the
  Rust and the Python literals name one release; how every kind of version
  stands; the message, against its goldens; the refusal and the override on
  `derive_target_profile`, `fetch_image` and `cmd_request`; the model-label
  refusal, its goldens and its doors. `tests/test_openwrt_minimum_sh.py`:
  the shell copy, to the Python one case for case.
- `tests/test_flow_cli.py`: `flow run` reads the unit — below → refused,
  nothing run; at or above, or no OpenWrt release → proceeds; the read
  fails → nothing runs. `tests/test_cmd_nor_recovery.py`: the NOR firmware
  is judged before anything is touched.
- `tests/test_default_release.py`: the default is at or above the minimum;
  a model without `openwrt.release` is qualified inside the default's
  family; every model resolves to its pin or the default; the species below
  the minimum — by image pin, by qualification — are exactly the recorded
  ones, each with its note; a pin on another line than the qualification is
  allowed only for a species on the way up.
- `tests/test_image_source.py` and the Rust tests in
  `crates/conwrt-image/src/vanilla.rs`, `crates/conwrt-core/src/plan/tests.rs`:
  the predicate, the standing, and the wording, each against the goldens.
- `apps/conwrt-cli/tests/cli_source_image.rs`: the real `conwrt source-image`
  against a mocked download server — a pinned model, an unpinned one, an
  explicit override, an older release refused before anything is fetched,
  and the override fetching it with the warning.
- `apps/conwrt-cli/tests/cli_image_minimum.rs` and the unit test of
  `conwrt_core::plan::unsupported_version_with` in
  `crates/conwrt-core/src/plan/tests.rs`: `conwrt image` — a species on its
  own line refused by name, `--release 25.12.7` its door; an explicit old
  `--release` the generic refusal; nothing sent for either; the override with
  its warning; the minimum judged before the fleet-secret gate.
- `scripts/check_version_pins.py` (`make check-pins`): the census, and a
  failing exit on a missing or a stale `below_minimum` note.
- `tests/test_generate_site.py`: the bundle offers the default's line only.

## History

- 2026-12-11 (#1134): the default line moved from 24.10.2 to 25.12.6; the
  15 species then sourcing 24.10.2 by inheritance pinned it; sourcing a
  24.10.x image warned. Nothing was refused.
- 2026-12-24 (#1433): the wizard stopped offering 24.x.
- 2026-12-25: the owner's ruling made 25.12.7 the minimum across
  Amperstrand projects.
- 2026-12-26 (U0b): the refusal, in Rust and in Python; the defaults and 20
  image pins moved to 25.12.7; the species still below recorded in their
  models.
