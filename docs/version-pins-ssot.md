# OpenWrt version truth — single-source layering (2026-10-31)

**Question this answers:** "which OpenWrt version are we testing on?" —
asked across Amperstrand repos (conwrt, prta-scenario-poc, conwrt-bench).
The answer has **layers**, each with exactly ONE authoritative home.
Anything else reading a version must derive from its layer, not re-pin.

| Layer | Question it answers | Single source | Consumers |
|---|---|---|---|
| **Species qualification** | "What release is this MODEL family qualified/flashed on by default?" | `conwrt/models/*.json` → `openwrt.version` | ASU build requests, plan-time floors/warnings (#606) |
| **Vanilla image pin** | "Which full release does `--source-image` download for this species?" | `openwrt.release` in the model, else `DEFAULT_RELEASE` — one literal in `scripts/conwrt/image_source.py` and `crates/conwrt-image/src/vanilla.rs`, 25.12 since 2026-12-11 | `conwrt flash --source-image`, `make source-image`, `conwrt source-image` (`docs/DEPRECATION-24.10.md`) |
| **Specimen reality** | "What is ACTUALLY flashed on THIS physical unit right now?" | `conwrt-bench/registry/inventory.jsonl` (+ `registry/devices/*.yaml`) | bench sessions, labgrid places, hardware lanes |
| **Harness test image** | "What image does the QEMU/VM oracle boot?" | conwrt: `tests/integration/_pins.py` · prta: `configs/test-matrix.yaml` (one definition per repo — enforced, not duplicated) | integration suites, ring-2 apply tests |
| **Minimum supported release** (2026-12-26, U0b) | "What is the oldest OpenWrt conwrt supports, anywhere?" | `scripts/profile/target.py` (`MIN_SUPPORTED_RELEASE`): **25.12.7** — owner ruling 2026-12-25: it "has important security updates in effect making any previous version no longer interesting". The same literal in `scripts/ucode-toolchain.json` (`min_supported_release`), `crates/conwrt-core/src/plan/types.rs` and `crates/conwrt-image/src/vanilla.rs`; `tests/test_version_pins_minimum.py` holds them together | every plan-time and build-time check below, the defaults, `make check-pins` |
| **Policy floors** | "What is refused at plan time?" | `conwrt/crates/conwrt-core/src/plan.rs`: a version below the minimum supported release — or one that names no stable release — is **refused**, in Rust and in Python with one message; `CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1` proceeds with a warning. What a device reports is refused as any release (`Unsupported::OpenWrtUnsupported`); the species' own line is refused as its record (`Unsupported::ModelLabelUnsupported`: the line, the image published for it, the doors — `--version 25.12.7` where the command has it — and "requalification pending"). Same texts in `scripts/profile/target.py`; the shell recipes' copy is `scripts/lib/openwrt-minimum.sh`. `flow run` reads the unit's release over SSH and judges it before anything runs. The per-profile `min_openwrt` floor and the kernel 6.12.113 check stay | `conwrt plan` / `conwrt apply` / `conwrt profile …`, `conwrt flow` (incl. `run`), `conwrt lan-migrate`, `conwrt source-image`, the ASU request, `conwrt setup-nor-recovery`, the three flash recipes |
| **Latest stable release, per track** (2026-12-24, #1390) | "A model on the `24`, `24.10` or `25` *track* means which release — today?" | Upstream's `releases/` index on downloads.openwrt.org, read through ONE rule: `newest_release()` in `scripts/profile/target.py` (the newest stable `N.M.K` that carries the track's numbers; never an `-rc` or a SNAPSHOT). The repo's dated record of what the index said: `docs/wizard-bundle.json` — the `# OpenWrt <N.M.K> ·` header of every render — renewed by `python3 scripts/generate_site.py`; since #1433 (2026-12-24) it offers the `25` track only, so offline it stands in for that line alone (`docs/DEPRECATION-24.10.md`, "The wizard offers 25.x only") | `conwrt flow` and the wizard bake (live index; index unreadable: the committed bundle, with a note on stderr; a track no source names: refused — `UnresolvedTrack`, never rendered as itself); `conwrt asu preview` (live: ASU's own `latest.json`, because ASU builds only what it lists; offline, or `latest.json` without the track: the committed bundle) |
| **The file a firmware URL names** (2026-12-25, #1413) | "Which image file does release *R* publish for this model — the file the wizard's URL and `conwrt flow`'s `# firmware:` line point at?" | The release's own `targets/<target>/profiles.json` on downloads.openwrt.org, read through ONE rule: `candidate_images()` in `scripts/profile/target.py` — the profile's image of the asked kind, squashfs first; on x86 also the `combined-efi`/`combined` image. The repo's dated record of what the listing said: the `# firmware:` line of every shell render in `docs/wizard-bundle.json`, renewed with it | `conwrt flow` and the wizard bake (live listing; listing unreadable: the bundle's record; a release the bundle does not record: the old rule's name, marked *unchecked*, and the bake refuses to publish it; a profile the release does not list: `none — downloads.openwrt.org publishes no … image for profile … on …`, published as such). Not yet `conwrt source-image`, which builds the name (#1446) |
| **Host ucode toolchain pin** (2026-12-25, ADR-0017) | "Which interpreter compiles conwrt's `.uc` files in CI?" | `scripts/ucode-toolchain.json` — the interpreter OpenWrt 25.12.7 ships (`ucode-2026.07.09~b885dd0f-r5`), which is the **minimum supported release** (owner ruling 2026-12-25); transcribed from the release tag's `package/utils/ucode/Makefile`, with the libraries its modules link and a map of what every 25.12 point release ships | `make ucode-gate` (`scripts/ucode-toolchain.sh`), the `ucode` CI workflow, `tests/test_ucode_spike.py` through the environment the script prints |

## Enforcement

`python3 scripts/check_version_pins.py` (conwrt; also `make check-pins`):

1. **Single-sourcing** — no `OPENWRT_VERSION = "…"` literal outside
   `_pins.py` in the integration suite (the flash-lifecycle duplicate
   that motivated this doc is gone).
2. **Model parse check** — every `models/*.json` version parses; the
   24.x species (14 today, by `openwrt.version`) are listed as carrying the deprecation
   warning (#607 stages their migration), together with how many
   species pin `openwrt.release` instead of inheriting the default.
3. **Cross-repo visibility** (informational, skips if not checked out):
   prta's bench image family and the conwrt-bench specimen inventory.

The latest-release layer is enforced by the unit tier, not by the checker:

4. **A bundle publishes a release, never a track** — two gates:
   `generate_site.main()` refuses to write a bundle with a render that
   does not name one full `N.M.K` in its header, its firmware URL and its
   flash hint (`unreleased_renders`). The Pages deploy
   (`.github/workflows/device-matrix.yml`) bakes live and runs no test, so
   that gate is the one that stands between a broken render and the site.
   `tests/test_profile_target.py::test_the_committed_bundle_names_a_release_in_every_render`
   holds the committed bundle to the same check; what the check must catch
   is the table in `tests/test_generate_site.py`. `releases/24.10/` is a
   404 (#1390), and so is a header that says `24.10`. Since #1413 the FILE
   is read from the release's own listing (the row above), so a header and
   a URL that disagree is no longer the shape to expect. Whether the file
   upstream names *today* is still the one the bundle recorded — a rename
   or a withdrawal between bakes — is the network half: #1391's job asks it
   of releases, not yet of files (#1447).
5. **The bundle matches the code** —
   `tests/integration/test_wizard_recipes.py::TestBundleFreshness`.
   The unit tier freezes the release index to what the committed bundle
   records (`tests/conftest.py`, `_frozen_release_tracks`), so this check
   is red on code drift alone, never on upstream's release clock (#589,
   #1258). Whether the bundle is *behind* the index is a different
   question: it needs the network, and #1391 tracks the job that asks it.
   Since #1413 the release's image listing is frozen the same way
   (`FrozenImages`): offline a render reads the file the bundle recorded.
   A bake that stopped asking either would be green here and wrong live,
   so the ask is pinned too, for a file in
   `tests/test_generate_site.py::test_the_bake_asks_the_release_s_listing_for_every_target_it_renders`.

## Audit findings (2026-10-31, first run)

- **Fixed here**: `test_flash_lifecycle.py` carried a second
  `OPENWRT_VERSION = "25.12.5"` — a silent-drift time bomb next to
  `conftest.py`'s.
- **Known entropy, accepted**: `conwrt-bench/registry/inventory.jsonl`
  `firmware_version` values are free-text ("OpenWrt 24.10.2 r28739",
  "24.10.2", "?"). That layer is *descriptive* (recorded observations);
  normalization belongs to conwrt-bench, tracked in its own backlog —
  the checker prints the census, it does not gate on the prose.
- **Agreement at audit time**: conwrt oracle 25.12.5 == prta bench
  image 25.12.5; bench has both 24.10.x and 25.12.x specimens live
  (specimen reality ≠ test target — that is correct, not drift).

## Rules going forward

- Bumping the oracle release = one commit in `_pins.py` (conwrt) or
  `configs/test-matrix.yaml` (prta). Never a sed across test files.
- A test needing the family branches on `_pins.PKG_MANAGER`, never on
  its own version literal.
- Cross-repo "they must agree" is a human/CI-review concern via the
  checker output, not a runtime dependency — no repo fetches another
  at test time.
- An upstream point release is one `python3 scripts/generate_site.py` run
  and a commit of `docs/wizard-bundle.json`. Never a hand-written table of
  latest releases next to the rule: `scripts/firmware-manager.py` carried
  one (`_BRANCH_FALLBACK`) that still said 25.12.6 through the 25.12.7
  release — removed 2026-12-24 (#1390). A test asserts against the
  releases the committed bundle records (`profile.target.bundle_releases()`),
  never against a literal of its own.
- The ucode floor is the interpreter shipped by the **minimum supported release** —
  25.12.7 (owner ruling 2026-12-25), so today `2026.07.09~b885dd0f-r5`. A newer point
  release does not move it, and neither does a branch snapshot: it moves only when the
  minimum supported release moves, which is an owner call. It first drifted the other
  way — to the `openwrt-25.12` branch head, then to "whatever the newest release ships"
  — which is why the rule is now written with its test: `scripts/ucode-toolchain.json`
  records what every 25.12 release ships (`interpreter_by_release`), and
  `tests/test_ucode_toolchain.py` holds the pin to the entry of `min_supported_release`.
  Moving it is one commit in that file — `min_supported_release`, the four fields of
  `components.ucode` from that release tag's `package/utils/ucode/Makefile` (the build
  checks its `pkg_mirror_hash` against OpenWrt's own source archive before compiling),
  and the two fingerprint programs — and the gate then names every `.uc` file the new
  interpreter rejects.
- **The repo-wide minimum is 25.12.7 (U0b, 2026-12-26).** Before it, the policy-floor row
  accepted 24.x with a warning and said nothing about 25.12 point releases. Now:
  - *What is refused.* A version whose numbers order below 25.12.7 — 25.12.0 to 25.12.6,
    every 24.10.x, `24`, `24.10`, older — and a version that names no stable release:
    `snapshot`, `SNAPSHOT`, `25.12.7-rc1`, `25.12-SNAPSHOT`, a git-describe string. A
    security floor cannot be verified against a version that names no release, so it is
    refused like an older one. A bare track is its newest stable release: `25` and
    `25.12` are supported while the newest 25.x is at least 25.12.7.
  - *Where.* Plan time in Rust (`conwrt-core::plan::plan_profile`, the
    `conwrt-profiles` compile gate) and in Python (`derive_target_profile` — every flow
    render and deploy); build time in `conwrt source-image` and
    `conwrt.image_source.fetch_image`; the ASU request (`firmware-manager.py
    cmd_request`, which also judges the release a track resolves to; the Rust
    `conwrt image`, which sends a track as asked);
    `conwrt setup-nor-recovery` (the NOR firmware it writes); the three
    `flash-openwrt.sh` recipes (the rule's shell copy,
    `scripts/lib/openwrt-minimum.sh`). `flow run` reads the unit's own
    release over SSH first and judges that. `scripts/check_version_pins.py`
    names every species whose qualification is still below it.
  - *A species on its own line.* When the version judged is the model's own
    `openwrt.version` and that line is below the minimum, the refusal is the
    model-label one: the species, its line, the image published for it, the
    doors (`--version 25.12.7` where the command has it, `--release 25.12.7`
    for `conwrt image`; otherwise the override is named as the door) and
    "requalification pending". A unit of
    the species that already runs 25.12.7 is served through those doors
    until the record moves (`docs/DEPRECATION-24.10.md`).
  - *The way out.* `CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1` (exactly `1`) proceeds with the
    same sentence announced as a warning. Nothing else lifts it — no flag, no model
    field: a deliberate exception is one environment variable, visible in the shell
    history and the transcript.
  - *The message.* One wording on every path and in both implementations, held to
    `tests/fixtures/parity/unsupported_openwrt_{24.10.2,snapshot,override_24.10.2}.txt`:
    the version found, the minimum, the way out.
  - *Models.* `openwrt.release` (the vanilla image pin) moved to 25.12.7 where that
    release verifiably publishes the profile's image. `openwrt.version` is a claim of
    qualification and is not moved without a flash and apply on hardware
    (`docs/DEPRECATION-24.10.md`): a species still qualified below the minimum carries
    `openwrt.below_minimum` with the reason, and is refused by the planner until a
    hardware lane requalifies it.
