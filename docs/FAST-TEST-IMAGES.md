# Fast test images — the one-command bench flash on OpenWrt 25.x

**Question this answers:** "how do I put a fresh, bench-testable OpenWrt
25.x image with my key on this unit in one command — and know exactly what
that image does before I run it?"

**Evidence level.** Everything below is read from the code at the commit
that added this page and covered by unit tests (`tests/test_asu_preview.py`,
no wire). Nothing here was run against hardware in that change — the items
that need a unit are listed in [§7](#7-not-verified-on-hardware). The safety
rules in `AGENTS.md` (identify the specimen, never force sysupgrade) apply
unchanged; this page does not relax any of them.

---

## 1. What `conwrt flash --request-image` bakes

One request, built in one place (`scripts/conwrt/firmware.py` →
`scripts/firmware-manager.py`), POSTed to
`$CONWRT_ASU_BASE/api/v1/build` (default `https://sysupgrade.openwrt.org`):

```json
{
  "distro": "openwrt",
  "version": "25.12.6",
  "target": "ramips/mt7621",
  "profile": "zyxel_nr7101",
  "packages": ["...only present when something is added..."],
  "defaults": "<shell script, baked as /etc/uci-defaults/99-asu-defaults>"
}
```

ASU builds it; conwrt downloads every image ASU lists, verifies each
sha256, and stores the build under `images/<profile>/<cache_key>/` with a
`build.metadata.json`. The cache key is `sha256` over version, target,
profile, packages and the defaults script — the request **is** the directory.

| In the image | Comes from | Default (no config.toml) |
|---|---|---|
| `version` | `models/<id>.json` → `openwrt.version`; with `--request-image`, `--version X.Y.Z` replaces it for one flash ([§4](#4-the-one-command-bench-flash-openwrt-25x)) | the branch (`"25"`) resolved to the newest release ASU's `latest.json` lists |
| `target`, `profile` | the model | — |
| SSH key (required) | `--ssh-key` > `[ssh].key` | — |
| root password | `--password` > `--no-password` > `[password].mode` | `random`, printed once to the console |
| SSH on WAN | `--wan-ssh` or `[network].wan_ssh` | off |
| packages | `[asu].extra_packages` + the use cases' image packages | none |
| use cases | `[use_cases].enabled` | none |
| LAN address | `[network].lan_ip_mode` | `mac-hash` → `10.<h>.<h>.1/24` |

The first-boot script with a default config, in the order it runs (each
block wrapped as `( … ) || exit 1`):

1. **LAN DHCP off** — `dhcp.lan.ignore=1`, `ra=disabled`, `dhcpv6=disabled`,
   each value read back.
2. **SSH key** — writes `/etc/dropbear/authorized_keys`, verifies owner, mode
   and content, *then* turns password auth off and restarts dropbear.
3. **Root password** — `passwd root` (base64-decoded; BusyBox has no
   `chpasswd`).
4. **WAN SSH** — only with `--wan-ssh`.
5. **Cellular WAN (QMI)** — only for models with the `cellular` capability.
6. **LAN IP → mac-hash** — `10.<sha256(mac)>.<sha256(mac)>.1`, netmask
   written explicitly (25.12 defaults a missing netmask to `/32`).

Models with more capability or config add steps after these (management
WiFi, use cases, TOFB last on purpose).

**Which models bake 25.x today** — the ones whose `openwrt.version` is on
the 25 branch. `conwrt asu-preview --all` prints the current table offline.
A model on `"24"` is **refused** by this path: 25.12.7 is the minimum
supported release (2026-12-26), and the ASU request for a species still
qualified on 24.x is refused before the config is loaded — unless
`--version` names a release at or above the minimum (its `openwrt.release`
pin is the image the upgrade path flashes), or
`CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1` is set. `conwrt asu-preview --all`
marks such a row `below`.

## 2. The first-boot script mechanism

| Side | What happens |
|---|---|
| conwrt | `ProfilePlan.asu_defaults_script()` concatenates each step's script; every step is a subshell `( … ) || exit 1`, joined by blank lines, sent as the `defaults` field |
| ASU | writes `defaults` to `asu-files/etc/uci-defaults/99-asu-defaults` in the build container and runs the ImageBuilder with `FILES=/builder/asu-files` (openwrt/asu, `asu/build.py`) |
| Image | the script lands at **`/etc/uci-defaults/99-asu-defaults`** — the same file name in every build |
| Device | `/etc/init.d/boot` (`START=10`) calls `uci_apply_defaults`: `for file: ( . file ) && rm -f file`, then `uci commit` |

Consequences that matter on a bench:

- The script is **sourced in a subshell and deleted only if it exits 0**.
  A failing step keeps the file; it runs again on the next boot. `ls
  /etc/uci-defaults/` after first boot is therefore the first check: empty
  means applied, a remaining `99-asu-defaults` means "look at the console
  log, it will retry".
- It runs at S10, **before netifd**: no `br-lan`, links may still be
  negotiating. Steps that need a live bridge use a hotplug hook instead
  (`scripts/profile/lan_election.py`).
- Upstream ASU caps `defaults` at **20480 bytes** and, on a self-hosted
  instance, must have `allow_defaults` enabled or it refuses the request
  (`asu/config.py`). conwrt warns when the script is over the limit.
- A build that carries `defaults` is kept by ASU for 30 minutes only
  (`build_defaults_ttl`), against 7 days for a plain package build.
- **Fleet-wide secret material never goes to a public image builder.** With
  the `fleet_identity` preset enabled the script carries the fleet salt, and
  the request is refused before anything is sent — exit 1, `ERROR: REFUSED:
  this image request carries fleet-wide secret material to a public image
  builder`. Your own ASU listed in `CONWRT_SELF_HOSTED_ASU`, the preset
  applied at adoption instead of baked, or
  `CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU=1` knowingly: README,
  "Fleet-wide secrets never go to a public image builder". The offline
  preview in the next section is refused the same way.

## 3. Preview first — offline, no build request

```bash
# what `conwrt flash --model-id zyxel-nr7101 --request-image --wan-ssh --no-password` would request
python3 scripts/conwrt.py asu-preview --model-id zyxel-nr7101 --wan-ssh --no-password

# the same as one JSON document (includes the defaults script, passwords redacted)
python3 scripts/conwrt.py asu-preview --model-id zyxel-nr7101 --no-password --json

# which model bakes which OpenWrt version
python3 scripts/conwrt.py asu-preview --all
```

It prints the POST body, the defaults line/byte count, the cache key and
whether a verified build is already cached, the image file the flash would
upload for each flash path, the first-boot steps in order, and where the
unit answers after first boot. `--router-mac AA:BB:CC:DD:EE:FF` adds the
mac-hash address for that unit.

The preview calls the same request builder and the same password decision
as the flash, inside a socket guard — a connection attempt fails loudly
rather than reaching ASU. It is also the fast path to
`firmware-manager.py request --dry-run --offline`.

**The one value that can differ from the live flash:** a branch-track
version. Offline it resolves from the release the committed wizard bundle
recorded (`docs/wizard-bundle.json`, what `scripts/generate_site.py` baked
against the downloads listing — the 25.x track only since #1433) and the
output says `version_source: pinned-fallback`; live, ASU's `latest.json`
may name a newer patch release of the same branch. A track the bundle does
not record, 24.x today, is left as asked offline and marked
`version_source: unresolved` (`docs/DEPRECATION-24.10.md`, "The wizard
offers 25.x only"). There is no hand-written table of
tracks any more (`_BRANCH_FALLBACK`, removed 2026-12-24, #1390).

## 4. The one-command bench flash (OpenWrt 25.x)

Preconditions — all from `AGENTS.md`, none waived:

1. The unit's model has `openwrt.version` on the 25 branch (`asu-preview --all`).
2. You know **which specimen** this is: MAC read live (`ip link` on the
   unit, or the label) and matched against your private inventory.
3. An SSH public key in `[ssh].key` or `--ssh-key`.
4. Previewed the request (§3) and read the step list.

Decide where the unit should answer afterwards. With the default
`lan_ip_mode = "mac-hash"` the bake moves the LAN to `10.<h>.<h>.1` on
first boot, while `conwrt flash` polls the **model's default address**
after the flash — so the flash can succeed and the command still ends with
"no new boot at <default IP>". For a bench unit you reach at its stock
address, put this in `config.toml` before flashing:

```toml
[network]
lan_ip_mode = "keep"        # leave the LAN address alone (or "static" + lan_ip)
```

Flash (one command; it asks before anything destructive — `--yes` skips
that only for scripted re-runs of a combination already proven once):

```bash
python3 scripts/conwrt.py flash --model-id zyxel-nr7101 --request-image --no-password
```

**Pinning one flash to a full release.** `--version X.Y.Z` — with `--request-image` only,
e.g. `python3 scripts/conwrt.py flash --model-id zyxel-nr7101 --request-image --no-password --version 25.12.7`
— replaces the request's `version` field and nothing else: `target`, `profile`, `packages` and the
defaults script are byte-identical to the same command without it, so the build gets its own cache
directory (the version is part of the cache key) and a cached build of the model's own version is never
uploaded in its place. The override is the first line of output (`ASU version override: 25.12.7 replaces …`),
printed before the first router probe or ASU request, so a wrong release is caught while Ctrl-C is still
free. It is refused — exit 2, before anything else happens — for anything that is not a full release (a
branch track such as `25` or `24.10`, `SNAPSHOT`, a pre-release such as `25.12.0-rc1`), when it is
below the minimum supported release (25.12.7) or names no stable release — the same refusal as the
model's own version, `docs/DEPRECATION-24.10.md` — without `--request-image`, or together with
`--source-image` (the vanilla download has its own `--release`).
`conwrt asu-preview --model-id zyxel-nr7101 --no-password --version 25.12.7` prints the exact document
that flash POSTs, byte for byte (a password is redacted in the preview by design); with a track or
`SNAPSHOT` the preview is a what-if and says the flash refuses it. Write the flag after `flash`: as the
first word, `--version` is still conwrt's own version.

What happens, in order:

1. The request is built as previewed; a cached verified build is reused,
   otherwise it is built and downloaded (minutes).
2. Boot state decides the path: OpenWrt running → `sysupgrade -n`; stock
   firmware or recovery → the model's recovery method (zycast, recovery-http,
   U-Boot TFTP, …), which uploads the factory-style image from the same build.
3. conwrt waits for the unit to answer (a **new** boot when the flash
   started from a running system), verifies state over SSH and records
   inventory — at the model's default address, see the `lan_ip_mode` note
   above.

Then verify on the unit — every line is a read-back, not an assumption:

```sh
ls /etc/uci-defaults/                       # empty: the bake was consumed
ubus call system board                      # release 25.12.x, the target/profile you asked for
uci get dropbear.@dropbear[0].PasswordAuth  # 'off'
grep -c ssh- /etc/dropbear/authorized_keys  # 1 or more
uci get network.lan.ipaddr                  # where it now lives
uci get dhcp.lan.ignore                     # '1'
```

Rollback is the same command with another request, or `--image` with a
known-good sysupgrade image. The flash writes firmware; the bootloader is
only ever the vehicle for recovery methods, never the target.

## 5. Pitfalls, each paid for once

| Symptom | Cause | What to do |
|---|---|---|
| "Random password generated" but the password is refused over SSH | the key block (step 2) disables password auth before the password block runs — by design, key-only | the password is for the serial console only; use the key |
| every flash is a fresh ASU build, the cache never hits | `password_mode = "random"` puts a new secret in every defaults script, so every cache key is new | `--no-password` or a fixed `[password].mode` for repeat bench flashes |
| `--no-upload` "dry run" still hits ASU | it only stops the upload; the build is still requested | use `asu-preview` for a request-free look |
| unit boots, answers ping, SSH refuses the baked key | a preserved overlay (recovery flash that keeps `rootfs_data`, or `--keep-config`) whiteouts the previous `/etc/uci-defaults/99-asu-defaults`; same file name every build | `ls /etc/uci-defaults/`; wipe the overlay (`firstboot`) — `docs/gotchas.md` |
| first boot lands on a different `10.x.y.1` than predicted | the script reads `br-lan` and falls back to `eth0`; at S10 `br-lan` does not exist yet | read `uci get network.lan.ipaddr`; `conwrt v6door` reaches the unit by link-local address regardless |
| a different configuration than requested got flashed from cache | fixed: selection is now keyed to the request's build dir, a sibling build of the same profile is never picked | `asu-preview` prints the sibling count |

## 6. 25.x specifics in the bake

- **Netmask written explicitly.** 24.10 netifd defaulted a missing LAN
  netmask to `/24`; 25.12 defaults to `/32`, which leaves the unit
  receive-only. Every LAN-IP block sets `255.255.255.0`.
- **apk, not opkg.** Nothing in the default script uses the package
  manager; post-install use cases branch on `command -v apk`
  (`scripts/profile/render.py`).
- **BusyBox only.** `sha256sum`, `base64`, `find -perm`, `test -O` — no
  `stat`, no `chpasswd`.

## 7. Not verified on hardware

- That the baked `99-asu-defaults` is consumed on first boot on a 25.12
  unit for every model listed by `asu-preview --all`. It is proven for one
  model, the COVR-X1860 A1 (section 8); the others are not re-proven here.
- Which MAC (`br-lan` or the `eth0` fallback) the mac-hash block hashes at
  S10 on a given DSA device, and therefore the exact address per unit.
- That `conwrt flash` reports success end-to-end with
  `lan_ip_mode = "keep"` (the code polls the default address; the
  mac-hash case is expected to end in "no new boot" — an inference from the
  code, not a measurement).
- The public ASU server's effective `max_defaults_length` and
  `allow_defaults` (20480 / enabled are the upstream defaults).
- That a `--version X.Y.Z` flash builds and boots end to end: the request it
  POSTs is unit-tested against a stubbed ASU (`tests/test_asu_preview.py`,
  `tests/test_cmd_flash.py`) and nothing else in it changes, but no build of
  an overridden release was requested from ASU, and no unit was flashed with
  one.

## 8. Measured on hardware (2026-12-11, COVR-X1860 A1)

One run of section 4, end to end, on a unit that already ran OpenWrt 25.12.6.

**Pass `--ip`.** Without it the flash probes the model's default address, finds nothing there and enters the recovery flow, where it waits for a power pull on a unit that is up (#1144).

What happened, in order:

- The model's `openwrt.version` was `24`, so the request carried `--version 25.12.6`. The override is announced in the log before anything is requested.
- ASU answered with a build in seconds (a request it had built before), conwrt verified the image's checksum, `sysupgrade -n` ran, and the unit answered 35 seconds later at the LAN address the bake had pinned.
- **The first-boot script was consumed**: `/etc/uci-defaults` was empty after the first boot. DHCP off, RA and DHCPv6 disabled, the baked key the only authorized key, password auth off, LAN static with its explicit netmask.
- **The packages arrive in the image**: all twenty requested, including the `wpad-mbedtls` for `wpad-basic-mbedtls` swap, present before any install.
- **A config restore brings the mesh back with nothing installed by hand.** The backup taken before the flash, `sysupgrade -r`, one cycle: three mesh peers and all three interfaces, as before.

**The flash command reported FAIL.** With `--ip` and no `--keep-config` it polls the model's default address after the flash, while the bake had pinned the LAN to `--ip`. The unit was up; the tool looked in the wrong place (#1144). Judge a bench flash by read-backs on the unit, not by that exit code, until it is fixed.

### What the bake does not have

- **The web stack.** The vanilla release image ships LuCI, uhttpd, rpcd and attended-sysupgrade (36 packages); an ASU build does not. After this test the unit had 137 packages where the vanilla image with the same list had 173. Add them to `[asu].extra_packages` if a test image needs LuCI. A mesh node does not.
- **No default AP.** The fresh bake brings both radios up with no Wi-Fi interface configured, so nothing beacons until a config says so.

### Before the first run

- A fresh image has a **new SSH host key**. Anything that connects with plain `ssh` and a trusted `known_hosts` is refused from then on: remove the old entry (`ssh-keygen -R <addr>`) and learn the new one.
- `iw dev` is empty on a fresh bake even with the radios up. Read `ubus call network.wireless status` for the radios' state.
