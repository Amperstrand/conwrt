# LTE5388-M804 research report and installation candidate

**Status (2026-12-13): platform identified from the vendor's own firmware; first
zycast transfer attempted, outcome not yet confirmed.** Grade: `derived`.

## 1. What the device is

The Zyxel **LTE5388-M804** is a 4G LTE-A **indoor** IAD (Cat-12, 600 Mbps
DL, 3-carrier aggregation; 2.4/5 GHz 802.11ac; 2x GbE with LAN1 usable as
Ethernet WAN; USB 2.0; VoIP/FXS; micro-SIM). Telenor-market units exist in the
field. Outdoor sibling: **LTE7480-M804** (Cat-12, PoE), subject of eko.one.pl
thread 25161. Source: Zyxel product pages and datasheets.

## 2. What is known

| aspect | finding | source |
| --- | --- | --- |
| SoC | **MediaTek MT7621A** (zytrx `chipid`, stock kernel config `CONFIG_RALINK_MT7621=y`, 256 MB RAM, little-endian) | vendor firmware image |
| vendor zytrx identity | `boardid` `LTE5388-M804`, **`modelid` `0x05030808`** (sibling LTE5398-M904 is `0x05030908`) | vendor firmware image |
| stock image layout | 380-byte zytrx header, uImage "OpenWrt Linux-3.10.14" (Ralink SDK, LZMA); the rootfs is a cpio initramfs embedded in the kernel image | vendor firmware image (`scripts/zyfw_unpack.py`) |
| stock version string | `V1.00(ABSQ.N)C0` | vendor firmware image |
| vendor firmware | **published**: `https://download.zyxel.com/LTE5388-M804/firmware/LTE5388-M804_V1.00(ABSQ.N)C0.zip` (ABSQ.4, ABSQ.5, ABSQ.6 verified downloadable) — an earlier report called it unavailable | download.zyxel.com |
| board design | **the same board as the LTE5398-M904**: both stock V4 images are built from one kernel config (tree `3301P3`, indoor), the kernels have the same size and layout, `/etc/wireless` configs and EEPROMs for `mt7603e` (2.4 GHz) and `mt7615e` (5 GHz) are byte-identical, the LED and button binaries are byte-identical with no per-model switch | stock images of both models, compared file by file |
| dual image | stock scripts check for a `Kernel2` partition and set `Image1Stable`/`Image1Try` in the `uboot` environment partition | stock rootfs `etc/init.d/SetStable.sh` |
| partition sizes | a unit's stock web UI reports firmware `0x1EC0000`, config `0x1000000`, wwan `0x100000` — the MT7621 ZyXEL layout (offsets from the same-board sibling DTS) | stock web UI (`GetMTDSize`) |
| OpenWrt support | none upstream for this model; `zyxel_lte5398-m904` is upstream (ramips/mt7621) and is the same board | OpenWrt tree |
| bootloader | **not captured** (no serial, no dump); same generation as the zycast-proven siblings by inference | — |

## 3. How to build an image for it

There is no upstream image, but the board is the LTE5398-M904's, so the
official OpenWrt images for that model are the basis. Only the 380-byte zytrx
header carries the model identity, and the bootloader checks the model id in
it, so the header has to be rebuilt for this model:

```sh
# recovery (initramfs) image, the zycast payload
python3 - <<'PY'
import sys; from pathlib import Path
d = Path("openwrt-<ver>-ramips-mt7621-zyxel_lte5398-m904-initramfs-recovery.bin").read_bytes()
Path("payload.bin").write_bytes(d[380:380 + int.from_bytes(d[80:84], "big")])
PY
conwrt zytrx build --profile lte5388-m804 \
    --sw-version "9.99(ABSQ.9)OpenWrt-recovery" payload.bin --output lte5388-m804-recovery.bin
conwrt analyze image lte5388-m804-recovery.bin          # board id, model id 0x05030808, CRCs
conwrt zycast validate --profile lte5388-m804 --allow-unverified lte5388-m804-recovery.bin
```

For the permanent image, re-header the `kernel` member inside the official
sysupgrade tar (`scripts/zytrx_repack_sysupgrade.py`; the recipe is in its
docstring). The header builder reproduces the official OpenWrt 25.12.6
images byte for byte when given their own payload and version string, which
is the check to rerun after any change to it.

## 4. Field record 2026-12-13 (first zycast attempt)

Setup: unit on stock `V1.00(ABSQ.2)b4_E0`, direct cable to the sending host,
vendor `V1.00(ABSQ.6)C0` kept as the rollback image, preflight ALL-PASS
(hashes at the target, payload and model gates on both images, specimen MAC
and self-reported model, no other L2 neighbour, no competing sender,
capture path proven).

* Sender: the bench-proven legacy `conwrt zycast` sender, 6 loops, 10 ms
  pacing (measured 98–99 packets/s), `--expect-model 5388`.
* The unit is DC-powered, so the listen window was entered with ONE reboot
  through the stock web UI (`POST /cgi-bin/Reboot`) 51 s after the sender
  started.
* Observed: the stock OS stopped 5 s after the reboot command; the link
  dropped and returned once; the bootloader sent no frames at all (it listens
  at MAC layer, as on the NR7101); the stream ran 491 s (48,174 packets).
* **The unit did not come back on its own.** Twelve minutes after the stream
  ended it was still silent with no further link change. That is the
  documented behaviour of this bootloader generation after a multicast write
  ("Upgrade firmware finished and please restart system": it does not boot
  the new image by itself; the NR7101 flow ends with one power cycle).
* **Open:** the unit needs one power cycle by hand (no PoE, no switchable
  outlet on this seat). After it, OpenWrt initramfs should answer at
  192.168.1.1 with an empty root password. Until that is observed, the
  transfer counts as **attempted, acceptance unconfirmed**: the silence is
  also what a receiver that never completed a pass would look like.

> **Outcome (recorded 2026-12-20; the event is of 2026-12-13):** the unit was
> power-cycled and booted the OpenWrt initramfs; it was then sysupgraded to a
> permanent OpenWrt 25.12.6 install
> (`docs/lte5388-m804/LTE5388-M804-BRINGUP.md`). The transfer is **accepted**.
> The silence after the stream was this bootloader generation's power-cycle
> pattern, not a failed pass — which is why the verdict rule is "stream plus
> ten minutes, then one final cycle", never the silence alone.

## 5. What would raise the grade

1. Power-cycle the unit and record what boots (serial console if possible).
2. From OpenWrt, dump the `Bootloader` partition and run
   `conwrt analyze bootloader` on it: that turns the inferred bootloader
   family, write map and listen window into evidence.
3. Dump `Factory` and `Config` too; they are outside the zycast write set.

## 6. Profile

`crates/conwrt-zycast/profiles/zyxel-lte5388-m804.json` — grade `derived`,
`ras` type, write map and size cap from the same-board sibling layout,
simulator available. Sending requires `--allow-unverified`.

Since 2026-12-20 the grade is `proven` and sending no longer requires
`--allow-unverified`. The write map is still the same-board sibling layout,
corroborated by the outcome rather than read off the wire; step 2 above (dump
the bootloader, `conwrt analyze bootloader`) is what would turn it into
serial-verified evidence.
