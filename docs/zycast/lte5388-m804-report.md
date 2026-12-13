# LTE5388-M804 research report and installation candidate

**Status: research complete, installation candidate NOT cleared.** Grade: `unverified`.

## 1. What the device is

The Zyxel **LTE5388-M804** is a 4G LTE-A **indoor** IAD (Cat-12, 600 Mbps
DL, 3-carrier aggregation; 2.4/5 GHz 802.11ac with a 1733 Mbps 5 GHz
radio; 2x GbE with LAN1 as Ethernet WAN; USB 2.0; VoIP/FXS; micro-SIM).
Telenor-market units exist in the field (the user's physical unit).
Outdoor sibling: **LTE7480-M804** (Cat-16, PoE) — subject of eko.one.pl
thread 25161. Source: Zyxel product pages and datasheets.

## 2. What is known

| aspect | finding | source |
| --- | --- | --- |
| zycast on the outdoor sibling | documented: two-stage install (initramfs image first "via GUI or the tool"), then sysupgrade | eko.one.pl forum thread 25161 (indexed snippets; full thread behind anti-bot) |
| OpenWrt support | **none** upstream for either model (no DTS, no zytrx entry) | OpenWrt tree grep (this research) |
| vendor zytrx model id | **not published** (zytrx.c lists NR7101, LTE3301-PLUS, LTE5398-M904, LTE7490-M904 only) | zytrx.c |
| OEM firmware | not in Zyxel's public download library (docs only); behind the support portal | zyxel.com download library |
| SoC / flash | not disclosed by the vendor; FCC filings exist (LTE5388-S905, grantee I88) but the internal photos were not retrievable in this session | fccid.io index |
| bootloader | unknown family; no captured serial console | — |

## 3. Why it is NOT an installation candidate yet

1. **No bootloader evidence.** Whether the LTE5388-M804's bootloader has
   the Multiboot receiver at all is unknown — shared ancestry with the
   LTE5398-M904 (user-reported) is plausible but unverified.
2. **No model id** — the mandatory model-id gate cannot match.
3. **No write map** — the bootloader's hardcoded flash offsets for this
   model are unknown; guessing them is exactly how devices get bricked
   (bmork's warning in `zycast.c`).
4. **evidence of sibling support is for the OUTDOOR model** — the
   LTE7480-M804 thread does not automatically transfer to the indoor
   unit.

## 4. Recommended investigation steps (in order)

1. Open the unit, find the UART header (expect 57600 8N1 like the
   LTE5398-M904's J5), capture the console while powering on.
2. Look for `Z-LOADER Vx.xx` / `Multiboot Listening` banners → run
   `conwrt analyze bootloader dump.bin` against the fingerprint DB.
3. If the banner appears: dump the bootloader partition
   (`mtd`/`nanddump` once root is available), confirm the Multiboot
   client version (v1.6 family = signature gate, see DX5401-B1).
4. Determine the firmware image format the stock firmware uses (pull the
   upgrade image from a working unit's web UI); check for `HDR0` magic
   (`30 52 44 48`) with `conwrt analyze image`.
5. Only then attempt a zycast `ras` flash with the profile's evidence
   upgraded and the write map filled in.

## 5. Profile shipped

`models/zyxel-lte5388-m804.json` — grade `unverified`, `ras` type,
empty write map, no size cap, simulator unavailable. Sending requires
`--allow-unverified` and is expected to be refused by the gates on every
field that matters until the investigation above lands. The outdoor
sibling LTE7480-M804 has its own `documented`-grade profile with the
eko thread as evidence.
