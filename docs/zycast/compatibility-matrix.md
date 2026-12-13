# Zyxel bootloader compatibility matrix

Generated from `crates/conwrt-zycast/profiles/*.json` (the embedded profile registry). Grades:
**proven** > **field-tested** > **documented** > **derived** > **unverified** > **blocked**.

| model | grade | bootloader family | zycast `ras` | write map known | size cap | signature gate | OpenWrt | simulator | notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| NR7101 | proven | zloader-1.30-multiboot | ✔ | Kernel@0x140000 + Kernel2@0x2140000 (serial-verified, dual write) | 0x1EC0000 | no | upstream (ramips/mt7621) | ✔ | baseline; Z-LOADER V1.30; bad block 0x440000 skipped on hardware; writes BOTH partitions |
| NR7302 | field-tested | unknown-multiboot | ✔ (field procedure) | unknown | unknown | no | no | ✖ | xpla guide: `zycast -t 20 -f`, 1–2 h, isolated switch; applies to NR7301/7303 |
| LTE5398-M904 | documented | zloader-1.30-multiboot | ✔ (bmork: "same way the NR7101 can") | family layout (unverified for this model) | 0x1EC0000 | no | upstream (PR #13594) | ✔ | zytrx id 0x05030908; TFTP bootloader IP 10.10.10.13; serial 57600 8N1 @ J5 |
| LTE5388-M804 | derived | unknown-multiboot | ✔ inferred from the same-board siblings; first transfer 2026-12-13, acceptance unconfirmed (unit awaits a power cycle by hand) | family layout (same board as LTE5398-M904) | 0x1EC0000 | no | none upstream; LTE5398-M904 images re-headered | ✔ | vendor image: MT7621A, model id 0x05030808, same board as LTE5398-M904; no serial capture; see docs/zycast/lte5388-m804-report.md |
| LTE7480-M804 | documented | unknown-multiboot | ✔ (eko.one.pl thread 25161: initramfs via GUI or the tool) | unknown | unknown | no | external port (eko thread) | ✖ | outdoor Telenor unit; thread behind anti-bot — details from indexed snippets |
| LTE3301-PLUS | derived | zloader-1.30-multiboot | ✔ (inferred from zytrx family) | family layout (DTS) | 0x1EC0000 | no | upstream (ramips/mt7621) | ✔ | zytrx id 0x03030001; DTS layout differs slightly (kernel2 lower-case, no rom-d) |
| LTE7490-M904 | derived | zloader-1.30-multiboot | ✔ (inferred) | family layout (DTS) | 0x1EC0000 | no | upstream (ramips/mt7621) | ✔ | zytrx id 0x07040900 |
| NR7102 | derived | zloader-1.30-multiboot | ✔ (inferred from family) | unknown | unknown | no | no | ✖ | same generation per companion-access procedure covering NR7101/02/03 |
| WSM20 (Multy M1) | unverified | zloader-2.x | ? | unknown (DTS layout only) | 0x2800000 | no | upstream (ramips/mt7621) | ✖ | no zycast evidence at all; DTS ≠ bootloader map |
| NR5101 | unverified | zloader-1.30-multiboot (assumed) | ? | unknown | unknown | no | no | ✖ | indoor sibling of NR7101; nothing published |
| EX5601-T0 | unverified | multiboot-1.6-signed | ? (refused: signature risk) | — | 0x4000000 | **suspected** (family rejects unsigned) | upstream (mediatek/filogic) | ✖ (refuses) | has `zloader` partition in stock DTS; sibling DX5401 rejects unsigned images at flash time |
| EX5700 (Telenor) | blocked | atf-bl2-fip | ✖ (no receiver expected) | — | — | — | upstream (mediatek/filogic) | ✖ (refuses) | BL2/FIP chain, no zloader partition; counter-example to "Zyxel = zycast" |
| NR7103 | blocked | unknown (not the NR7101's chain) | ✖ (reported: ISP units, no multicast taken) | unknown | unknown | no | no | ✖ (refuses) | boot ROM banner is MediaTek/Airoha-style ('F0: 102B 0000 … Jump to BL'), not U-Boot 1.1.3 + Z-LOADER; NR7101 images do not fit; no vendor firmware published; stock web UI on HTTPS 443, may come up with no IPv4 (reach it on the IPv6 link-local); needs serial or the admin password |
| DX5401-B1 | blocked | multiboot-1.6-signed | transfer works, **flash refused** | — | — | **yes** (serial-captured) | no | ✖ (refuses) | "Multiboot client version: 1.6" receives stream, rejects at "Verifying Digital Signature" |

## Bootloader families (models/fingerprints.json)

| family | receiver | signature gate | identified by | evidence |
| --- | --- | --- | --- | --- |
| zloader-1.30-multiboot | ✔ | no | "Z-LOADER V1.30", "Multiboot Listening", "Image checking PASS" | NR7101 serial capture (forum thread 168033) |
| multiboot-1.6-signed | ✔ | **yes** | "Multiboot client version: 1.6", "Found the DIGITAL SIGN HEADER", "Verifying Digital Signature" | DX5401-B1 serial capture (EX5601 thread #113) |
| zloader-2.x | ? | ? | "ZyXEL zloader v2.02" | NBG6716 patchwork; investigate before use |
| atf-bl2-fip | ✖ | — | BL2/u-boot-env/Factory/FIP partition pattern | EX5700-Telenor DTS |

## Sources

- https://github.com/openwrt/firmware-utils/blob/master/src/zycast.c (protocol description, Bjørn Mork 2024)
- https://github.com/openwrt/firmware-utils/blob/master/src/zytrx.c (HDR0 format + model ids)
- https://forum.openwrt.org/t/method-to-flash-any-nr7101/168033 (NR7101 flash method + serial logs)
- https://forum.openwrt.org/t/openwrt-support-for-zyxel-lte5398-m904/140157 (LTE5398 hardware + install)
- https://github.com/davidohne/Zyxel_NR7302 (NR7302 zycasting guide by Chris/xpla@lteforum.at)
- https://eko.one.pl/forum/viewtopic.php?id=25161 (LTE7480-M804 external OpenWrt port)
- https://forum.openwrt.org/t/adding-openwrt-support-for-zyxel-ex5601-t0/155914/113 (DX5401-B1 signature rejection)
- https://gist.github.com/theodric/c8f280ead3b5ae1b4b1d6c4cf2d9420e (NR7103 ISP-lock reports)
- https://download.zyxel.com/LTE5388-M804/firmware/ (vendor images: zytrx identity and board evidence for the LTE5388-M804)
- OpenWrt DTS files under target/linux/{ramips,mediatek}/ (partition layouts)
