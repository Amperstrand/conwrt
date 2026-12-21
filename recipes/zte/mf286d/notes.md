# ZTE MF286D — species notes (flash, boot, recovery)

Status: species-level facts from the Nov 2026 bring-up campaign (conwrt issue #621,
ledger EXP-001..022 on the bench host). Unit-specific data lives in the private
registry + bench evidence, not here.

## Architecture (rootfs A/B volumes + NOR chain)

- SoC IPQ4019 (ipq40xx/generic), NAND 128 MB + NOR 2 MB, mPCIe Cat-12 modem (do not
  touch its firmware as part of router flashing).
- **MAIN system region**: `web` (8 MiB @ NAND 0x1000000) + `rootfs` (29 MiB @
  0x1800000). The `rootfs` partition holds a UBI layout with the `kernel` and
  `ubi_rootfs` (and `ubi_rootfs_data`) **volumes** — the live /proc/mtd names
  `kernel`/`ubi_rootfs` refer to these volumes, NOT to a separate partition or an
  independent second OS slot.
- **A/B root fallback**: bootipq conditionally selects between `rootfs` and
  `rootfs_1` volume names (disasm: `rootfsname=rootfs`/`rootfs_1`, validity-gated).
  `rootfs_1` is written by the FOTA/OTA delta flow (`lrb`/zdu into data/fota space);
  `lr` overwrites the primary rootfs and blanks `web`. After `lr` the primary wins;
  do NOT count `rootfs_1` as a managed fallback (it may be absent or stale).
- **Factory/download mode** (`fac_mode` flag, persists across reboots): boots the ZTE
  download environment with its GoAhead web (ZTE-Webs/2.5.0) at 192.168.32.1
  (observed live; carries an update UI). Its independence from the rootfs region is
  NOT established — when planning a rootfs rewrite, do not rely on it as a fallback.
- **NOR chain** (mtd12-19 on the live unit): SBL1/MIBIB/QSEE/CDT/DDRPARAMS/APPSBLENV/
  APPSBL — the no-serial brick zone. Never write. Secure boot is fuse-gated and
  fuse-off on this SKU (community images boot; see docs/ZTE-MF286D-ROUND3-AUDIT.md).

## Boot / flash modes (verified)

1. Normal boot (main slot).
2. Factory/download boot (`fac_mode`), incl. its web-upload flash path.
3. U-Boot TFTP client macros: `lr` (system: web+rootfs), `lw`/`lrs` (single region),
   `lrb` (delta), `lu` (**U-Boot into NOR — brick class**), `lp`/`lc` (partition table/
   cdt into NOR — brick class). Factory boot sets `serverip` = **192.0.0.1** (literal,
   from disasm) — the PC must own that address to be the TFTP peer.
4. **U-Boot auto-recovery TFTP** (documented on the MF286 sibling; consistent with this
   bootloader's RE): if the main kernel is unbootable, U-Boot pulls `root_uImage` from
   a TFTP server at 192.0.0.1/8 and flashes it — **a no-serial recovery door**. Keep a
   known-good `root_uImage` + TFTP server recipe staged for this.
5. Sahara/Firehose via armprg (raw partition read/write) — the tool path; read gives
   partition-level backup.

## Known species gotchas

- The community update kit's manifests describe the MODEM SoC chain — do NOT use them
  as the router's partition truth (see AGENTS.md Brick-Zone Audit).
- Stock web on Telia B09 has no exec sink for the MF286R CVE family; the FACTORY web
  build carries a vulnerable `SET_DEVICE_LED` handler (root RCE in download mode).
- Fresh `RD` rotates after factory-Open: recompute the AD token after every Open.
- Units in the wild show NAND bad blocks (documented on mtd11/fota) — check flash
  health before/after writes; the bootloader skips/warns bad blocks.
- Power-supply sensitivity: unstable PSU causes spontaneous reboots (forum-reported) —
  use a clean supply during flash windows.
- MAC derivation: single factory MAC; WAN/WLAN derive by +1/+2/+3 — ART/config
  partitions are irreplaceable per-unit data.
- Boot-log lines that are NORMAL on a healthy unit: `power-on reason … cold boot`,
  `smd_channel_probe_now … not initialized`, and the modem loader's
  `Failed to load modem` (an early retry that succeeds later) appear on every
  boot. Never diagnose from them alone; judge the modem by its interfaces coming
  up (AT on ttyUSB2, QMI on cdc-wdm0).

## Recovery ladder (no serial available)

1. Factory slot web UI at 192.168.32.1 (upload/update) — while `fac_mode` reachable.
2. U-Boot auto-TFTP recovery at 192.0.0.1 (root_uImage) — while NOR/U-Boot intact.
3. armprg/Sahara-Firehose read+program — while the download-mode chain is reachable.
4. Serial console (X8, 115200 8N1) — requires opening the case; NOT available to us.

## Modem / eSIM (B12 modem firmware)

- QMI UIM service: functional (SIM state, PIN, APDU infrastructure)
- **ISD-R (eSIM management applet) BLOCKED** — EXP-035 (2026-11-09, live
  B12): a deliberate **three-layer MPSS defense**, QMI bypass surface
  *proven exhausted* (not assumed): L1 channel-open denies ISD-R AID ≥7 B
  (QMI error 82); L2 any channel whose open-FCI revealed ISD-R receives
  **fabricated card responses** (differential-proven: identical APDUs =
  real data on a USIM channel vs impossible SWs like SELECT-MF→6A82 — the
  card never sees them); L3 an APDU-payload scanner drops any SELECT
  carrying the GSMA RSP RID (≥4 B) even on unflagged channels. Basic
  channel is modem-only; the AT layer is separately cauterized (all
  channel opens denied). The earlier partial-AID (6 B) channel open
  defeats L1 only — L2 fakes everything behind it (no EID was ever read).
  Earlier ideas now DEAD: empty-AID AT+CCHO trick, any QMI-UIM routing
  trick. Remaining in-device paths: offline MPSS RE (AID-compare,
  canned-SW synthesis, boot-time NV gate), NV/diag flag hunt, MBIM
  composition check, MPSS patch class (last resort). Pragmatic path for
  actual eSIM management: NR7101 or USB CCID reader + lpac.
- **Full B12 MPSS firmware banked** (mtd9, 74.7 MB, sha256 55848f96…,
  `evidence/modem-fw-re/live-b12/dumps/` via live ADB) — the modem
  baseline for ALL offline RE incl. the B14 continuation (its 642
  BSDIFF40 patches now have their base). efs2 NV pull deferred (reads
  destabilize adbd; not hammered — device healthy).
- eSIM profile management IN-DEVICE: **not possible** on this firmware.
- AT CCHO/CGLA/CCHC/CSIM: commands IMPLEMENTED in baseband (response strings in
  firmware binary) but blocked by carrier policy. No community workaround for
  MF286D. Same Qualcomm AMSS-level block (QMI error 82) seen on other carrier
  modems (qmi-sim-bridge project). AT+CCHO="" (empty AID) trick from CellPort
  (Quectel EG25-G) worth testing — may bypass if block is at AID-comparison level.
- ifd-modemifd QMI UIM backend: would work for SIM file ops (pySim/OpenSC) but
  NOT for ISD-R (block is upstream). See ifd-modemifd issue #10 for the
  CCHO/CGLA fallback design.
- MF286D hardware: physical 2FF SIM slot only, NO embedded/soldered eUICC.
- Alternatives: USB CCID reader + lpac ipq40xx artifact (deterministic, no
  firmware risk), or a device without the carrier lock (bench comparison).
- Router firmware B10/B12: CVE-2023-25649 live (close_all_led exec).
  B14: close_all_led fixed but NIGHT_MODE_INFO_SETTINGS end_time still
  unvalidated. Full matrix: bench evidence/firmware-matrix.md.
- Modem firmware B14: documented as "the breaker" — do not update to it.

### B14 ("Nordic_B14", Oct 2024) — what actually breaks (2026-11-09 research)

Package = router `V1.0.1B02` (CVE-2023-25649 fix) + modem
`BD_TELIAMF286DV1.0.0B14` + **a modem-side NV script** (users extracted from
the `.up`: `nv set net_select="Only_LTE"`, `nv set …_band_lock=0x…`).
Delta filename `TELIA_MF286DV1.0.0B12-TELIA_MF286DV1.0.1B02.up` is the
B02/B14 naming trap (same package — the wiki-note confusion documented).
Feature history: B11 = VoLTE enable, B12 = upload CA; B14 unpublished.

Under OpenWrt, B14 modem: AT/UIM/NAS/DMS/WDA all work; **QMI WDS
start-network hangs → "Unknown error"** (PAP/CHAP, v4, v4v6 all fail);
`--stop-network --autoconnect` → "No effect"; voice broken; 3G
NV-disabled. Key evidence: `AT+CGPADDR` shows ACTIVE PDP contexts with
real IPs while QMI WDS reports "Out of call" — the modem's data engine
runs sessions external QMI cannot see/stop/start. Stock firmware works
with B14 → host-control problem, not radio.

**Modem architecture (live-proven via ADB root, 2026-11-09)**: B12/B14
units carry a **Qualcomm MDM9650** (soc_id 283, msm baseband, kernel
3.18.31) — the B02-kit FBF used for early static RE is the older
**Marvell PXA1826** generation and its conclusions do NOT transfer.

**Spike verdict (2026-11-09, artifacts in `recipes/zte/mf286d/b14/`)**: the
B14 `.up` package was acquired, unpacked, and parsed. It **rewrites the
modem's own software**: full AMSS baseband re-delta (163 files) **plus the
modem-Linux data-path stack** — `dsi_config.xml`, `libqmi_cci/csi/sap`,
`mcm_ril_service`, `zte_adapter_ppp/cfg`, `libztecmdq` — plus **119 MCFG
carrier-policy files** (Telia patched) and direct modem-EFS writes.

**Extension window — H8, the smoking gun**: the ZFD `.p` codec was cracked
(`[BE32 comp_len][BE32 uncomp_size][LZMA1 props 5D/128K][raw LZMA1
no-EOS]`; 642 records = BSDIFF40 patches needing a B12 base, 230 = full
files readable now — decoder `zfd_decode.py` in-repo). Decoded
`/mnt/system/etc/qmi_ip_cfg.xml` ships **`<mode>multi_client</mode>` +
`<lan_clients_allowed>3</lan_clients_allowed>`** with an init script
starting `/usr/bin/qmi_ip_multiclient` — a modem-side multi-client QMI
data bridge holding one data call per LAN client. The **3 == the three
live PDP contexts** users observe via `AT+CGPADDR` while QMI WDS reports
"out of call"; stop-network "no effect" + start-network "unknown error"
are both mechanically explained. `dsi_config.xml` is **exonerated**
(decoded: stock Qualcomm DSI config, no ZTE knobs). Ranking:
**H8 (qmi_ip_multiclient bridge) > H2 (data-path stack = H8's substrate)
> H3 (carrier/MCFG)**; H1 (NV autoconnect) refuted — the full 30-item NV
script has no QMI/autoconnect item (LTE-only lock, datastall watchdog,
version-identity-in-NV — the last mechanically explains the eko.one.pl
stale-version reports). **Fix candidate without firmware change**:
stop/reconfigure `qmi_ip_multiclient` via ADB (E11, needs a B14 unit);
E8 provenance check (was the daemon absent/single-client in B12?) can be
done TODAY on device 1's live ADB — no flash dump needed for first pass.

Downgrade (community-proven, painful): ZTE Windows framework + stock
firmware first; or B12 mtd8/9 images + factory defaults (NV-cache gotcha).
Wiki warns against upgrading to B14. Fleet rule stands: never update a
unit's modem off B12.

Sources: forum.openwrt.org/t/175362 ("luca" 2025-03-03, full uqmi logs);
eko.one.pl forum id=21790 posts ~791, 803–823; ispreview thread 42622;
delta-finder gist dream-svg/f0ff6b85. Follow-ups:
`prompts/mf286d-b14-01-dig.md` (root-cause dig),
`prompts/mf286d-b14-02-downgrade-automation.md` (conwrt-native downgrade).

## Modem DM/DIAG channel — THE management surface (2026-11-09)

**Open and fully working** (see `modem/DM-PROTOCOL.md` for the protocol
and `modem/dm_*.c` for tooling): router `/dev/ttyUSB0` speaks DM with a
**nonstandard CRC variant** (crcmod 0x11021/init0/xorFFFF; wrong-CRC
requests get `0x13 BAD_CMD`+echo — looks like lockdown, isn't).
Confirmed commands: VERNO (build date), DIAG_VER, **EXT_BUILD
(MPSS.AT.2.5.1-00628-9655_GEN…)**, and **NV_READ — all 4096 NV items
swept with zero errors** (harvest: `live-b12/nv/nvsweep-4096.txt`,
incl. item 550 IMEI). **This is the QCN-equivalent of the efs2 payload,
extracted with zero raw-flash reads** — the crasher partitions never need
touching for NV backup. mtd9 (MPSS) also re-dumped pristine:
sha256 `efd0b8a6…`, 74,448,896 B (= 0x04700000 exactly; an earlier
"short dump" was a bad size constant on our side, not transport loss —
two independent methods agree byte-for-byte). AT stack post-crash note:
`MCM_atcop_svc` won't start (smd8 tty-class sysfs missing; survives adb
reboot; data path + QMI + DM unaffected; cold power cycle is the fix).

**Modem flash backup inventory + partition safety map (2026-11-09)**:

| Partition | Content | Status |
|---|---|---|
| mtd0 sbl | boot loader | ✅ banked (sha `510e928e…`) |
| mtd9 modem | MPSS/baseband | ✅ banked (sha `55848f96…`) |
| mtd16 system | UBI → fwfs + **rootfs** + ztedata | ✅ banked (sha `2f4e3b63…`), extracted to `mtd16-extract/` |
| mtd1 mibib / mtd2 efs2 / mtd3 tz / mtd5 efsbak / mtd6 aboot | boot chain + NV | ⛔ **crasher class — reading mtd1 reboots the whole modem** (proven); cold-boot single-shot protocol only, never hammer warm |
| mtd4/7/10/11/12/13 | rpm/boot/misc/recovery/fota/recoveryfs | unprobed — use the uptime-continuity probe protocol before any dump |

Transfer method (adb 1.0.32 constraints): `exec-out` broken ("error: closed");
raw `adb shell` CRLF-mangles binaries; modem tmpfs only 64 MB. **Working
pipeline**: `adb shell 'dd if=/dev/mtdN bs=65536 2>/dev/null | base64'` →
`tr -d '\r'` → `base64 -d`, sha256 at every hop. Watch for silently-empty
files when a crasher partition kills adbd mid-loop (bit the RE session: four
0-byte "dumps").

**Remote SIM verdict (2026-11-09)**: NO remote-SIM/vSIM/CloudSIM/SIM-over-IP
infrastructure exists at ANY layer — stock router rootfs (zero strings),
modem-Linux rootfs (zero daemons/configs; standard QTI LE data stack only:
MCM suite, netmgrd, qmi_ip_multiclient, atcmdsrv), baseband mtd9 (zero
strings). Vendor never shipped it. The only theoretical path is an
MPSS-level SIM-APDU relay implementation (research-class, ≥ the ISD-R
three-layer effort). For profile management keep using NR7101/USB-CCID.

**H8 narrowing (from the B12 rootfs dump)**: B12 ships the SAME
`qmi_ip_cfg.xml` (`multi_client`, `lan_clients_allowed=3`) and the same
`start_stop_qmi_ip_multiclient` init script as B14 — but the daemon is
**inert on live B12** (`ps` clean; nothing invokes it; no inetd entry; no
overlay override). H8 as "B14's config takes over data calls" is therefore
WEAKENED — the surviving form is "B14's runtime state differs (daemon
started via a path not visible in the full-file set — possibly one of the
642 BSDIFF40 patches)". The posted PR #85 verification prompt still tests
exactly the right thing (runtime `ps` + stop/reconfigure on a real B14
unit). Applying the BSDIFF40 patches to the now-banked B12 base (E1) is
the definitive static answer — queued for the B14 lane.

## OpenWrt install path (once main slot is rewritten)

Official 25.12.x `ipq40xx/generic zte_mf286d` sysupgrade; from a running OpenWrt use
plain `sysupgrade` (never `-F`); keep `sysupgrade -b` config backups; do not touch the
modem firmware. Verify against downloads.openwrt.org checksums.

## Modem architecture correction + ISD-R policy (EXP-034/035, 2026-11-09)

The live B12 modem card is a **Qualcomm MDM9650** (soc 283), not the Marvell
PXA1826 of the 2019 kit FBF — two modem generations share this chassis.
Full corrected architecture, the B02-kit container RE, and the live probe
tooling live in `recipes/zte/mf286d/modem/` (ANALYSIS-b02-kit-marvell.md,
TESTPLAN-live-b12.md, qmiuim.c) and `prompts/modem-fw-0{1,2,3}-*.md`.

Key live facts (all on B12, differential-verified):

- **ADB**: no-auth root on modem Linux (adbd 5.0.2, `adb-enablemodem` kept
  enabled) — standing research surface, survives reboots.
- **ISD-R (eSIM) block = three-layer MPSS policy**: (L1) channel-open deny
  for ISD-R AID ≥7 bytes; (L2) fabricated card responses on any channel
  whose open-FCI revealed the ISD-R; (L3) APDU payload scanner dropping
  SELECTs carrying the GSMA RSP RID (≥4B). Basic channel host-APDUs rejected
  entirely; AT layer separately cauterized (CSIM/CCHO).
- Consequence: no in-device eSIM management via AT/QMI on stock B12 without
  an NV flip or MPSS patch (offline RE of the banked mtd9 image is the next
  step; see prompt modem-fw-02). NR7101 / USB-CCID reader remain the proven
  management paths.
- **mtd9 (MPSS) image banked** on bench x280:
  `~/mf286d-work/evidence/modem-fw-re/live-b12/dumps/mtd9.img`
  sha256 55848f96b695c3470546d87b8b107ba12b01f4fc722317707a568689ab17ea15 —
  also serves as the BSDIFF40 base for the B14 `.up` package line.
- efs2 (NV) reads destabilize adb when the modem is warm: one cold attempt
  per boot max; never hammer (device-health rule).
## Flash-safety lessons — preventing the device-2 lockout class (2026-11-10)

Device 2 arrived with a broken mtd9 and, through a flash attempt whose erase
completed but whose write did not, ended in a state where the bootloader's
ONE network-recovery entry (mechanism A: volume-not-found → TFTP self-flash)
is unreachable — with no serial attached. Species-level + canon-grade rules:

1. **Erase-then-write is not atomic.** A NAND erase not followed by a
   VERIFIED write leaves flash worse than before: the recovery mechanism
   itself needs a valid UBI layout volume to attach. Never issue a bare
   erase on a no-console device unless the write that follows is staged,
   verified (readback magic + size), and completes in the same window.
2. **Write the recovery-preserving layout, not zeros.** When manipulating
   the UBI region on this species, write a trigger-compatible image (valid
   layout volume, missing kernel volume — see d2repo trigger.img) so that
   even a FAILED later step leaves mechanism A armed. Zeros disarm it.
3. **Verify the serial door BEFORE the first flash — even on "no-serial"
   species.** This species was believed serial-less; the OpenWrt wiki has
   a PHOTO of the X8 connector (115200 8N1). The escape hatch existed all
   along. Serial loopback-verified pre-flash = the ultimate rollback.
4. **Count the doors includes doors you believe don't exist** — audit the
   belief. "No serial available" was folklore; the wiki documented it.
5. **The healthy modem is not a door.** All modem interfaces (AT/DM/adb/
   QMI) terminate on router Linux via internal USB; the modem has no
   network-facing service. A dead router Linux = unreachable modem.

- OpenWrt default LAN = `192.168.1.1` — collides with other bench routers;
  first-boot re-IP the unit from its isolated bridge before merging onto any
  shared bench network.
- Field post-flash config (eko.one.pl thread 24403): WAN proto qmi
  (`/dev/cdc-wdm0`), carrier APN, **PAP auth for T-Mobile-class SIMs**;
  eko.one.pl serves ipq40xx zte_mf286d images; 4IceG/Modem-extras for band
  management.

## Session 2026-11-06 update — OpenWrt installed, Ethernet-only

**Outcome: OpenWrt 22.03 install completed on the bench unit with the case
never opened and no serial connection at any point.** Full runbook:
[openwrt-install-no-serial.md](openwrt-install-no-serial.md). Facts that
supersede or extend the session-2026-11-03 material above:

- The U-Boot recovery flow (`lr` TFTP reflash) is reachable without the ZAS
  tool and without serial: any boot where rootfs UBI attaches but the
  `kernel` volume is missing runs it. Cold-boot recovery windows open
  **~8 minutes** after power-on (update-path timeout ladder); warm-reset
  windows in under a minute. The recovery client's identity is **derived
  per boot** (IP `192.x.y.z`, MAC `00:aa:bb:x:y:z`) — never assume
  `192.0.0.2`.
- The B10→B12 field updates rewrote the web partition and patched rootfs in
  place but never touched the bootloader or NOR boot chain; a unit can run
  a hybrid component matrix (rootfs wa tag ≠ web partition config ≠ modem
  version). Trust partition contents, not version strings.
- Community dump provenance matters: a 2021-07 dump set and our unit
  differed in every generation-tagged component (U-Boot build 2020-03 vs
  2021-07) while the NOR boot chain and static partitions were
  byte-identical.
- Post-install: the unit-unique partitions (ART/mac/cfg-param) survive the
  OpenWrt flow untouched; modem firmware is untouched (B12 continues to
  register; QMI works under OpenWrt).
