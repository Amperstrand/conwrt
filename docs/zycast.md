# ZyXEL Multicast Flash Protocol (zycast)

> **Multi-platform framework docs**:
> - `docs/zycast/handbook.md` — generalized protocol reference and per-model operations handbook
> - `docs/zycast/compatibility-matrix.md` — graded compatibility matrix across 14 Zyxel models (`crates/conwrt-zycast/profiles/`); its mechanical cells are pinned to the profiles by a test
> - `docs/zycast/device-status.md` — per model: what is tested on hardware, what is hypothesized, what conwrt does today, and the next step (the ladder from hypothesized to tested)
> - `docs/zycast/issues/006-image-format-generations.md` — the vendor image generations (plain, `HDR2`, encrypted) and why a signed package does not mean the multicast receiver checks signatures
> - `docs/zycast/issues/007-nr7302-zip-fota-hdr1.md` — the NR7302's ZIP-FOTA archive (FOTA partitions around an `HDR1` boot image): what conwrt reads and checks in it and what it does not; known from the field tooling's script, with no image read by this project
> - `docs/zycast/nr7102-nr7103-brick-review.md` — every write path on the two owner-gated units, what is left if a result does not boot, and the rules for any future send
> - The open questions are GitHub issues #1267 to #1274, #1307 to #1309 for the NR7302's ZIP-FOTA generation and #1310 for the NR7102's receiver warning; `docs/zycast/device-status.md` lists them with what each takes. Each issue is written to be worked from on its own.
> - `docs/zycast/architecture.md` — layered Rust architecture (`conwrt zycast`, `conwrt zytrx`, `conwrt hdr2`, `conwrt analyze`)
> - `docs/zycast/lte5388-m804-report.md` — LTE5388-M804 research report and field record
> - `docs/zycast/issues/` — open research & simulator tracking items
>
> **Image tools** (pure Python, no device access): `scripts/zyfw_unpack.py`
> unpacks a plain-generation vendor firmware image offline (zytrx identity,
> kernel config, initramfs rootfs); `scripts/zyimage_generations.py` parses
> any ZyXEL vendor package (both header generations, CRCs, identity, model-id
> byte order, encryption); `scripts/zytrx_repack_sysupgrade.py` re-headers the
> kernel inside an OpenWrt sysupgrade tar for a same-board model.
>
> **Mission briefs**: `prompts/zycast-01-offline-evidence.md` (no hardware
> risk: vendor package and bootloader dump), `prompts/zycast-02-first-transfer.md`
> (the first flash on a model).

## 1. Overview

Zycast is ZyXEL's proprietary multicast protocol for flashing firmware to devices over Ethernet, used by the "Multiboot client" in ZyXEL bootloaders (Z-Loader). It sends firmware images as UDP multicast packets to `225.0.0.0:5631`, split into 1024-byte chunks with a 30-byte header per packet. No authentication whatsoever.

The primary use case is flashing devices where serial access is available to trigger Z-Loader mode. Tested on NR7101 (MT7621AT, MIPS) connected through a Zyxel GS1900-8HP OpenWrt switch with PoE control.

> **⚠️ Model-dependent**: on the NR7101, Z-Loader enters Multiboot
> Listening automatically on EVERY boot (~7 s window — serial-verified
> 2026-06-27; see AGENTS.md "Zycast: Bootloader Listens Automatically").
> Do not assume that for other models without serial evidence; the
> classic triggers are:
> - **Serial console**: Press Escape during boot delay to enter Z-Loader
> - **Failed boot**: Corrupt firmware causes the bootloader to fall back to Z-Loader
> - **Bootloader configuration**: Some devices can be configured to always enter Z-Loader
>
> Blindly sending multicast at a device that has booted normally will have no effect — the bootloader has already passed the listen window and the firmware OS is running. **Serial console access is strongly recommended** for reliable zycast flashing.

The protocol was reverse-engineered by Bjorn Mork and published as `zycast.c` in OpenWrt's `firmware-utils` under GPL-2.0. Conwrt provides three implementations (Go, C, Python), all derived from this reference.

## 1b. THE WRITE WINDOW IS SACRED (bench-proven 2026-11-09/10)

The Multiboot client receives a full pass (~75-150 s at ~100 pkt/s),
then WRITES the kernel for MINUTES. A power cycle inside that write
window leaves the unit in a WEDGE state that neither boots nor accepts
further multicast — three bench incidents, two units, all the same
shape (recovery by serial only). Protocol that has now produced BOTH a
clean flash and (when violated) a wedge:

  1. sender streaming (bounded loops, >=15; ~25 min total)
  2. ONE power cycle to enter the listen window
  3. hands COMPLETELY off until the sender finishes + 10 min
     (no probes that power-cycle, no second cycle "to check")
  4. one final boot cycle

Notes from the incident chain: a healthy unit's bootloader also writes
silently during the stream and boots the NEW kernel on the next cycle
(the 2026-11-09 Rust-sender flash of a production NR7101 booted its
image only at the post-stream cycle); and the C reference tool sends a
single pass per invocation — wrapper-looping it invites exactly the
compressed timing that wedges units. Prefer the bounded-loop senders.

## 1c. The FIRST flash runs from RAM — nothing persists (by design)

**The image zycast writes is the initramfs-recovery image, not the
destination firmware.** This is the single most common "did my flash
fail?" confusion on freshly-zycast'd units (paid for again on a remote
bring-up, 2026-11-24: unit diagnosed as "no persistent overlay, no UBI
attached, config vanishing on reboot — firmware missing or damaged?"
None of the above — it was sitting at stage 1 of a two-stage flow).

**Why (the mechanism):**

1. zycast writes ONLY the kernel slots (`Kernel` mtd3 + `Kernel2` mtd5 on
   the NR7101 — the tool flashes both simultaneously). The image it
   carries is the `initramfs-recovery` build: a self-contained
   kernel+rootfs *ramdisk* (RAS/zytrx container). Bootloader/Fact/Config
   partitions are untouched; the data/UBI area is neither written nor
   attached.
2. On boot, Z-Loader copies that image into RAM and jumps to it
   ("Starting application at …"). The kernel's root filesystem IS the
   ramdisk — there is no flash rootfs to mount, so **no overlay
   (rootfs_data) exists or is ever mounted, and no UBI attach happens**.
3. OpenWrt persistence lives in the overlay. No overlay → `/` is tmpfs →
   every `uci commit`, every installed key, every DHCP suppression dies
   at reboot. Dropbear host keys are regenerated each boot (expect
   host-key churn between sessions).
4. This is deliberate: initramfs-recovery is the *recovery vehicle* — a
   known-good, hardware-minimal OpenWrt that boots regardless of flash
   state, giving you SSH/network to install the real firmware. It is a
   staging stage, not a fault and not the destination.

**The correct two-stage sequence (NR7101-proven):**

```
stage 1: zycast initramfs-recovery  →  boots at 192.168.1.1, RAM-only
stage 2: from that environment: sysupgrade -n [-f overlay.tar.gz] <permanent-sysupgrade-image>
         →  writes kernel+rootfs; FIRST boot of the permanent image
            creates the overlay → persistence begins
```

Rules that follow:

- **Treat a post-zycast unit as a live grenade on any shared segment.**
  The initramfs image is stock OpenWrt: DHCP + RA on br-lan 192.168.1.1.
  Because nothing persists, your runtime suppression does not survive a
  reboot — the rogue-DHCP exposure exists until stage 2 completes. Keep
  the unit on an isolated port/VLAN (or disconnected uplink) for the
  whole staging window (topology options: `docs/PROVISIONING.md` §2).
- **Don't diagnose "broken persistence" before stage 2.** Symptoms of a
  healthy stage-1 unit: `/` is tmpfs, no `/overlay` mount, no UBI
  attach, `uci commit` works but vanishes, host keys change every boot.
  Verify stage with `mount | grep -E 'overlay|ubi'` (absence = stage 1)
  and `cat /tmp/sysinfo/board_name`.
- **Set the desired identity IN stage 2, atomically.** conwrt's
  sysupgrade path (`scripts/conwrt/flash_utils.py`) already ships a
  `sysupgrade -n -f <overlay.tar.gz>` overlay carrying the rogue-DHCP
  triple (and optionally an authorized key). Since the 2026-11-24
  follow-up, `scripts/profile/overlay.py: build_overlay_tarball()` also
  accepts `lan_ip=` — a delta-only uci-defaults script
  (`etc/uci-defaults/99-conwrt-lan-ip`) that sets
  `network.lan.ipaddr` on the permanent image's first boot, so the unit
  comes up on YOUR address, never competing on 192.168.1.1. The value is
  validated as a bare IPv4 literal (injection/typo guard). For a
  full-flavored first boot (hostname, keys, packages) use the ASU /
  imagebuilder bake path instead (`docs/gotchas.md` §"ASU", QUICKSTART
  build recipe on the bench).
- **Rebooting a stage-1 unit is free — and undoing.** Anything not yet
  carried into stage 2 is lost by design; re-run it after the permanent
  image boots (or put it in the overlay).

Related species-level footgun (applies to every initramfs-recovery flow,
not just zycast): `docs/gotchas.md` §"First flash runs from RAM".

## 1d. WHY initramfs is the zycast payload (and why we don't zycast the permanent image)

Design review (2026-11-24), because "can't we just flash the permanent
image directly and skip the confusing stage?" is the natural next
question after §1c:

1. **zycast is a dumb byte pipe; sysupgrade is the safety gate.** The
   Z-Loader Multiboot client checksums each packet (byte-sum) and writes
   bytes to the kernel slots. It performs NO image validation against
   the device, no rootfs handling, no overlay setup. `sysupgrade` is
   where our last-line-of-defense hardware validation lives (the
   "Device X not supported by this image" gate — see AGENTS "NEVER Force
   Sysupgrade"), plus overlay creation and the atomic `-f` overlay
   (rogue-DHCP triple, key, lan_ip). Keeping the permanent install
   inside sysupgrade keeps every gate in the loop; zycast'ing a
   permanent image directly would bypass them all.
2. **The initramfs payload is flash-state-agnostic — that's the point
   of a recovery vehicle.** A kernel+ramdisk makes zero assumptions
   about what else is in flash: no squashfs rootfs to find in the slot,
   no overlay to expect, no UBI to attach. It boots from an arbitrary
   prior state (half-written slots, foreign firmware, empty data area) —
   exactly the states a bootloader-recovery entry is for.
3. **The write window is the worst possible experiment site.** A
   RAS-wrapped squashfs-sysupgrade image would *probably* boot on ramips
   (combined images are self-locating), but it is unproven on this
   fleet, and the documented wedge class (2026-11-09/10: interrupted or
   non-accepting multicast writes leave units that neither boot nor
   accept further multicast) makes payload-class experiments on the
   zycast path expensive to fail. Do not flip the default to direct-
   permanent without a deliberate hardware-validation campaign (tracked
   in the issue linked from the model JSON's `post_flash` note).
4. **Initramfs is NOT the default everywhere — only the recovery
   entry.** A unit already running OpenWrt (any era) goes straight to
   `sysupgrade`; there is no initramfs stage on that path at all. The
   two-stage flow exists precisely for stock/dark/bootlooping units
   where nothing else can reach the box. conwrt's generic oem-http/ftp
   flow likewise chains initramfs → automatic permanent install when
   both images are present, and treats "initramfs only" as the explicit
   reduced mode.

**Verdict:** keep initramfs as the zycast default (recovery semantics +
gate preservation); the two-stage cost is one extra reboot (~3 min) and,
since #780, a single atomic stage-2 command that carries the unit's
whole identity. Direct-to-permanent zycast stays an opt-in experiment
behind hardware validation, not a default.

## 1e. Zycast-to-profile: where identity can and cannot ride today

Design review (2026-11-24) of "can I zycast a unit TO a profile (IP,
DHCP off, keys) instead of configuring after the flash?":

**Stage 2 (the permanent image) — fully covered, two ways:**

| Path | What carries identity | When to use |
|---|---|---|
| Baked image (imagebuilder) | `conwrt profile` plan → uci-defaults fragments (LAN-IP modes incl. per-model subnet, MAC-suffix hostname, DHCP-off triple, ssh keys, password, TOFB) baked into a custom sysupgrade image via `FILES=` | fleet-flavored images; proven (bench `nr7101-wwand-v2c` release) |
| Stock image + overlay (#780) | `build_overlay_tarball(disable_dhcp=, authorized_keys=, lan_ip=)` attached with `sysupgrade -n -f` | one-offs on stock downloads; no build step |

**Stage 1 (the zycast'd boot itself) — covered by splicing, not by building:**
the payload is the stock `initramfs-recovery.bin` from downloads; the
imagebuilder does not emit initramfs images at all (verified against
the 25.12.6 ramips/mt7621 IB — no initramfs in `profiles.json`), and a
full build is a toolchain-heavy detour for a few uci-defaults. A
*stock* stage 1 still comes up at 192.168.1.1 with DHCP+RA armed for
its stage-1 life — §1c's isolated staging segment stays mandatory for
it. To carry identity into stage 1 without a build,
`conwrt initramfs-splice` (#910 2a) amends the stock image **byte-format-
faithfully**: it locates the initramfs stream inside the kernel
(`.init.ramfs`, an LZMA-alone stream on mt7621), inserts the same
`initramfs-bake` overlay (uci-defaults identity, keys, optional
self-install hook) before the cpio `TRAILER!!!`, recompresses with the
SDK's own `lzma`, and rebuilds the uImage + zytrx (RAS) headers. The
result differs from stock ONLY inside that stream — every other byte,
including the kernel's `__initramfs_size` word that bounds the slot, is
identical by construction, and every run is gated on the pipeline
reproducing the stock image byte-for-byte first.

```
conwrt initramfs-bake --model-id zyxel-nr7101 --out stage1-overlay \
    --hostname nr-stage1 --ssh-key key.pub \
    [--self-install http://<stage2-host>/sysupgrade.bin --self-install-sha256 <sha>]
conwrt initramfs-splice --stock initramfs-recovery.bin --overlay stage1-overlay \
    --sdk-host-tools <sdk>/staging_dir/host/bin --out nr7101-stage1.bin \
    --expect-stock-sha256 <stock sha256>
```

Fit: the stock encoder already wins at its own parameters (liblzma
preset 9e is ~3 KB *larger* on the unchanged archive), so the lever is
the inner dictionary — the ladder tries the stock 1 MB, then 2/4/8 MB,
and takes the first rung with ≥16 KiB spare. The kernel honours the
header's dictionary size (`decompress_unlzma.c` allocates
`MIN(dst_size, dict_size)`), so this is safe on-device. Measured on
25.12.6 (slot 4,209,089 B): identity overlay → 2 MB dict, ~24 KiB
spare; with the self-install hook → 2 MB, ~23 KiB spare.

**Self-install (opt-in, #915):** `--self-install` adds an init.d hook
(START=99) that fetches the stage-2 sysupgrade image with a pinned
sha256 and runs `sysupgrade -n` detached; any failure leaves the unit
on stage 1 (no retry loop). The zycast sender side needs no change
(same image class). The hard guards the first cut asked for — board
match (the stock kernel/DTB are untouched), sha verify, no retry loop —
are all in place; the remaining one-touch gap is operator-side (a
reachable stage-2 server on the staging segment). The default flow
remains stock stage 1 + one-command stage 2; a spliced stage 1 is a
pre-built, sha-pinned alternative for repeat provisioners.

## 2. Implementations

| Feature | Go (`cmd/zycast/`) | C (via `scripts/zycast.py`) | Python (`scripts/zycast.py` fallback) | Rust (`conwrt-protocols::zycast` core + `conwrt zycast` CLI) |
|---------|-------------------|---------------------------|--------------------------------------|--------------------------------------|
| **Status** | **TESTED on hardware** | Reference, untested on our hardware | Untested | Wire-parity proven vs Go (lo + qemu-mipsel capture: byte-identical packets); flashed hardware: NR7101 (2026-11-09, section 1b), LTE5388-M804 (2026-12-13, `docs/zycast/lte5388-m804-report.md`) |
| **Binary size** | 3.1 MB (stripped, MIPS) | ~50 KB | N/A (interpreted) | 1.45 MB (stripped, x86_64) |
| **Cross-compile** | Single command | Requires C compiler on host | No compilation | mipsel needs the soft-float musl SDK lane (see below) |
| **Dependencies** | None (static) | C compiler + socket headers | Python 3 stdlib only | `socket2` (SO_BINDTODEVICE), `clap` |
| **PoE control** | Built-in (`poe` subcommand) | None | None | None (drive PoE from the bench switch tooling) |
| **Boot detection** | Built-in (`flash` subcommand pings target) | None | None | None (MAC-gate the boot detect at the bench layer) |
| **Platforms** | MIPS, ARM, x86_64 (any Go target) | Linux/macOS (needs MSG_MORE or `-DMSG_MORE=0`) | Any Python 3 | Linux (SO_BINDTODEVICE); core encoder is `no_std` (MCU-ready) |
| **Interface binding** | SO_BINDTODEVICE with IP_MULTICAST_IF fallback | SO_BINDTODEVICE | SO_BINDTODEVICE with IP_MULTICAST_IF fallback | SO_BINDTODEVICE via `socket2` (Linux/OpenWrt senders only) |

**Recommendation**: Use the Go binary. It is the only implementation tested on real hardware, includes PoE control and boot detection, and produces a single static binary that runs on any OpenWrt switch. The Rust port is the protocol library + parity reference (the `conwrt zycast` CLI subcommand over `conwrt-protocols::zycast` — the no_std encoder — plus the `conwrt-zycast` sender crate; #447/#498 merged 2026-10-24) — byte-identical on the wire to Go (verified 2026-10-22 via loopback capture and qemu-mipsel), with the packet encoder `no_std` so an MCU sender can reuse it. Its mipsel artifact must be built on the soft-float musl lane: a `build-std` gnu build links hard-float glibc and dies with `Illegal instruction` on the FPU-less MT7621 (1004Kc) despite running under qemu (qemu emulates the FPU). The correct lane is the digest-pinned `openwrt/sdk:ramips-mt7621-<release>` image with the feed's rust (toolchain-lane writeup, 2026-10-22).

### The two Rust CLI paths: flat (research) vs profile (operations)

`conwrt zycast` has two send surfaces, and they promise the same flag
(`--allow-raw`) while enforcing different things (#1317):

- **The profile framework** — `conwrt zycast send --profile <model> <image>`
  and `conwrt zycast validate --profile <model> <image>`: runs the full gate
  set (profile grade, image generation/header, model id, size, receiver,
  signature, erase flags) from the profile's recorded evidence. This is the
  operations path — the one recipes and flashing runbooks use.
- **The flat path** — `conwrt zycast -i <iface> <image> [--validate]`: the
  research sender that predates profiles (NR7101 bring-up era). It runs its
  own payload gates — magic, pacing, flash-mutex, optional
  `--expect-model` attest — and NONE of the profile gates: no profile means
  nothing knows the generation, geometry, receiver or signature. `--allow-raw`
  here bypasses the **only** format check this path has (under a profile it
  is a warning on ONE gate), so the CLI prints the research notice at the
  point of use and the validate summary names its own gate set and the
  omission. Use it to probe undocumented receivers, on an isolated segment,
  with an image you can afford to lose; use the framework for everything
  else.

## 3. Compiling the Go Binary

```bash
# From conwrt repository root
cd /home/ubuntu/src/conwrter

# MIPS (for Zyxel GS1900-8HP OpenWrt switch)
GOOS=linux GOARCH=mips GOMIPS=softfloat go build -ldflags="-s -w" -o conwrt-zycast ./cmd/zycast/

# ARM (for Raspberry Pi, etc.)
GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o conwrt-zycast ./cmd/zycast/

# x86_64 (for Linux laptop)
GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o conwrt-zycast ./cmd/zycast/

# macOS (for development/testing)
go build -ldflags="-s -w" -o conwrt-zycast ./cmd/zycast/
```

## 4. Compiling the C Binary (alternative)

The Python script `scripts/zycast.py` handles this automatically:

```bash
python3 scripts/zycast.py  # downloads zycast.c, compiles, caches at ~/.cache/conwrt/zycast
```

Or compile manually:

```bash
cc -o zycast zycast.c                # Linux
cc -DMSG_MORE=0 -o zycast zycast.c  # macOS
```

## 5. Flashing via a Zyxel Switch with PoE

This is the tested workflow for flashing NR7101 devices connected to a Zyxel GS1900-8HP switch running OpenWrt.

**Prerequisites**:
- OpenWrt switch with PoE (Zyxel GS1900-8HP tested)
- Target device connected via Ethernet to a switch port
- Firmware image (initramfs-recovery for zycast)
- Go zycast binary compiled for switch architecture

**Step 1: Upload to switch**

```bash
# From your machine
scp -O conwrt-zycast root@switch-ip:/tmp/z
scp -O firmware.bin root@switch-ip:/tmp/fw.bin
```

**Step 2: Set up VLAN interface**

```bash
# On the switch -- replace 1002 with your VLAN ID
ip link add link switch name switch.1002 type vlan id 1002
ip addr add 192.168.2.2/24 dev switch.1002     # for initial access
ip addr add 192.168.1.2/24 dev switch.1002     # for post-flash OpenWrt access
ip link set switch.1002 up
```

**Step 3: Flash**

```bash
# Full automated workflow (PoE cycle + multicast + boot detection)
/tmp/z flash -i switch.1002 --poe-port lan2 --loops 3 --boot-ip 192.168.1.1 /tmp/fw.bin

# Or manual steps:
/tmp/z poe off lan2       # power off device
sleep 7                   # wait for discharge
/tmp/z poe on lan2        # power on (bootloader starts)
/tmp/z send -i switch.1002 -t ras --loops 3 /tmp/fw.bin  # send firmware
# Wait ~20s, then check if device responds
ping -c 1 192.168.1.1
```

**Step 4: Verify**

```bash
ssh root@192.168.1.1        # if directly reachable
# OR through the switch:
ssh root@switch-ip
ssh root@192.168.1.1
```

## 6. Protocol Details

### Measured flash timings (2026-10-22 session, NR7101 + stock GS1900 path)

| Phase | Duration |
|---|---|
| PoE off dwell | 7–8 s |
| Z-Loader listen window opens | ~5–10 s after power-on |
| Sender loop (7.6 MB image, 10 ms/chunk) | ~80 s per loop |
| Sender loop at full speed (`-delay 0s`) | ~2 s per loop (3861 pkt/s on a 25.12 ERX-class host) |
| Flash write (both slots), silent | ~2–10 min — do not verdict dead before ~10 min past the last delivery |
| Initramfs at 192.168.1.1 | ~20–60 s after the write completes |
| `sysupgrade -n` to a baked image + SSH | ~2–3 min |

Budget power-on → OpenWrt SSH: **8–15 min**. If a complete, byte-verified stream
(capture and reassemble on any segment member) has been delivered for ~10 min
with no boot, stop sending — the receiver is not accepting, and more airtime
does not help (see the 2026-10-22 stock-switch audit in conwrt-bench: seven
parameter-varied attempts, wire-proven byte-perfect, zero acceptance through
the stock-switch path; the proven topology is the on-switch sender + DUT bay
VLAN below).

Header format (30 bytes, big-endian):

```
Offset  Size  Field
0       4     magic        0x7A797800 ("zyx\0")
4       2     checksum     byte sum of payload, folded to 16-bit
6       4     packet_id    sequential chunk number
10      4     payload_len  length of this chunk (max 1024)
14      4     file_len     total firmware size
18      2     unused       0
20      1     type         image type bitmap (0x04 = RAS)
21      1     images       same as type (target partition bitmap)
22      2     country      "FF" (default)
24      1     flags        0x01 (FLAG_SET_DEBUG)
25      5     reserved     zeros
```

Image type bitmap:

- 0x01 = bootbase (bootloader)
- 0x02 = ROM (data)
- 0x04 = RAS (kernel, default for firmware images)
- 0x08 = ROMD
- 0x10 = backup (kernel2)

Timing: 10ms inter-packet delay, roughly 75 seconds per complete loop for a 7.6 MB image.

The bootloader accepts multicast on every boot **while Z-Loader is active**. If zycast keeps running and the device is in Z-Loader mode, it will reflash. Stop zycast after a successful flash to prevent re-flashing on subsequent Z-Loader entries.

On devices with dual-image layout (NR7101), zycast writes to both firmware slots. The stock firmware cannot be preserved.

## 7. Troubleshooting

**Device does not respond after zycast**:
- **Verify Z-Loader mode**: The bootloader only listens for multicast when Z-Loader is active. Use serial console to confirm Z-Loader is running (look for "Multiboot Listening..." or "Press any key" message).
- **Serial trigger**: If the device boots normally without entering Z-Loader, connect serial and press Escape during boot delay to enter Z-Loader manually.
- Monitor BOTH the old IP and 192.168.1.1. The IP changes after flashing to OpenWrt default.
- Check if 192.168.1.0/24 conflicts with your local network. If it does, don't put the device on that segment at all — see `docs/PROVISIONING.md` §2 for the three safe connection topologies (direct ethernet, a spare OpenWrt device as flash host, or a managed bench switch).
- Increase `--loops` (try 5 or more).
- Verify the VLAN interface is up and has an IP address.
- Check PoE status: `ubus call poe info` on the switch. The port should show "Delivering power".

**PoE daemon crashes**: Run `killall -9 realtek-poe; sleep 1; /etc/init.d/poe start` on the switch. This resets all PoE ports.

**VLAN interfaces lost after PoE restart**: Recreate them. PoE daemon restarts can drop VLAN interfaces on some switches.
```
ip link add link switch name switch.1002 type vlan id 1002
ip addr add 192.168.2.2/24 dev switch.1002
ip addr add 192.168.1.2/24 dev switch.1002
ip link set switch.1002 up
```

**Device reflashes on every boot**: Kill the zycast process after a successful flash. If the device is in Z-Loader mode and zycast is running, the bootloader will reflash on every power cycle.

**Wrong port assignment**: Verify which physical port the target is connected to. On the GS1900-8HP, `lan2` is PoE port 2. Check with `ubus call poe info` to see which ports show "Delivering power".

## Receiver model and simulator (RE-derived)

The NR7101 bootloader's zycast receive state machine is now encoded as
`conwrt-protocols::zycast_receiver` — reverse-engineered from the STAGE-2
blob (evidence-graded source: conwrt-bench `docs/research/2026-11-10-zloader-re-findings.md`):
the gate chain (magic → type → dedup → strict in-order seq → folded checksum),
rollback-to-chunk-0 on out-of-order, per-type completion mask, and stream
completion when the mask equals the sender's declared total mask. The
wrap dance's exact pointer choreography is [S]-grade in the source, so
completion is modeled as block COVERAGE (behaviorally identical for any
sender ordering).

`conwrt-zycast::simulator` wraps the model in a real UDP socket: a
faithful fake Z-Loader. The e2e suite runs the REAL sender against it —
clean runs reconstruct byte-exact, a forced packet loss heals via loop
restart (the bench-proven reason loops exist, now pinned as a test), and
late joiners (bootloader entering its window mid-send) complete on the
next loop.

Sender-side gains from the RE: the magic gate now accepts the magics the
bootloader actually validates (HDR0/HDR4 — the legacy 83 80 00 00 constant
was from another ZyXEL family and would have refused real NR7101 images),
and `--expect-model <hex>` refuses BEFORE multicast any image whose RAS
model-ID field would be refused at flash-commit ("Wrong Model ID!!" —
the wrong-unit class). For NR7101: `--expect-model 7101`.

## A receiver that is a daemon, not the bootloader (NR7102, NR7103)

Everything above describes a bootloader-level receiver: it listens on every boot,
and an unbounded sender is a reflash loop. The NR7102 and the NR7103 run the
other kind: a daemon in the stock firmware, started late in boot, that listens
**once per boot** and then takes **one** transfer per power cycle. The profile's
`receiver` block carries what was measured of it.

- Start the sender **first**, then power the unit on. On the NR7102 the daemon
  arms when `/proc/uptime` passes 55 s and waits 3 s for a first packet.
- A bounded stream must still be running then. `conwrt zycast send` refuses a
  stream that ends before the window and names the loop count that covers it;
  the dry run prints the start rule and whether the loops reach the window.
- The receiver's check at completion is the one of its generation: both CRCs and
  the model id for the plain generation, the daemon's five gates for `HDR2`.
- It is an install path and not a rescue path: it needs a bootable stock system.
  `docs/zycast/nr7102-nr7103-brick-review.md` says what is left when a written
  image does not boot.
- The NR7102 profile carries a send hold that names the campaign stop-list:
  `send` and `validate` refuse until `--release-hold`.
