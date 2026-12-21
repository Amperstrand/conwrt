# Bootloader safety design — what we require, prefer, and bake in

Written 2026-12-21 after the LTE3316-M604 campaign: a valid-header flash
whose kernel hung, on a bootloader with **no recovery for that failure
mode** — no boot confirmation, no counter, no watchdog re-arm, no network
in the automatic path — left a fully-banked device recoverable only
through its unwired serial console (`docs/lessons/2026-12-21-lte3316-
serial-free.md`). This document is the forward-looking half: what safety
belongs in a bootloader, which of it we control, and what conwrt does
about each layer.

The layers, from the one we control least to the one we control most:

| Layer | What it is | Our lever |
|---|---|---|
| The vendor bootloader | Fixed silicon-era code on existing stock | Selection criteria (the matrix) + RE gates |
| The flashed bootloader | Units where we *choose* the bootloader (rescue flashes, pepe2k-class mods) | Require the safety features below |
| The image's userspace | Every OpenWrt image conwrt builds or bakes | Bake the boot-confirm + observability |
| The image's kernel | The first-boot risk surface | The non-hangable first image (playbook) |

## The failure-mode table

Every mechanism below earns its place by catching a failure mode we have
actually met (or that the industry has met on our behalf). A mechanism
that catches nothing we have ever hit is decoration; a gap in this table
against a failure mode we HAVE hit is a scheduled recurrence.

| # | Failure mode | Met where | The mechanism that catches it |
|---|---|---|---|
| 1 | Kernel hangs *after* a valid boot handoff | **LTE3316 (this campaign)** — the dual-image fallback never fired | Boot-success confirmation (A/B handshake) |
| 2 | Hung kernel, no watchdog | LTE3316 — frozen forever, not even a reboot loop | Watchdog re-arm before the jump |
| 3 | Failed boot loops N times, no flip | LTE3316 — no counter exists (decoded: the "3" was a menu argument) | Boot counter + alternate boot command |
| 4 | No remote door in the automatic path | LTE3316 — ARP silent, all network serial-gated | Network in the automatic boot (auto-listen) |
| 5 | Nothing observable without serial | LTE3316 — LEDs tell nothing about the kernel's fate | LED/serial observability contract |
| 6 | Validation-only fallback mistaken for a fallback | LTE3316 (process failure, L1) | This table + the runbook discipline |

## Layer 1 — the vendor bootloader: selection criteria

We cannot patch the stock bootloader of a unit already on the bench. What
we can do is grade *generations* before relying on them — the zycast
compatibility matrix now carries a **listen-arming column**, and this is
the general pattern: every bootloader family record should grade the
safety features the same way. The grades, from the 2026-12-21 decode
experience:

- **auto-listen** (the NR7101-class): the network runs in the automatic
  boot path. Serial-free recovery may exist. Verify with the ARP probe
  (10 minutes on a healthy unit) — *the proof is behavioral, not
  string-based*; the LTE3316 has every receiver string and still never
  runs it.
- **serial-menu-gated** (the mitrastar-bootbase-2019 class): the
  receiver, TFTP, and ARP exist only behind the serial menu. Plan serial
  from day one; wire it while the unit is healthy (the console is a door
  you test *before* you need it).
- **unknown**: treat as serial-gated until the ARP probe proves
  otherwise. The burden of proof is on the probe, never the strings.

**The conwrt rule this becomes:** a species record (`models/*.json`)
should carry the bootloader-family grade alongside `flash_methods`, and
the flash runbook's first gate is the probe result. A model graded
serial-gated must not appear in a serial-free campaign without an
explicit owner waiver.

## Layer 2 — the bootloader we choose: require the features

On units where the bootloader itself gets replaced (rescue reflashes,
community u-boot mods, our own builds on open platforms), require, in
order of value:

1. **Boot-success confirmation (the A/B handshake)** — the single
   highest-value mechanism. The bootloader boots the "trying" image with
   a marker set; a healthy userspace clears it early; a marker that
   survives N boots flips to the other image. This catches failure mode
   #1 — the exact class that bricked the LTE3316 — and it composes with
   the dual-slot layout the MitraStar bootbase already has (the
   imageSequence machinery is all there; what is missing is the
   confirmation write from userspace and the N-strikes counter).
   Cost: one flash-sector write per boot, one boot-script branch.
2. **Watchdog re-arm before the kernel jump** — turns "frozen forever"
   into "resets, at worst, every 30 s". Composes with #1: a hung kernel
   resets, the counter increments, the flip happens. Cost: one register
   write; the kernel side must pet it (Linux `mt7621-wdt` class drivers
   do; the DTS should enable them — see layer 3).
3. **Boot counter + altbootcmd** — the U-Boot `bootcount`/`bootlimit`/
   `altbootcmd` triple. Three env variables; catches #3 even without a
   full A/B handshake.
4. **Network in the automatic path** — the auto-listen receiver, or at
   minimum a DHCP/ARP responder during a 10-second window. This is the
   serial-free door; pepe2k's u-boot_mod (the GL-iNet AR300M recovery
   HTTP server is the deployed precedent on our own bench) shows the
   value: a hung or missing kernel is recoverable over the wire.
5. **A distinguishable failure LED** — the reset-hold's 3-blink confirm
   was the most useful observation channel this campaign had (it
   confirmed an MRD restore with no console attached). Bootloader LED
   codes for "image invalid", "fallback engaged", "recovery listening"
   cost almost nothing and give the no-serial operator a channel.

## Layer 3 — the image's userspace: bake the other half

The bootloader's half of the A/B handshake needs the userspace half, and
conwrt controls every image it builds. Bake into the profile overlay
(`scripts/profile/overlay.py` and the per-model initramfs overlays):

- **The boot-confirm write, as early as possible** — a one-shot
  init script (S01-class, before the network!) that writes the "boot OK"
  marker through whatever door the species defines (a GPIO blink for
  LED-coded species, an mtd/env write for handshake species). The write
  must happen *before* anything that can plausibly hang on a first boot
  (driver probing, switch config, DNS) — the whole point is that the
  marker distinguishes "userspace came up" from "kernel jumped".
- **The early heartbeat LED** — the LTE3316's kernel gave zero LED
  feedback; a two-line LED driver init in the first boot script makes
  "hung vs booting" visible from the bench. The LED map already lives in
  the model JSON; the overlay emits the script.
- **The watchdog pet** — enable the SoC watchdog driver in the DTS
  (already done where the driver exists) and start a petting daemon
  early; the bootloader's re-arm (layer 2) is worthless without it.
- **The bring-up network floor** — all-ports-LAN, a fixed IP, and
  dropbear/telnet enabled in the initramfs from the *first* image (the
  v2 image did this; it is now the playbook rule). A first boot that
  comes up reachable is a first boot that can be diagnosed.
- **The serial console args stay in every image** — `console=` on the
  board's UART, always, in bring-up builds. The console we didn't wire
  still would have told us everything the moment someone plugs into it;
  an image without console args would need a reflash to say anything.

## Layer 4 — the image's kernel: the first-boot risk surface

Already the playbook's rule (L1); restated here for completeness: the
first image flashed to any new species is an initramfs with every new
driver demoted to a module, no GPIO hogs, and no switch guesses — a
first-contact driver crash degrades to "boots with a dead node" instead
of "boots into nothing". The NAND-driver-as-module discipline of the
LTE3316 v2 image is the pattern; the v1 image (driver built-in at
`subsys_initcall`) is the counter-example that paid for it.

## What this means for the LTE3316 specifically

The unit's bootloader is Layer 1 (fixed, serial-gated, graded). When its
recovery lands via serial, the permanent image we install should carry
the Layer 3 set: the early LED heartbeat, the all-LAN bring-up network,
the console args — and, since this bootbase implements the A/B
machinery without the handshake, our own images' userspace cannot
manufacture the missing bootloader half. For THIS species the honest
statement is: the safety boundary is the serial console; the profile
should say so, and the flash runbook already does.

For the NEXT species: the matrix grade decides the campaign shape
before the first flash — that is the whole point of grading.
