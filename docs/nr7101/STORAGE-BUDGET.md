# NR7101 storage budget — measured, not assumed

Every number here was read from the bench unit on 2026-12-10, or from a
published artifact whose size was fetched. Nothing is estimated except where
explicitly marked *estimate*.

Re-run any of it with `make nr7101-storage-report HOST=<unit-ip>`.

## Flash layout (the thing everyone gets wrong)

```
mtd0  Bootloader     0.5 MB
mtd1  Config         0.5 MB
mtd2  Factory        0.2 MB     <- calibration; never write
mtd3  Kernel        30.8 MB     <- slot A
mtd4  ubi           26.8 MB physical, 23.0 MB usable
mtd5  Kernel2       30.8 MB     <- slot B
mtd6  wwan           1.0 MB
```

This unit is **dual-firmware**: `Kernel` and `Kernel2` are two 30.8 MB slots.
That is the recovery rung — a bad image in one slot is recoverable from the
other, so a failed sysupgrade is not automatically a brick.

`ubi` (mtd4) is the partition that matters. Its usable size is 23.0 MB, not the
26.8 MB physical figure, because UBI reserves eraseblocks for bad-block
management (124 KB each).

## Where the firmware actually lives

```
rootfs       (squashfs)   36 EB =  4.36 MB    <- the firmware image
rootfs_data  (overlay)   154 EB = 18.65 MB    <- writable space
```

**The 15.3 MB figure quoted throughout earlier work was `df /overlay` — the
writable volume, not the device.** It is a true measurement of the wrong thing.
Firmware image size is bounded by the UBI partition (23.0 MB), not by the
overlay.

## Why the overlay install failed (and why squashfs fixes it)

`tollgate-wrt` installs a 20.03 MiB payload uncompressed:

```
tollgate-wrt   usr/bin/tollgate-wrt   12,361,280 B
               usr/bin/tollgate        7,373,632 B
```

apk must materialise both into `rootfs_data`. With 7.5 MB free:

```
ERROR: tollgate-wrt-0.6.0-r1: failed to extract usr/bin/tollgate-wrt:
       No space left on device
```

The `.apk` is **8,804,208 B (8.40 MB) compressed**. Baked into squashfs, the
device stores the compressed form and decompresses transparently. That is the
entire difference: 8.4 MB of image versus 20 MB of writable space.

## No repartition is needed — this was wrong twice

I first assumed the UBI volumes were fixed at image-build time and a device-tree
change would be required. That is not how OpenWrt sizes the overlay:

```
/lib/upgrade/nand.sh:258
    ubimkvol /dev/$root_ubidev -N rootfs_data -m        # -m = maximum available
```

and the bootloader imposes no cap:

```
fw_printenv -n rootfs_data_max
  ## Error: "rootfs_data_max" not defined
```

So `rootfs_data` fills whatever the squashfs leaves. A larger firmware image
automatically yields a smaller overlay:

| squashfs | overlay (auto) | verifies |
|---|---|---|
| 4.36 MB (today) | 18.65 MB | measured |
| ~8 MB (stock + wwand) | ~15 MB | *estimate* |
| ~14 MB (+ TollGate) | ~9 MB | *estimate* |

**Consequence: ImageBuilder is sufficient for the TollGate image.** No DTS
patch, no full buildroot — for storage reasons. The `nr7101-lte-power.patch`
DTS change is still wanted, but for a different reason (see below), and that
one does need a full tree.

## Component costs

The build configuration these numbers imply is
`packaging/nr7101/config.tollgate` (designed to be concatenated onto
ddimension's `config.nr7101`, not to replace it).

| Component | Size | Source |
|---|---|---|
| `tollgate-wrt` apk | 8,804,208 B (8.40 MB) | fetched, `v0.6.0` feed release |
| `tollgate-wrt` installed | 20.03 MiB | repo README, measured by them |
| `wwand` 1.9.0-r1 | 306,197 B (0.29 MB) | installed on unit |
| `wwand-qmi` 1.9.0-r1 | 42,117 B | installed on unit |
| `wwand-ncm` 1.9.0-r1 | 21,606 B | installed on unit |
| `nodogsplash` 5.0.2-r2 | 42,245 B | feed |
| stock OpenWrt squashfs | 4.36 MB | measured `/rom` |

## The lte-power patch: why it exists, and it is not about storage

`nr7101-lte-power.patch` moves GPIO 18 from a boot-time `gpio-hog`
(`output-high`) into a `gpio-export` named `lte_power`, so wwand can drive it.

Without it, software has **no way to power-cycle the modem** — only the
`lte-pwrkey` reset, which does not remove power. This matters because:

- The `SW 6985` class of failure (orphaned logical APDU channel) needs a real
  power-cycle to clear; a reset alone may not.
- A wedged modem that ignores reset requires power removal.

It is a device-tree change, so it needs a full buildroot — not for space, but
because the DTS is compiled into the kernel/DTB. **The two concerns are
independent**, and conflating them is what made the earlier plan look like it
required a full rebuild for a storage reason.

## Writable overlay after install — the remaining risk

With ~14 MB squashfs, the overlay lands around 9 MB. Against that:

- wallet state (`/etc/tollgate/wallet.db`) — bbolt, grows with proofs
- device identity and configuration
- operational logs and counters

9 MB is comfortable for configuration, but **wallet growth over time is not
bounded by this measurement**. §9 of the spec asks for persistent-state growth;
that number requires a funded wallet in use, which is blocked on the data plan.
Recorded as an open item rather than assumed fine.

## Verification gates

The build must refuse to publish an image that breaks either invariant:

1. **Image fits:** squashfs size < 23.0 MB usable UBI, with ≥2 MB margin.
2. **Overlay survives:** (23.0 MB − squashfs) ≥ 6 MB, so first boot has room to
   initialise wallet, config and identity without hitting ENOSPC.

Both are checked by `make nr7101-image-size-check`, which fails the build rather
than warning — a silent size regression makes the firmware unusable in a way
that only shows up after flashing.
