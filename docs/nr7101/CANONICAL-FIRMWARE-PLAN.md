# NR7101 canonical Tollgate firmware — evidence recovery and plan

Response to the 18-section spec. **This document is evidence first, plan second**,
because §3 asked for exactly that and two of the spec's premises turned out to be
wrong in our favour.

Date: 2026-12-10 · Author: Felix (manager CW) · Status: evidence recovered, plan proposed

---

## 1. The spec's own claims, checked

| Spec claim | Verdict | Evidence |
|---|---|---|
| `#1082` competing `cellgw` owns the route | **Correct, and sharper than stated** | A leftover `network.cellgw` (proto `dhcp`, device `wwand0`) installs the only IPv4 default via `192.168.225.1`. `network.wwan0.defaultroute=0`, so the wwand PDP context owns **no route at all**. A green `ping -I wwand0` would be evidence for the ECM/DHCP path, not for wwand holding a session. **N1's exit criterion was measuring the wrong path** |
| `#1073` wwand adoption open | Correct | open |
| `#1078` STA never associates | Correct, non-blocking | open, 97x auth timeout, AP channel utilisation 254/255 |
| `#641` remote SIM proven | Correct, and it contains the missing QMAP evidence | closed |
| wwand stable = 1.9.0-r1 | Correct | feed `index.json`, `stable/openwrt-25.12/mipsel_24kc`: `wwand 1.9.0-r1` |
| Build against 25.12.6 | Correct, latest | 25.12.3–.6 published; benchmark unit is on **25.12.4** |
| ddimension builds NR7101 images | **Correct, and better than assumed** | two legs (`master` on `openwrt main`, `stable` on `openwrt-25.12`), `nr7101-lte-power.patch`, `config.nr7101` |
| QMI/QMAP "reportedly demonstrated" | **Understated — it is documented with traffic** | see §2 |

---

## 2. The QMAP evidence the spec asked us to find (`#641`)

The spec says QMI/QMAP was "reportedly" demonstrated and asks us to locate the
results. They are in `#641` and they are better than a report — a working
configuration with real traffic:

| Item | Value |
|---|---|
| Driver | **vendor `qmi_wwan_q`** + hotplug rebind (stock `qmi_wwan` wins the bind race otherwise) |
| Datapath | vendor QMAP v5 → wwand `rmnet_nss` add-on → `wwand0` |
| PDP | `10.x.x.x/32`, default dev `wwand0` |
| Traffic | `ping -I wwand0 8.8.8.8` **0% loss** (58–66 ms), DNS + HTTP OK |
| Proven on | OpenWrt 25.12.6, both donor and borrower NR7101s |

### The configuration that works, verbatim from #641

```
config wwand_modem 'wwmodem_auto'
    option path '...'
    option mux 'raw_ip'          # on the MODEM section only

config interface 'wwan0'
    option proto 'wwand'
    option device 'wwand0'
    option modem 'wwmodem_auto'
    option pdp_type 'ipv4'
    option mux_id '1'
```

### Three traps this settles, each of which cost a session

1. **`mux` must stay UNSET on the interface** (auto → `rmnet_nss`). With the
   vendor QMAP parent, `raw_ip` there is a **silent blackhole**: link up, IP
   assigned, zero traffic.
2. **`datapath_rmnet_nss.uc` must live in `/usr/share/ucode/wwand/`** (main dir,
   *not* `plugins/`), and `option mux_id '1'` is mandatory.
3. **Delete** any legacy `config interface 'wan'` with `proto qmi` — `proto none`
   is not enough, because wwand's device-owner blocklist keys on the section.

That third point is the same class as `#1082`. Both are "a stale section still
owns the device".

### What this changes about §5

§5 says prefer upstream mainline `qmi_wwan` "if performance and stability are
comparable". **Current evidence says they are not comparable on this device** —
stock `qmi_wwan` loses the bind race and needs a rebind to work around, and the
proven QMAP v5 path used the vendor driver. So:

- Adopt **vendor `qmi_wwan_q` + `rmnet_nss`** as the canonical profile, because
  it is the config with traffic behind it.
- Treat "switch to mainline `qmi_wwan`" as a **separate experiment**, not a
  precondition. It stays on the list because fewer out-of-tree modules is
  genuinely better, but it must beat a measured baseline, not a guess.
- `config.nr7101` already ships `kmod-qmi_wwan_q` + `wwand-datapath-rmnet_nss`
  and notes the RG502Q-EA gets `use_rmnet_usb` — real QMAP children, no NSS
  offload. The upstream image is therefore already configured for the proven path.

---

## 3. The storage budget (§9) — measured, not assumed

This is the finding that most changes the plan, and it is good news.

### Flash layout, read from the unit

```
mtd0 Bootloader   0.5 MB      mtd5 Kernel2    30.7 MB (inactive slot)
mtd1 Config       0.5 MB      mtd6 wwan        1.0 MB
mtd2 Factory      0.25 MB     mtd7 data       16.0 MB
mtd3 Kernel      30.7 MB      mtd8 rom-d       1.0 MB
mtd4 ubi         26.7 MB      mtd9 reserve     0.5 MB
```

### Real published NR7101 images (ddimension release `2026.11.16`)

| Image | Size | vs Kernel mtd (30.7 MB) |
|---|---|---|
| `stable ... squashfs-sysupgrade.bin` | **11.60 MB** | 36% |
| `master ... squashfs-sysupgrade.bin` | 10.48 MB | 32% |

**Headroom before the image would exceed the Kernel partition: 20.6 MB.**

### The TollGate payload

| Item | Size |
|---|---|
| `tollgate-wrt` mipsel apk, default build | 8.80 MB compressed / ~20 MB uncompressed |
| `tollgate-wrt` mipsel apk, `upx-ultra-brute` | est. **~5.5 MB** (0.62 ratio measured on aarch64) |

### The conclusion §6 was betting on — and it holds

Installing into the **overlay** is what fails: ~20 MB uncompressed against
**7.2 MB free**. Baking into **SquashFS** is what makes it fit: the image has
**20.6 MB of headroom**, and a compressed TollGate payload plus wwand is a few
MB of that.

So the spec's hypothesis in §6 is correct, and the margin is better than the
16 MB-SPI-NOR case it was reasoned from. `ramips/mt7621` here is **26.7 MB ubi /
30.7 MB kernel**, not 16 MB.

> Caveat stated plainly: 11.60 MB is the image *today*. A buildroot image with
> TollGate adds compressed payload, and SquashFS compression is not linear
> against a binary already upx'd. The number to trust is a built image, which is
> why §16's automated size check is not optional.

---

## 4. What already exists — do not rebuild it

From `.github/ci/` in `ddimension/openwrt-repo`, all of this is done:

| Artifact | What it gives us |
|---|---|
| `config.nr7101` | `kmod-qmi_wwan_q` + `wwand-datapath-rmnet_nss` — the proven QMAP path |
| `config.wwand` | 62 packages incl. wwand, `kmod-rmnet`, `kmod-vrf`, strongswan, LuCI |
| `nr7101-lte-power.patch` | DTS: `lte_power` from `gpio-hog` to **exported `gpio-export`**, so wwand can power-**cycle** not just reset. Also patches `03_gpio_switches` |
| `fakeroot-2.1.3.patch` | 25.12's fakeroot 1.37.1.2 hangs `apk mkpkg` in their container — required for the stable leg |
| `build-device-images.yml` | two legs, `devices: zyxel_nr7101` |
| `packages` + feed publish | signed 25.12 `mipsel_24kc` repo |

**The plan is therefore: extend this build with the TollGate feed, not build a
distribution.** §7's guess was right.

### `tollgate-os` — reuse part of it, not the image builder

`OpenTollGate/tollgate-os` supports **4 GL.iNet devices only** (MT3000, MT6000,
AR300M16, AR300M-NOR) and builds via **ImageBuilder**. The NR7101 needs a DTS
change, which ImageBuilder cannot apply — hence ddimension's full buildroot legs.

But `tollgate-os/reference/build-package.yml` **already carries the mipsel
matrix entry**:

```
architecture: mipsel_24kc   goarch: mipsle   gomips: softfloat
sdk: ramips-mt7621   compression: upx-ultra-brute
```

Pinned to **24.10.1**. So the TollGate side knows how to build for our arch; it
does not know about 25.12. That is the real work in §8: re-pin that matrix entry
to 25.12 and publish the `upx-ultra-brute` artifact the current feed lacks.

---

## 5. Plan

Ordered so that free work unblocks paid work. Nothing below spends SIM data
until step 6.

### Stage A — free, no data needed

1. **Fix `#1082` at the provisioning source.** Remove `network.cellgw`; set
   `network.wwan0.defaultroute=1`. Add a gate that fails if **any** non-`wwand`
   proto holds the netdev. This must land before any measurement, because every
   benchmark taken with `cellgw` present measures the DHCP path.
2. **Publish the storage budget** (§3 above) into the repo as the baseline the
   CI size check will enforce.
3. **Add `tollgate-wrt` + deps to `config.nr7101`** and run a build. This answers
   the only open question in §3 with a real image size, and needs no device.
4. **Re-pin `tollgate-os`'s mipsel entry to 25.12** and publish
   `upx-ultra-brute` for `mipsel_24kc` — that also closes `FreedomTechFeed/packages#97`.

### Stage B — free, needs a funded SIM

5. **QMI/QMAP benchmark** per §5, now that `#1082` is fixed: vendor
   `qmi_wwan_q` + `rmnet_nss` against the ECM baseline, measuring throughput,
   CPU, latency, reconnect time, cold-boot reliability. Encode the winner as
   `docs/nr7101/CANONICAL-PROFILE.md`.
6. **First-boot provisioning** as a bounded state machine (§10), converging from
   ECM/QMI/unknown starting states.

### Stage C — the gate

7. **TollGate on the device**: service up, downstream client, Cashu test wallet,
   payment, entitlement, expiry, replay rejection (§12). This is the first thing
   that must not be claimed until observed.

### Explicitly not in scope

- **`#1078` STA** — independent, correctly declared non-blocking.
- **Remote SIM** — `#641` proves it works with this exact QMAP config; it stays
  compatible, it does not block the physical-SIM happy path.

---

## 6. What this document does NOT claim

- No image has been built with TollGate in it. §3's arithmetic says it fits; a
  build must confirm it.
- No QMAP benchmark has been run **against a funded SIM** on our unit. The
  evidence in §2 is from `#641` on two *other* NR7101s.
- The canonical profile is **proposed**, not adopted. It rests on `#641`'s
  traffic-proven config, which is the strongest evidence available, but our unit
  has never carried traffic over QMAP.
- `#1082` is diagnosed, not fixed.
