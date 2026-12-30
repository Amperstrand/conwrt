# Gotchas — Hard-Won Knowledge

Lessons learned from real device interactions. Read before touching a router.

## OpenWrt BusyBox Limitations

### No chpasswd
BusyBox on OpenWrt does not include `chpasswd`. Any uci-defaults script using `echo 'root:pw' | chpasswd` will fail silently.

**Fix:** `printf '%s\n%s\n' 'pw' 'pw' | passwd root`

### No sftp-server
OpenWrt's dropbear doesn't include sftp-server. Modern OpenSSH SCP defaults to SFTP, which fails with `ash: /usr/libexec/sftp-server: not found`.

**Fix:** Always use `scp -O` (legacy SCP protocol) when copying to OpenWrt.

## uci-defaults Script Rules

### No set -eu
Using `set -eu` in uci-defaults scripts is dangerous. If any command fails (like chpasswd above), the entire script aborts. Later commands like firewall rules never execute, potentially leaving the router unreachable.

**Fix:** Let each command run independently. Handle failures explicitly where needed. The `exit 0` at the end must always be reached so OpenWrt deletes the script.

### Script self-deletion
OpenWrt deletes uci-defaults scripts only on successful `exit 0`. If a script fails partway, it remains in `/etc/uci-defaults/` and runs again on next boot. Check with `ls /etc/uci-defaults/` after first boot.

### Recovery-flash keeps the old overlay (#229)
Vendor-recovery flashes write kernel+squashfs but not rootfs_data. The surviving overlay carries whiteouts for the previous install's consumed `/etc/uci-defaults/*` — and ASU bakes every build's defaults into the same filename — so the new image's script is born invisible and never runs. Stale overlay files (e.g. an old `/etc/dropbear/authorized_keys`) also shadow anything baked into the new squashfs. Symptom: unit boots, answers ARP/ICMP, then SSH refuses the correct baked key.

**Fix (code):** lockout-critical uci-defaults must exit non-zero on failure (the script is retained and retried next boot) and must verify their effect before disabling password auth — see `_ssh_key_firstboot` in `scripts/profile/builder.py` and the mount-namespace sandbox test in `tests/test_builder_helpers.py`.
**Fix (ops):** after a recovery flash, `ls /etc/uci-defaults/` is the first thing to check (serial/failsafe); a wiped overlay (`firstboot`) is the only sure cure for stale-overlay shadows.

### A keep-config sysupgrade keeps the conffiles, not the packages
`sysupgrade` with the config kept restores what is on the keep list (`/etc/config`, keys, the password) and nothing else of the overlay: on that image layout (a jffs2 overlay) the overlay is rebuilt from the kept-file set, every package installed on top of the old image is gone, and the image's own defaults return. A keep-config release upgrade is therefore not "the unit, plus a new release" — a package a recipe installed has to be installed again. Measured 2026-12-25 on a WS-AP3915i going 25.12.6 → 25.12.7 (`docs/ucode/BENCH-BASELINE-2026-12-25.md`, "The upgrade itself").

## ASU (Attended Sysupgrade) API

### User-Agent blocking
The ASU server at sysupgrade.openwrt.org returns HTTP 403 for Python's default `Python-urllib/3.x` User-Agent.

**Fix:** Set `User-Agent: your-tool/1.0` on all requests.

### Image availability
Built images are stored temporarily on the ASU server. Download immediately — don't rely on them being available later.

## SCP/SSH with OpenWrt

### sysupgrade kills SSH
`sysupgrade -n` reboots the router, killing the SSH connection mid-command. This is normal. Exit code 246 means "connection dropped by remote" — expected behavior, not an error.

### Password-less root
Vanilla OpenWrt has no root password by default. SSH as root with no password works on LAN. This changes if you set a password or configure dropbear differently.

## U-Boot Recovery

### D-Link COVR-X1860: LAN port works for recovery
Recovery mode works on both WAN and LAN ports (validated 2026-05-12). The recovery HTTP server at 192.168.0.1 is accessible regardless of which ethernet port the cable is plugged into.

### D-Link COVR-X1860: Skip power cycle if already in recovery
If the device is already in recovery mode (recovery HTTP live), conwrt detects this and skips the power-off/reset-button sequence, going straight to firmware upload.

### GL.iNet LED patterns differ by model
- AR-150/AR300M: red LED blinks, release on 6th blink, green LED = ready
- MT3000: blue LED flashes 6x, then solid white = ready

### U-Boot upload field names
The HTTP form field for firmware upload is "firmware" (validated on MT3000 and AR300M). Some older documentation mentions "gl_firmware" but this is from an older U-Boot version for AR750S only.

### Browser requirements
Use Chrome or Edge for U-Boot web UI. Firefox has known issues that may brick the device during upload.

## Device Identity

### board.json is firmware identity, NOT hardware identity

`/etc/board.json` reflects what firmware was *flashed onto the device*, not what the device physically is. If someone previously force-flashed the wrong firmware (e.g., x1860 image on ex5700 hardware), board.json will lie.

**The sysupgrade hardware validation check is the authoritative source of truth.** It reads from firmware metadata that is set at build time and verified against the actual device. When sysupgrade says "Device X not supported by this image, supported devices: Y", it means the hardware is X and the image is for Y.

**Incident (2026-05-18):** A Zyxel EX5700 had been previously flashed with D-Link COVR-X1860 firmware. `board.json` reported `dlink,covr-x1860-a1`. conwrt auto-detected it as x1860 and sysupgraded successfully (first flash). On the second manual sysupgrade attempt, sysupgrade's hardware check correctly identified `zyxel,ex5700-telenor` and rejected the x1860 image. The operator used `sysupgrade -F` to force-flash anyway, writing x1860 firmware to ex5700 hardware — bricking the device.

**Lesson:** Never override sysupgrade's device validation. If the device identity doesn't match the image, STOP and investigate. The check exists to prevent exactly this class of failure.

### How to verify real hardware identity

1. `sysupgrade -n /tmp/firmware.bin` without `-F` — the error message tells you the real device
2. `cat /tmp/sysinfo/board_name` — another source of device identity from the running firmware
3. Physical inspection — labels, MAC OUI, case markings
4. Match MAC OUI prefixes against `models/*.json` — each model has `mac_oui_prefixes` defined

## Security

### SSH key mismatch: ASU bake vs. SSH/SCP connection
When config.toml has multiple SSH keys, ASU bakes the **first** key into the firmware's authorized_keys. But `_detect_ssh_key_path()` may resolve to a different private key for SCP/SSH connections. If the keys don't match, the device rejects the connection after flashing.

**Fix:** Ensure the first key in `config.toml` `keys` array has a corresponding private key on the host machine. The private key is resolved from the public key path (strip `.pub`) or auto-detected from `~/.ssh/`.

### Don't accidentally modify the upstream router
When your development machine has SSH access to both the test router AND the upstream/main router, verify the IP address before running ANY command. Commands like `passwd` run without confirmation.

## Initramfs sysupgrade is broken (octeon, possibly others)

### sysupgrade requires ubus, which is non-functional in initramfs

On octeon (Cavium Octeon III) targets, `sysupgrade` calls `ubus call system sysupgrade` as its ONLY upgrade mechanism. In the initramfs environment, ubus/procd infrastructure is not fully functional. The call fails with "Command failed: ubus call system sysupgrade ... (Connection failed)" and sysupgrade has NO fallback path.

**Worse:** sysupgrade may partially write the kernel to the boot partition before the ubus call fails, leaving the device in a broken state (kernel without matching rootfs = kernel panic).

**Incident (2026-05-19, ER-6P):** Ran `sysupgrade -n /tmp/sysupgrade.tar` from initramfs. Got "Connection failed" error. Device became unresponsive — OpenWrt squashfs kernel on mmcblk0p1 but no rootfs on mmcblk0p2. Required full TFTP recovery with signed EdgeOS image.

**Fix:** Use manual dd from initramfs instead. Extract kernel and rootfs from the sysupgrade tar and write them directly:
```bash
tar xf /tmp/sysupgrade.tar sysupgrade-DEVICE/kernel -O > /boot/vmlinux.64
tar xf /tmp/sysupgrade.tar sysupgrade-DEVICE/root -O | dd of=/dev/mmcblk0p2 bs=4096
```
This executes the exact same operations as OpenWrt's `platform_do_flash()` without the broken ubus layer.

**Future upgrades (OpenWrt -> OpenWrt):** sysupgrade WILL work because the device is then running from squashfs with full procd/ubus.

### OpenWrt issues referencing this bug
- #9492: ubusd non-functional in initramfs
- #14190: identical "Connection failed" on rockchip from initramfs

## Port mapping differs between stock and OpenWrt

### ER-6P: Physical eth0 is WAN in OpenWrt

The EdgeRouter 6P maps ports differently in OpenWrt vs EdgeOS:
- Physical eth0 → lan0 (WAN in default config, firewall blocks SSH)
- Physical eth1-eth4 → lan1-lan4 (LAN, DHCP server active)
- SFP (eth5) → lan5 (LAN)

**Incident (2026-05-19):** After initramfs booted, device appeared "dead" because cable was on physical eth0. IPv6 link-local confirmed device was alive and DHCP discover packets showed MAC on WAN, but all TCP ports (22/23/80) were filtered by firewall.

**Fix:** Always move cable from physical eth0 to physical eth1+ after initramfs boots. If device seems unresponsive after a flash, try a different physical port before assuming brick.

**General lesson:** Always verify the OpenWrt port mapping for your specific device BEFORE flashing. Many devices remap WAN/LAN differently from stock firmware.

## TFTP recovery requires signed images

### EdgeRouter bootloader rejects unsigned files

The EdgeRouter 6P bootloader (v003+) has a button-activated TFTP recovery mode, but it ONLY accepts cryptographically signed `.img.signed` files. Unsigned kernels, OpenWrt images, and even genuine EdgeOS kernels are all rejected with "Firmware check failed".

**Incident (2026-05-19):** Tried to TFTP an OpenWrt initramfs kernel (28MB) and a backed-up EdgeOS kernel (6.7MB). Both rejected. Had to research and download the 112MB signed recovery image from dl.ubnt.com.

**Fix:** Always download the vendor's signed recovery image BEFORE starting any flash operation. For EdgeRouter, these are at `dl.ubnt.com/firmwares/edgemax/`. No authentication required.

**General lesson:** Some bootloaders validate firmware signatures during recovery. Test your recovery path (have the right image, know the procedure) BEFORE you start flashing. A recovery image that you haven't verified is not a recovery path.

## SCP to OpenWrt requires -O flag

### Dropbear lacks sftp-server

OpenWrt's Dropbear SSH server doesn't include sftp-server. Modern OpenSSH SCP defaults to SFTP protocol, which fails with `ash: /usr/libexec/sftp-server: not found`.

**Fix:** Always use `scp -O` (legacy SCP protocol) when copying files to OpenWrt targets. This applies to both initramfs and permanent OpenWrt installations.

## EdgeOS SSH requires sudo for mount operations

The EdgeOS SSH session (ubnt user) requires `sudo` for mounting partitions and writing to the boot partition. All mount/cp commands in the kernel swap procedure need `sudo` prefix or be run via `sudo bash`.

## md5sum sidecar format matters for U-Boot

U-Boot reads `vmlinux.64.md5` which should contain ONLY the hex MD5 hash followed by a newline (~33 bytes total). The correct format is produced by: `md5sum file | cut -d ' ' -f1 > file.md5`

Do NOT use `md5 -r` (macOS) which produces a different format. Do NOT include the filename after the hash.

## Research before flashing unfamiliar targets

### The 20-minute research rule

**Incident (2026-05-19):** First attempt used sysupgrade from initramfs, which failed and required a full TFTP recovery (30+ minutes of work). 20 minutes of source code research would have revealed that ubus is broken in initramfs and manual dd is the correct approach.

**Lesson:** When flashing an unfamiliar target or using a method you haven't validated, spend the extra time researching the specific flash path through source code, issue trackers, and community reports. The cost of a failed flash (recovery time) almost always exceeds the cost of research time.

### What to research specifically
1. How does `sysupgrade` work on this target? (Read `target/linux/$ARCH/base-files/lib/upgrade/platform.sh`)
2. Does the method work from initramfs? (Check for ubus/procd dependencies)
3. What does the recovery path look like? (Signed images? Serial only?)
4. Are there device-specific gotchas in OpenWrt issue tracker?
5. What is the exact partition layout? (Boot partition format, rootfs location)

## OpenWrt Dropbear SSH Quirks

### authorized_keys location

OpenWrt's Dropbear reads `authorized_keys` from **`/etc/dropbear/authorized_keys`**, NOT `~/.ssh/authorized_keys`. The Dropbear init script (`/etc/init.d/dropbear`) explicitly references this path via `file_verify /etc/dropbear/authorized_keys`.

**Incident (2026-05-23):** Pushed SSH public key to `~/.ssh/authorized_keys` on an AP3915i. Key auth failed. Discovered the correct path by grepping the init script. Key worked immediately after copying to `/etc/dropbear/authorized_keys`.

**Note:** conwrt already handles this correctly — its SSH key management code writes to `/etc/dropbear/authorized_keys`. The gotcha is when doing manual post-flash setup outside of conwrt.

### Dropbear private key format incompatible with openssh-client

Keys generated by `dropbearkey` are in Dropbear's own format, which openssh-client cannot read. Attempting to use a Dropbear-format key with openssh SSH produces: `Load key: error in libcrypto: unsupported`.

**Fix:** Use `dbclient` (Dropbear's native SSH client) for key-based auth from OpenWrt-to-OpenWrt, or use password auth via `sshpass`. To convert: `dropbearconvert dropbear openssh ~/.ssh/id_ed25519 ~/.ssh/id_ed25519.openssh` (if `dropbearconvert` is available).

### DROPBEAR_PASSWORD for non-interactive auth

Dropbear's `dbclient` accepts passwords via the `DROPBEAR_PASSWORD` environment variable for non-interactive auth. This works when `sshpass` is unavailable on the OpenWrt host.

```bash
DROPBEAR_PASSWORD='thepassword' dbclient -y root@target 'command'
```

### SSH algorithm negotiation failures

Modern openssh-client (9.x+) may fail to connect to older Dropbear servers due to disabled legacy algorithms. Symptoms: "no matching host key type found. Their offer: ssh-rsa,ssh-dss" or "no matching algo kex".

**Fix:** Add explicit algorithm flags:
```bash
ssh -o HostKeyAlgorithms=+ssh-rsa,ssh-ed25519 \
    -o KexAlgorithms=+curve25519-sha256,diffie-hellman-group14-sha256 \
    -o Ciphers=+aes128-ctr,aes256-ctr \
    -o PubkeyAcceptedAlgorithms=+ssh-rsa,ssh-ed25519 \
    root@target
```

## Extreme AP3915i Boot Commands

### boot_openwrt vs boot_flash — CRITICAL

These are fundamentally different commands. Using the wrong one bricks the device:

| Variable | Value | What It Does |
|----------|-------|-------------|
| `boot_openwrt` | `sf probe; sf read 0x88000000 0x280000 0xc00000; bootm 0x88000000` | Direct SPI-NOR read of OpenWrt FIT image. **CORRECT** for OpenWrt. |
| `boot_flash` | `source boot_kernel` | Runs stock Extreme boot script with watchdog + dual-image failover. **INCOMPATIBLE** with OpenWrt FIT. |

**Incident (2026-05-22):** Wrote `bootcmd=run boot_flash` instead of `bootcmd=run boot_openwrt` to both CFG blocks. AP entered boot loop (stock boot_kernel script tried nboot, set watchdog, failed on FIT image). Required switch-initiated TFTP recovery and raw MTD rewrite.

**Correct final bootcmd:** `run boot_openwrt; run boot_net` (semicolon provides TFTP fallback — if bootm succeeds it never returns, if it fails, boot_net catches via TFTP).

**Source:** David Bauer's original commit e16a0e7 in openwrt/openwrt.

### Never change bootcmd away from a working state

If `bootcmd=run boot_net` (TFTP boot) is working, do NOT change it until flash boot is verified. Keep the TFTP fallback: `bootcmd=run boot_openwrt; run boot_net`.

### Write CFG1 only, never both blocks simultaneously

U-Boot tries CFG1 first; if CRC is invalid, it falls back to CFG2. Writing the same wrong value to both eliminates the fallback. Always write CFG1 first, verify boot, then mirror to CFG2.

### Set SSH keys BEFORE setting a password

Vanilla OpenWrt allows root SSH login without a password. Once you set a password, passwordless SSH stops working. If you're setting up access through a jump host (switch → AP), push SSH keys to `/etc/dropbear/authorized_keys` FIRST, then set the password.

### ubi.mtd=0 in bootargs causes kernel failure

Stock Extreme firmware CFG blocks may contain `ubi.mtd=0` or `static_bootargs` with `ubi.mtd=0`. This causes the OpenWrt kernel to attempt UBI attach on the CFG1 partition, which fails. Remove `ubi.mtd=0` from bootargs when writing CFG blocks for OpenWrt.

## U-Boot Config Block Format (Extreme AP391x)

### CFG block CRC32 covers bytes[5:], not bytes[4:]

The config block format is:
```
Bytes 0-3:  Little-endian CRC32 of bytes [5:end]
Byte 4:     Block flag (0x01 = active/primary, 0x00 = backup)
Bytes 5+:   Null-separated KEY=VALUE pairs, padded with 0xFF to 65536 bytes
```

**Common mistake:** Computing CRC over `block[4:]` instead of `block[5:]`. The 1-byte flag at offset 4 is NOT included in the CRC. Three failed attempts before getting this right.

**Verification:** `zlib.crc32(block[5:]) & 0xFFFFFFFF` should match `struct.unpack('<I', block[:4])[0]`.

### flashcp, not dd, for NOR flash writes

`dd` does not erase NOR flash sectors before writing. Use `flashcp` (available on stock Extreme firmware and OpenWrt) which handles erase+write correctly:

```bash
flashcp /tmp/cfg1.bin /dev/mtd0
```

### kmod-mtd-rw bypasses DTS read-only protection

OpenWrt's device tree marks some partitions (CFG, bootloader, calibration) as read-only. The `kmod-mtd-rw` kernel module removes the `MTD_WRITEABLE` flag from all MTD partitions: `insmod mtd-rw.ko i_want_a_brick=1`.

**How it's built:** Out-of-tree kernel module in the `packages` feed at `kernel/mtd-rw/`. Source is a single C file (`mtd-rw.c`, ~100 lines) from [github.com/jclehner/mtd-rw](https://github.com/jclehner/mtd-rw). OpenWrt's build system cross-compiles it against each target's kernel headers. It's excluded only for targets without MTD support (x86, bcm27xx, octeontx). For ipq40xx, realtek, mediatek, etc. it's always available.

**Verifying availability for a target:** Check the OpenWrt downloads server for the target's kmods directory, or just try `opkg install kmod-mtd-rw` — if the target has MTD support, it's there.

```bash
opkg update && opkg install kmod-mtd-rw
insmod mtd-rw i_want_a_brick=1
```

**Key behaviors:**
- The `i_want_a_brick=1` parameter is **required** — the module refuses to load without it (safety measure).
- Reverts on reboot (module is not loaded again unless re-installed or added to `/etc/modules.d/`).
- Must be loaded BEFORE any MTD writes to read-only partitions.
- In OpenWrt 24.10.x, kernel modules are in a separate kmods feed. On official images, the kmods feed is auto-configured in `/etc/opkg/distfeeds.conf`.

**Common misconception:** "kmod-mtd-rw was removed in OpenWrt 24.10.x." This is false — it was never in the main OpenWrt tree. It's always been in the `packages` feed (`openwrt/packages/kernel/mtd-rw/`). As long as the target has MTD support and the kmods feed is configured, it installs fine. Verified on ipq40xx (kernel 6.6.93) and realtek (kernel 6.6.x).

## Switch-Initiated Flashing (Router-to-Router)

### PoE power control as safety mechanism

OpenWrt-managed PoE switches (like GS1900-8HP) can power-cycle target devices via software:

```bash
ubus call poe set_port_config '{"port":"lan5","enable":false}'  # Kill power
ubus call poe set_port_config '{"port":"lan5","enable":true}'   # Restore power
```

This is the primary safety mechanism for switch-initiated flashing — instant power cut if anything goes wrong.

### PoE re-enable may require switch reboot

Disabling and re-enabling PoE via software sometimes fails (port stays "unknown"). A full switch reboot always recovers PoE functionality.

### Secondary IP for cross-subnet access

When the target device is on a different subnet (e.g., AP at 192.168.1.1, switch at (switch management IP)), add a secondary IP to the switch:

```bash
ip addr add 192.168.1.2/24 dev switch.1
```

Remove after flash is complete. Consider changing the target's IP to the switch's subnet instead (avoids the secondary IP entirely).

### dnsmasq as TFTP server on OpenWrt

OpenWrt's dnsmasq can serve TFTP without additional packages:

```bash
dnsmasq --port=0 --no-daemon --tftp-root=/tmp/tftpboot --user=root --listen-address=192.168.1.2 &
```

The `--port=0` disables DNS. Bind to specific interface/IP to avoid interfering with existing DHCP.

## UBIFS Overlay Persistence

### File writes lost on `network restart` or unclean power loss

OpenWrt devices with UBIFS overlays (NAND flash, common on ipq40xx, mediatek, etc.) have a write-back cache that is NOT flushed by `sync` alone. `uci commit` persists because it does an explicit `fsync()`, but regular file writes (`echo >`, `cp`, `passwd`) sit in UBIFS buffers and are lost if the device restarts without a clean shutdown.

**What persists:**
- `uci commit` — always persists (explicit fsync)
- Regular file writes — only persist after `sync; sync; reboot` (clean shutdown flushes UBIFS)

**What does NOT persist:**
- File writes after `network restart` — UBIFS buffers not flushed
- File writes after unclean power loss (unplugging) — no shutdown, no flush

**Incident (2026-05-28, ASUS Lyra MAP-AC2200):** Configured lyra2 with SSH key, password, hostname. Used `network restart` to change IP. SSH key and password were lost (UBIFS write-back not committed). UCI changes (IP, hostname) survived because `uci commit` does its own fsync. Device became unreachable — key auth failed and password was gone.

**Safe pattern:**
1. Write all files (authorized_keys, passwd)
2. `sync; sync`
3. `reboot` (clean shutdown — NOT `network restart`)
4. Wait for device to come back
5. Verify persistence (check authorized_keys exists, key auth works)
6. **Only then** disable password auth

**NEVER:**
- Use `network restart` to apply file-level changes on UBIFS overlays
- Disable password auth before verifying SSH key survives reboot
- Unplug a device after writing config without `sync; sync` first

**Detection:** Check `mount | grep ubifs` — if the overlay is UBIFS, this gotcha applies. JFFS2 overlays may behave differently but the safe pattern (sync + reboot) works for both.

## Backup before flashing

### Shell variable expansion in uci commands (CRITICAL)

**Incident (2026-05-29, ASUS Lyra MAP-AC2200):** `builder.py` generated shell scripts with single quotes around uci values containing shell variables:

```bash
uci set network.lan.ipaddr='10.231.9.$_host'   # BUG: $_host never expands
uci set system.@system[0].hostname='lyra_$_suffix'  # BUG: $_suffix never expands
```

Single quotes prevent ALL variable expansion in shell. The device literally stored `10.231.9.$_host` as its IP address and `lyra_$_suffix` as its hostname. After reboot, netifd couldn't parse the invalid IP → device became unreachable on all protocols (IPv4, IPv6, ARP).

**Recovery**: Physical failsafe mode (hold reset during power cycle → boots at 192.168.1.1 ignoring overlay) → `firstboot -y && reboot` → re-run `conwrt configure`.

**Fix**: Always use double quotes when shell variables must expand:
```bash
uci set network.lan.ipaddr="10.231.9.$_host"   # Correct: $_host expands
uci set system.@system[0].hostname="lyra_$_suffix"  # Correct: $_suffix expands
```

**Lesson**: Any shell script that constructs uci values from variables MUST use double quotes. Single quotes are only safe for literal strings with no variable interpolation. This applies to both post-flash SSH scripts and ASU first-boot scripts.

### Python and shell must use the same hash algorithm

**Incident (2026-05-29):** `mac_hash.py` used `sha256` to derive the MAC-hash host byte, but the on-device shell script used `md5sum` (because sha256sum isn't guaranteed on all BusyBox builds). Python predicted IP `10.231.9.199`, device actually computed `10.231.9.48`.

**Fix**: Both must use the same algorithm. Since BusyBox always has `md5sum` but may not have `sha256sum`, Python should use md5:
```python
# Python (matches BusyBox md5sum)
h = hashlib.md5(mac_clean.encode()).hexdigest()
val = int(h[:8], 16)
```

**Lesson**: Any hash/digest computed on-device MUST match what Python computes off-device. Prefer md5 for BusyBox compatibility — it's not a security context.

### Use eth0 MAC, not br-lan MAC, for stable device identity

**Incident (2026-05-29):** MAC-hash IP and hostname scripts read from `/sys/class/net/br-lan/address`. After `firstboot`, br-lan gets a **random MAC** (different each time). The MAC-hash IP would change after every factory reset.

**Fix**: Read from `eth0` instead — this always has the **factory MAC** from the hardware (stable across reboots and resets):
```bash
_mac=$(cat /sys/class/net/eth0/address 2>/dev/null)
```

**Lesson**: For any identifier derived from MAC (hostname, IP, inventory), use the factory/base MAC (eth0), never the bridge MAC (br-lan). br-lan MAC is randomized after `firstboot`.

### echo adds newline — tail -c6 includes it

**Incident (2026-05-29):** Hostname suffix script:
```bash
_suffix=$(echo "$_mac" | tr -d ':' | tail -c6)
```

`echo` appends a newline. `tail -c6` includes that newline as one of the 6 characters, producing only 5 hex digits visible in the hostname (`lyra_2f319` instead of `lyra_12f319`).

**Fix**: Strip newlines in the `tr` command:
```bash
_suffix=$(echo "$_mac" | tr -d ':\n' | tail -c6)
```

**Lesson**: When piping through `tail -cN`, account for trailing newlines from `echo`. Use `tr -d ':\n'` or `printf '%s'` instead of `echo`.

### Test shell commands manually before automating

This incident could have been avoided by following the new AGENTS.md "Test Before You Commit" rule. The exact sequence that would have caught all four bugs:

1. SSH to device, run the MAC-hash IP script manually → verify `uci get network.lan.ipaddr` returns a valid IP (not `$_host` literal)
2. Run the hostname script manually → verify `uci get system.@system[0].hostname` returns `lyra_12f319` (not `$_suffix`)
3. Verify the IP matches what Python predicts → would have caught sha256 vs md5 mismatch
4. Reboot, verify persistence, verify reachable on the new IP

Step 1 alone would have caught the single-quote bug before it was committed to the overlay.

## Backup before flashing

### Newly flashed devices hijack DHCP (rogue DHCP)

Freshly flashed OpenWrt devices boot with DHCP server enabled on br-lan by default. If conwrt is running on an OpenWrt **switch or router** with other devices on the same network, the freshly flashed device competes for DHCP clients — potentially hijacking the default gateway.

**When this happens:** Switch-to-device flashing (e.g. GS1900-8HP → AP3915i via PoE). The switch and other devices share br-lan. The newly booted device's dnsmasq answers DHCP requests faster than the real DHCP server.

**When this does NOT happen:** Direct macOS → device flashing (USB ethernet or direct connect). The Mac is the only device on the link — there's no other DHCP client to hijack.

**Incident (2026-05-23):** Flashed an AP3915i via GS1900-8HP switch. After boot, the AP's DHCP server handed the Mac a lease with itself as gateway, breaking internet access. The Mac's real gateway was replaced by the AP (192.168.1.1).

**Prevention approaches (in order of effectiveness):**

1. **VLAN port isolation** (best): Isolate the target port into a separate VLAN before powering on the device. DHCP offers cannot escape the isolated VLAN. See `port_isolation` in `models/zyxel-gs1900-8hp-a1.json`.

2. **Sysupgrade overlay** (good): Inject a sysupgrade `-f` overlay that sets `dhcp.lan.ignore=1` before first boot. Works for sysupgrade and tftp+initramfs paths. See `scripts/profile/overlay.py`. Only active when conwrt runs on an OpenWrt device.

3. **Post-flash SSH disable** (too late): SSH in and `uci set dhcp.lan.ignore=1`. Race window between boot and SSH — other devices may already have rogue leases.

**Fix when hit:** Release and renew DHCP on affected machines. On macOS: `sudo ipconfig set en0 DHCP`.

### Always pull a full backup before writing anything

**Incident (2026-05-19):** Pulled EdgeOS backup (squashfs.img, kernel, config overlay) BEFORE the kernel swap. This proved critical during recovery — we knew exactly what the original state looked like.

**Lesson:** Always backup the stock firmware, kernel, and configuration BEFORE starting any flash operation. Store backups on the host machine, not on the device. The backup should include:
- Boot partition contents (kernel + any sidecar files)
- Rootfs / squashfs image
- Device configuration
- SSH keys
- Boot partition format and mount options

## Recovery-mode flashing (lessons 2026-09-28, issue #28 / X1860 arc)

### Recovery firmware does not answer ping — probe TCP, not ICMP

**Incident (2026-09-28):** a COVR-X1860 in recovery mode (blinking red) was
declared "dead device" after `ping 192.168.0.1` failed on three probes.
U-Boot recovery HTTP servers implement ARP + TCP/HTTP only — no ICMP. The
device was alive and flashable the whole time.

**Rule:** dark DUT diagnostics = `curl -m 3 -s -o /dev/null -w '%{http_code}'
http://<ip>/` at the model's `recovery_ip`, never ping. Corollary: steady red
LED (D-Link class) = wedged/bootloop stack (zero L2 frames — even tcpdump
shows nothing); blinking red = recovery server live. Re-enter recovery by
holding the reset pin while powering on (~10-12 s).

### Flash through a rig with an armed watcher, not by polling

The low-token pattern (now `scripts/dut_recover.py` +
`prompts/recovery-01-flash-via-rig.md`): scp the `recovery.bin` to the rig
router (ER6P bay: per-port VLANs 400-404, staged client aliases), push a
detached `setsid` watcher that polls the recovery URL every 2 s and curl-POSTs
the image the moment it appears, then let the operator do the physical reset
dance. The LLM session ends the turn; the flash fires unattended.
Decoupling LLM polling from human-paced physical action is the single
biggest token saver in this flow.

### Reflashed devices: known_hosts will bite before the device does

Every reflash regenerates dropbear host keys. `ssh-keygen -f
~/.ssh/known_hosts -R <dut-ip>` BEFORE the post-flash SSH, or the session
dies in MITM warnings (AGENTS.md documented this for initramfs; it applies
to every recovery flash too).

### ZyXel GS1900 v2.90: config save = authenticated GET of cmd=6

The web UI's header Save button is just `<a href="dispatcher.cgi?cmd=6">`.
A full browser is unnecessary: the pure-curl flow works — login POST
(`username=admin&password=<encode(pw)>&login=true` → hex authId →
`authId=<hash>&login_chk=true` → OK), then `GET /cgi-bin/dispatcher.cgi?cmd=6`
returns a page containing `Configuration saved!`. The FIXED Python
`encode_password()` lives in recipes/zyxel/gs1900-8hp/notes.md — never
re-derive it (the encode() bug era cost a whole session once).
IP changes applied via cmd=516 are runtime-only until this save runs.

### Bench switch (OpenWrt GS1900): dnsmasq package and dhcp.lan.ignore can silently vanish

**Incident (2026-09-28):** after the bench switch self-rebooted (third
documented occurrence), `gs1900-bench-arm.sh` failed — the dnsmasq binary
was absent (runtime lifelines unstartable) and `/etc/config/dhcp` had
`dhcp.lan` (interface=lan = the production mgmt VLAN, start=100, no
`ignore=1`) configured but inert only because the binary was missing.
Installing dnsmasq with that section live would have created a rogue DHCP
server on the production house LAN — the exact rule-9 trap.

**Rule:** on the bench switch, set `dhcp.lan.ignore=1` and commit BEFORE
installing/re-enabling dnsmasq, then `apk add dnsmasq`, then
`/etc/init.d/dnsmasq disable`. `bench_switch.py` deploys should assert both
(ignore=1 committed AND dnsmasq installed) so reboots can't regress this.

### Rogue-RA is the IPv6 twin of rogue-DHCP — and dumb-APs ship with it ON (2026-09-28)

**Incident:** the production house AP (OpenWrt EX5700, dumb-AP bridge mode) was
answering Router Solicitations on the house LAN with its own Router
Advertisements (`dhcp.lan.ra='server'` + managed-config flags = stock default).
WiFi clients could non-deterministically pick the AP as their IPv6 gateway.
The same applies to ANY bridged OpenWrt device — the v4 DHCP server being off
(`ignore=1`) does NOT clear odhcpd; always also set `ra='disabled'` +
`dhcpv6='disabled'`.

**Detection (all cheap):** `ip neigh | grep router` shows neighbors that
announced themselves as routers (look for unexpected MACs); the decisive probe
is a Router Solicitation + capture — `scapy: sendp(Ether/IPv6(dst=ff02::2)/ICMPv6ND_RS())`
on the segment while `tcpdump 'icmp6 and ip6[40] == 134'` runs; every RA server
must answer within seconds. Exactly ONE announcer per segment is the invariant
(here: the ERX only — verified post-fix). Fix on a production AP is
odhcpd-only (never touches hostapd/netifd wireless): WiFi associations and
IPv4 are outside the blast radius.

## First flash runs from RAM — nothing persists until the sysupgrade to a permanent image

(Motivating incident: 2026-11-24 remote NR7101 bring-up — a freshly
zycast'd unit was diagnosed as "OpenWrt running entirely from RAM, no
overlay mounted, no UBI attached; config disappears on reboot". That is
not a fault — it is stage 1 of the two-stage flash flow working exactly
as designed. Full mechanism: `docs/zycast.md` §1c.)

**What happens:** the recovery flash path (zycast on Zyxel, and
initramfs-recovery images generally) writes a self-contained
kernel+ramdisk into the kernel slot(s). The boot environment copies it
to RAM and jumps in: root filesystem = ramdisk → no flash rootfs → no
overlay → **nothing persists across reboot** (`uci commit`, installed
keys, DHCP suppression all die), and dropbear host keys regenerate every
boot.

**How to tell which stage you are on (read-only):**

```sh
mount | grep -E 'overlay|ubi'   # empty output = RAM-only stage
cat /tmp/sysinfo/board_name     # confirm model anyway
```

**What to do:** don't repair "broken persistence" — finish the flow.
`sysupgrade -n` the PERMANENT image from the running initramfs; its
first boot creates the overlay and persistence begins. Ship identity
atomically with that sysupgrade: conwrt's flash path already attaches a
`-f` overlay tarball with the rogue-DHCP triple, and
`build_overlay_tarball(lan_ip="192.168.X.Y")` additionally pins the LAN
address via a first-boot uci-defaults script — so the permanent image
comes up on your IP with DHCP already quiet (never competing with
another 192.168.1.1). Until that boot: keep the unit on an isolated
port/VLAN — a stage-1 unit re-arms its DHCP server on every reboot
(your runtime suppression does not survive).

**Do NOT confuse with:** the octeon initramfs-sysupgrade breakage
(§above) — that is a *different* failure (sysupgrade FROM initramfs
broken on that target); on ramips/mt7621 sysupgrade-from-initramfs is
the proven path.

## firewall4 time windows and a full /tmp (EdgeRouter X, OpenWrt 25.12, 2026-12-07)

Learned while building `scripts/erx_device_schedule.py` (wall-clock
"no internet" windows for LAN devices). All three were measured on the
device, not read from documentation.

### Traffic-rule time restrictions never cut a running flow

fw4's `chain forward` starts with
`ct state vmap { established : accept, related : accept }`, so every UCI
traffic rule — including one with *Time Restrictions* — is evaluated for
NEW connections only. A video, game or download already open at the
window's start keeps going. Measured: a reject placed where a `lan -> wan`
rule lands let an already-running ping continue; the same reject in a base
chain with `priority -1` cut it on its next packet.

**What to do:** put time rules in a raw include with its own chain
(`type filter hook forward priority -1`), e.g. under `/etc/nftables.d/`.

### `meta hour "HH:MM:SS"` is parsed in the nft process's own timezone

The hours in a rule are converted using the LOCAL timezone of the `nft`
process that loads the ruleset (`"20:00:00"` was stored as 19:00 under
`TZ=CET`). A router without zoneinfo — `/etc/localtime` dangling, no
`/usr/share/zoneinfo` — runs `nft` and `fw4` in UTC, so the rule means UTC
hours, whatever the owner intended. The range end is INCLUSIVE (render
`end - 1s`), weekdays must be full names (`Monday`; `Mon` is rejected),
and numeric hours are not ms-of-day.

**What to do:** render the hours for the router's actual clock (`date +%z`)
and re-render after a DST change; the tool's `sync` does both.

### A long-lived router's /tmp fills up, and services notice before you do

/tmp is a tmpfs shared by dnsmasq (lease file), odhcpd (`/tmp/hosts`),
uci staging (`/tmp/.uci`), TFTP-boot staging and every watcher log a
session forgets. At 100 % the first symptoms are in `logread`
(`odhcpd: Error flushing tmpfile: No space left on device`) and in
"impossible" failures: a pidfile that cannot be written, a `touch` that
fails. `fw4` keeps its lock and state under `/var/run` (→ `/tmp`), so a
reload on such a box is a gamble.

**What to do:** `df -k /tmp` is part of the pre-change readback on any
router with months of uptime; clear stale staging (never another lane's
live capture) before touching the firewall.

## D-Link COVR-C1200 A1: a different recovery loader (2026-12-18)

The C1200 is often lumped with the COVR-X1860 because both are D-Link
COVR units with a recovery web page at `192.168.0.x`. Their bootloaders
share nothing: the C1200 runs the GPL's tinytcp stack, the X1860 a
one-request uIP server. Full procedure and the state machine:
`docs/DLINK-C1200-RECOVERY-FLASH.md`.

### One upload per recovery session — a retry is a power-cycle

**Incident (2026-12-18):** a first upload was stopped by a client-side gate
before its last bytes. The retry, minutes later in the same recovery
session, was answered with "Firmware Invalid" in 2 s — the loader takes one
upload per boot into recovery, complete or not, and refuses the rest.

**Rule:** never send a second `POST /upgrade.cgi` into a session. An
interrupted upload, a refused image, or a successful flash all end the
session; the next attempt starts with a power-cycle. `conwrt
recovery-flash` encodes this in a marker file and refuses until
`--ack-power-cycled`.

### The upload is not the trigger — closing the session is

An accepted image sits in RAM while the loader waits for its session to
close. Any packet on the upload connection after the loader's FIN starts
the write, and so does a request whose FIN rides in the same segment on a
new connection. A plain `close()` after a plain `write()` does not: the
kernel sends two segments, and the loader ends in `CLOSING`, not
`SCLOSE`.

**Rule:** keep the upload connection open until the trigger is deliberate,
and send the trigger with `TCP_CORK` (request and FIN in one segment) or
let `conwrt recovery-flash` do it. The hardware-proven shape is the
`[FP.] GET /bgb.jpg` on a new connection.

### First boot: the overlay is RAM for ~80 s, and root has no password

On ath79 with a jffs2 overlay the first boot logs `jffs2 not ready yet,
using temporary tmpfs overlay` and switches to the real overlay about 80 s
in. Anything configured earlier may be gone afterwards.

**Rule:** wait for an uptime above 90 s before configuring. And a fresh
image accepts root with an empty password (dropbear "none" auth): install a
key and turn password authentication off as the first configuration step,
on an isolated segment.

## apk on 25.12

### A wpad variant swap refuses local files, wedges the radios, and lies through a pipe

Converting a COVR-C1200 A1 (25.12.6 ASU image) from house AP to an 802.11s
mesh node needs `wpad-mbedtls` over the shipped `wpad-basic-mbedtls`. Three
traps in one afternoon (2026-12-21):

- `apk add /tmp/pkgs/*.apk` of the fetched variant fails with `UNTRUSTED
  signature` — the image trusts the feed index, not a file. Install online:
  `apk add wpad-mbedtls hostapd-common`, both packages in ONE transaction,
  same release (the r11 wpad needs the r11 hostapd-common).
- The swap's hooks restart the wireless stack while wpad is gone and leave
  the service stopped: no hostapd/wpa_supplicant, every wifi script hanging
  on `ubus wait_for wpa_supplicant`, every AP dead ~2.5 minutes.
  `/etc/init.d/wpad start` fixes it; the service is enabled, so boots are
  fine.
- The refused install still printed `add rc=0` when read as
  `apk add … 2>&1 | tail; echo rc=$?` — the pipe ate the exit code and the
  ERROR line was the only truthful output.

**Rule:** a variant swap is an online two-package transaction, followed by
an explicit service restart and a process check — and its result is read
unpiped. Species facts for the model JSON (the ath10k-CT 802.11s-with-SAE
pairing, the DFS-scan limit) are recorded in
`models/dlink-covr-c1200-a1.json`.

## mesh11sd 7.3.1 log noise (25.12.6, both understood, neither a fault)

Two daemon-generated log patterns look like faults and are not. Both were
characterised read-only on the three-node 802.11s bench mesh in 2026-12-07/08
(analysis and raw evidence: conwrt-bench `data/bench/ap3915i-8474/mesh-20261207/`
and `data/bench/radiolab-20261207/`, private).

### odhcpd `rfc9096: br-lan: changed` churn — bookkeeping, not motion (#1034)

The mesh portal logs its br-lan ULA "changing" back and forth every 20–40 s:

```
odhcpd: rfc9096: br-lan: changed fd01:…::1/64 -> fd01:…:<eui-64>/64
odhcpd: rfc9096: br-lan: changed fd01:…:<eui-64>/64 -> fd01:…::1/64
odhcpd: rfc9096: br-lan: piofile updated
```

The two "changed" lines cancel out; the addresses do NOT move (`ip -6 addr`
minutes apart: identical) and the RA on the wire does not change. Cause:
br-lan legitimately holds two addresses in one /64 (netifd's EUI-64 from
`ip6assign` + mesh11sd's portal `::1`), and odhcpd's prefix record compares
the first 64 bits to find the entry but all 128 bits to decide "changed"
(`odhcpd-ipv6only 2026.06.29~5d7be43f`, `src/router.c`). An SDK-built
odhcpd with the 128-bit compare narrowed to the prefix length silenced the
line with zero RA-shape change (A/B'd on the portal, stock→baseline→patched→
stock, 2026-12-08) — an upstream-report candidate, not something a conwrt
profile should pin around.

**Rule:** read the churn as cosmetic. Do not "fix" the portal's addresses;
both addresses are meant to be there.

### `Failed to add ULA address` with a leading-zero group (#1032)

When the mesh ULA base contains a leading-zero group (`fd01:3d3f:0fa8:…`),
every node logs `daemon.err mesh11sd: Failed to add ULA address …/64 to
br-lan` once per daemon loop (~15 s on the portal, ~54–66 s on peers), for
days. Harmless: the kernel prints addresses canonically (`…:fa8:…`) while
mesh11sd's presence check greps for the configured spelling (`…:0fa8:…`),
never "finds" it, and the subsequent `ip addr add` fails with "File exists"
because the address is there and stable. Mesh traffic is unaffected
(iperf3 ran across it for hours during the worst logging). The same
text-vs-canonical mismatch sits at `/usr/sbin/mesh11sd` lines ~1875/1883
(portal ULA) and ~1932–1943 (EUI-64 ULA) in 7.3.1-r1; our first
leading-zero fix landed as `daemon_ula_fix` (#1026), this is the second
miss — both are upstream mesh11sd 7.3.1 issues.

**Rule:** a remote-syslog mesh node with this line is healthy; the volume
(portal ~12 lines/min) is a log-budget fact, not a health fact.

## Fleet-wide secrets never go to a public image builder (2026-12-25)

### `flash --request-image` refuses: "this image request carries fleet-wide secret material"

**Rule:** an image request that would carry the `fleet_identity` fleet salt — or anything else a preset declares fleet-wide — into the ASU `defaults` is refused before the ASU is contacted, unless the builder's exact origin (scheme, host, port) is listed in `CONWRT_SELF_HOSTED_ASU`. The public instances (`sysupgrade.openwrt.org`, `asu.openwrt.org`) are never self-hosted. `CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU=1` sends it anyway and warns. The same gate holds for the Rust `conwrt image --defaults <file>`: a defaults script generated with the preset starts with `# conwrt-fleet-secret: yes` and is refused the same way.

**Why:** one salt derives every unit's root password and management key from a MAC, and MACs are public — one leak of the request is every unit's credentials.

**When it bites:** with the preset enabled in `config.toml` on the default builder; after pointing `CONWRT_ASU_BASE` at your own ASU without listing its origin; or when the listing names another port or scheme, or carries a path (`https://asu.example.org/asu` is not an origin — list `https://asu.example.org`). Also when the host is not written the way a socket dials it: an internationalised name has to be in punycode (`xn--…`), and a look-alike of a public instance — a soft hyphen, an ideographic dot, a percent-encoded dot, `host\.` — is no origin at all; the refusal says which host it saw and why it counts for nothing. `conwrt asu-preview` and `--dry-run` are refused the same way, so it shows up before anything is flashed. A line `WARNING: a cached build still holds its first-boot script in clear` means a cache entry was written before 2026-12-26.

**Fix:** set `CONWRT_SELF_HOSTED_ASU` to the exact origin the refusal prints, or deliver the preset at adoption with `conwrt configure`. For the warning: `python3 scripts/firmware_manager.py scrub` lists such entries and `scrub --apply` replaces the script with its digest; a salt that was ever requested from a public builder, or sits in such an entry, is exposed — rotate it. Details: README, "Fleet-wide secrets never go to a public image builder".

## Per-device keys from the key service (2026-12-26)

### A reused ssh session proves no key

**Rule:** the client of the fleet key service (`scripts/conwrt/kms.py`) calls `ssh` with `-o IdentitiesOnly=yes -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o RequestTTY=no -o ClearAllForwardings=yes -o ForwardAgent=no -o ForwardX11=no -o AddKeysToAgent=no -o StrictHostKeyChecking=yes`. Never drop one to "make it connect", and never test whether the service accepts a key on a connection that may be multiplexed. Pinned means *on the command line*, which beats the configuration file: `tests/test_kms_client.py` holds that list against `ssh -G` under a config that sets every one of them the other way. An option not on the list is the operator's config's to decide.

**Why:** an operator's `~/.ssh/config` can carry `ControlMaster auto` and `ControlPersist` for the lab host. The first `ssh` then leaves an authenticated master connection behind, and the next one — even with a key the service does not accept — rides it and reaches the service: the key check passes because no authentication happened. It was observed during the service's deployment proof, with a key that is not authorized. The same config can carry a `LocalForward` whose port is taken ("bind … Address already in use"). `ClearAllForwardings` clears port forwards only: with `ForwardAgent yes` in the config, agent forwarding is refused by nothing on the client (only by the service's `restrict`), and with `AddKeysToAgent yes` the client key — with which every device's secrets can be asked for — is loaded into the operator's general ssh-agent the moment it is used.

**When it bites:** a hand-run `ssh -i other.key user@host` that answers where it should say `Permission denied`. **Fix:** `ssh -O exit` on that master's socket (or wait for `ControlPersist` to expire) and test on a fresh connection; in conwrt the transport pins what the connection proves to the service. What the config still decides, so nobody relies on more: the `IdentityFile` entries it names for that host are offered *after* the given key (`IdentitiesOnly` keeps the agent's keys out, not the config's), so a client key the service refuses can be replaced by a config key it also accepts — the service's audit line names the key that answered; and `PermitLocalCommand`/`LocalCommand`, `VerifyHostKeyDNS` and `UpdateHostKeys` act on the operator's own machine. Nothing client-side clears the config's keys short of `-F /dev/null`, which would also drop the aliases a target may be written with.

### A host-only module cannot be imported from a shipped package — not even inside a function

**Rule:** `tests/test_build_ipk.py` walks every `import` and every `importlib.import_module("…")` literal of every file the router ipk ships, wherever in the file it stands. A top-level `scripts/*.py` module that is not in `RUNTIME_TOP_SCRIPTS` (and a `conwrt/*.py` module in the strip list) must not be named by any of them.

**Why:** the router would fail at the call, with an `ImportError` nobody saw in a test on the workstation.

**When it bites:** adding a client that only makes sense on the host (the fleet key service's) and reaching for it from `profile/apply.py`. **Fix:** inject it. `apply_plan(resolve_secret=…)` takes a callable and `profile/apply.py` imports nothing of the client; `conwrt/postflash.py` looks it up with `importlib.util.find_spec("conwrt.kms")`, the way `conwrt/cli.py` registers `cmd_flow`, and passes `None` where it is not installed — the applier then refuses a plan that carries a reference before anything is sent.

### A `secret://` value is one reference or refused — nothing else resolves it here

**Rule:** on the Python plan path a value that spells `secret://` must be exactly one key service reference, `secret://kms/<id>/<purpose>`. Any other spelling — `secret://env/NAME` or `secret://file/path` (ADR-0006's, which the Rust apply paths' store resolves), a malformed reference, one glued to other text — is refused where the plan is built (`profile.plan.check_kms_reference`: every string use-case parameter, every string inside a list or table parameter, a Wi-Fi key) and so is the root password's place on any path (`config.load_config`, `builder.build_plan`, the password audit, `conwrt flash` before any device contact). A last net, `profile.builder._record_kms_references`, refuses a step whose script carries a `secret://` that is not a whole reference, whatever route it took.

**Why:** the Python plan layer has one resolver, the key service's. A value of another scheme written into a script reaches the unit as its literal text — the "key" is then a string anyone who knows the convention can type — and the run reads as configured. The independent review of #1457 saw it: with `secret://file/etc/example.psk` as a use-case parameter, the applier sent that literal text to the (stand-in) unit and the run returned the IP.

**When it bites:** (1) a profile written for the Rust planner (`examples/profile.v1/*.toml` uses `secret://file/…`) given to `conwrt configure`: refused now, by the parameter's name — the value has to come another way on this path. (2) A parameter that is a list of tables (`net_roles` `uplinks`): the check walks into it and names the element (`uplinks[1]`). (3) Two predicates nearly shared a name: `profile.render.names_a_secret(script)` asks whether a script names a secret *field*; the one behind these guards is `profile.plan.is_secret_reference(value)`.

## OpenWrt below 25.12.7 is refused, with one way out (2026-12-26)

The minimum supported release is **25.12.7** (owner ruling 2026-12-25;
`docs/version-pins-ssot.md`). Every path that plans, renders or builds for a
version refuses it — `conwrt plan`/`apply`, `conwrt profile …`, `conwrt flow`,
`conwrt source-image`, `conwrt image`, `conwrt flash` (both `--source-image`
and `--request-image`), the ASU request — in Rust and in Python, with the same
line:

```
OpenWrt 24.10.2 is below the minimum supported release 25.12.7 (owner ruling 2026-12-25: earlier releases lack its security updates and are not supported here). Refusing. To proceed anyway, set CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1: it warns and continues.
```

- **The override is exactly `1`.** `CONWRT_ALLOW_UNSUPPORTED_OPENWRT=true`, `yes` or
  `0` is not the operator saying so; only `1` proceeds, with the same sentence
  as a `WARNING:` first.
- **"It names no stable release" is a refusal too.** `snapshot`, `SNAPSHOT`,
  `25.12.7-rc1`, a git-describe string (what a local build reports in
  `DISTRIB_RELEASE`) cannot be shown to be at the minimum. A bare track is its
  newest stable release: `25` and `25.12` are fine.
- **A unit reporting something odd is judged by what it reports.** `conwrt apply`
  used to fall back to the model's `openwrt.version` when the fingerprint's
  release did not parse; it now refuses, because the device is what runs.
- **A species qualified on 24.x is refused even though its image pin is
  25.12.7.** The pin is the image the upgrade path flashes; `openwrt.version`
  is the qualification and moves only after a 25.12.7 flash and apply on
  hardware. `openwrt.below_minimum` in the model says so, and `make check-pins`
  lists them.
- **In tests**, a fixture that merely stands for "a version" names
  `MIN_SUPPORTED_RELEASE`; the override is per test
  (`@pytest.mark.usefixtures("allow_unsupported_openwrt")`), never a
  module-wide mark, and only in a test about the old line itself. A test
  about the floor passes `environ={}` instead.
- **A species is refused on its own line, by name.** `conwrt flow` (without
  `--version`), `lan-migrate`, `request-image`, `conwrt plan` and `conwrt
  image` (without `--release`) judge the model's `openwrt.version`; while it
  still says `24`, the refusal is
  `<species> is qualified on OpenWrt 24, below the minimum … A 25.12.7 image
  is published for its profile … Requalification pending: see
  docs/UPGRADE-TO-25.12.md. To go on now: --version 25.12.7 targets the
  species unqualified …, or set CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1 …`. **A
  unit of that species that already runs 25.12.7 is served through those
  doors until the record moves** — `--version 25.12.7` on `flow`,
  `lan-migrate`, `plan` and `flash --request-image`, `--release 25.12.7` on
  `conwrt image` (its refusal says so); the override on the commands without
  the flag (`profile …`, and its refusal says so).
- **`conwrt flow run` reads the unit before it runs anything.** The unit's
  `DISTRIB_RELEASE` is read over SSH (your own ssh configuration) and
  judged: below the minimum → refused, nothing run; no OpenWrt release
  reported (stock or other firmware) → proceeds, there is no version to
  judge; the read fails → nothing runs, whatever the override says (the
  override lifts the floor for a release that was *read*, not the reading):
  the message says why, and `flow script` prints what `run` would have
  executed.

