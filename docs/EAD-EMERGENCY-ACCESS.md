# EAD — the raw-ethernet emergency shell (bench/troubleshooting only)

EAD (Emergency Access Daemon) is OpenWrt's 2008-era out-of-band door: a
daemon that answers on **raw Ethernet layer 2** (UDP 56026, broadcast),
authenticates with SRP against a root password hash, and then runs
shell commands over an encrypted session — reachable when the IP stack,
firewall, or network config is so broken that even the v6 door fails.

**Status in conwrt: documented, deploy-on-demand, and NOT recommended
for anything but the bench.** This page exists because the lane that
needs it (flashing/troubleshooting experiments on DUTs) will keep
needing it — but treat it as a diagnostic instrument, not a feature.

## Security stance — read first

Do not ship EAD on production or field units, and do not bake it into
images. The tradeoffs:

- It is a **root shell reachable by anyone on the L2 segment**. SRP
  auth means the password never crosses the wire in the clear, but
  there is no rate limiting, no lockout, no audit trail — anyone on
  the VLAN can hammer it.
- Auth depends on **legacy MD5-crypt (`$1$`) shadow entries** — the
  parser silently ignores everything else (a `$6$` root hash means
  "Authentication failed" with no diagnostic).
- The daemon **reads the password file you point it at** and the
  protocol/crypto are 2008-vintage; treat the session as
  "better than nothing", not "hardened".
- Anyone who can reach the port could **crash the daemon with one
  crafted packet** — no password needed (CVE-2026-55490, an integer
  underflow in `handle_send_a()`). Upstream fixed it in
  openwrt/openwrt `63c0767f3d02` (June 2026, on `main`); the fix is
  present in the 25.12.6 package source that both build paths below
  start from (verified by content). Do not build from anything older.
- The sanctioned pattern: an **isolated DUT VLAN** (the bench
  100N-bay discipline — one DHCP/RA authority per segment), daemon
  started only for the troubleshooting window, killed after.

Where it shines: a bench unit whose every network door is dead (the
wrong-subnet / firewall-looped / half-configured states), where serial
is not attached and a reflash would cost more than the answer.

## The upstream code is broken — use the fork

The stock package does not work as shipped. Three source fixes came out
of the 2026-11 live bring-up (items 1–3) and two launch/build rules
(items 4–5) — full evidence: conwrt-bench
`sessions/2026-11-26-ead-emergency-access.md`:

1. **Deaf daemon (every little-endian target)**: `ead.c` passed
   `htons(ETH_P_IP)` to `pcap_set_protocol_linux`, which wants host
   byte order — the socket bound protocol 0x0008 and never saw a
   packet (`/proc/net/packet` shows it).
2. **`static const char password[...]`** written by `strncpy` — UB
   with two build-dependent modes: SIGSEGV on every auth, or the store
   silently elided (wrong hash, clean-looking auth failure).
3. **RX needs pcap immediate mode** (frames landing during a dispatch
   callback are lost — the follow-up request 176 µs after a reply
   never dispatches). Immediate mode on the **TX** handle breaks
   `sendpacket` — scope it RX-only.
4. **`-f` foreground mode is deaf on DSA devices** — the RX re-open
   onto the bridge port only happens in the monitor loop that `-B`
   runs. Always `setsid ead -d <user-port> -B`.
5. **A `config.h` inside the source tree overrides every `-I`.**
   `bn.h` and `t_defines.h` include it with quotes, so a `config.h`
   left in `tinysrp/` by a host-side `./configure` is the one that is
   found, whatever the include path says. Inside such a build
   `BN_ULONG` stays 4 bytes while the header computes `BN_BITS` for
   128-bit words: `add` returns the wrong bytes, `BN_mod_exp` returns
   0, and the larger test hangs (GCC) or bus-errors (zig). On the wire:
   `B` length 0, `u = SHA1("")`, and a clean "Authentication failed"
   while the daemon looks healthy. `-DHAVE_CONFIG_H` changes nothing —
   the include is unconditional.
   This was first recorded (2026-11-27) as "manual cross-builds must
   pass `-DHAVE_CONFIG_H`" and as "the THIRTY_TWO_BIT path is broken
   on 32-bit targets". Both readings were wrong. Measured 2026-12-03:
   with a `config.h` that matches the target, the 32-bit path returns
   the same `BN_mod_exp` and `BigIntegerAdd` vectors as a Python
   reference — on i686, on mipsel under qemu-user, and **on a real
   MT7621 with three compilers** (musl-gcc 12.4, zig, and the official
   25.12.6 SDK toolchain with the package's own flags). The same three
   compilers with the stale file in the tree reproduce the failure
   exactly. The official package cannot hit this: it runs `configure`
   in `tinysrp/` and gets `THIRTY_TWO_BIT` with no stray file. For any
   hand-driven cross-build: no `config.h` inside the tree, and read
   the selection back from the preprocessor (`cc -H -E`, `cc -dM -E`)
   before trusting the math.

Fixed source: **`Amperstrand/openwrt` branch `ead-bench-fixes`** (items
1–3, plus a `bn.h` routing of 32-bit platforms to 64-bit words, kept as
defence in depth). Ready-made mipsel musl recipe, toolchain, every input by
hash and the built binaries live in conwrt-bench
`data/bench/ead-emergency/` (tracked in that private repo):

- `ead-mipsel-clean` — the binary that carried the live `uid=0` and
  persistent-door proofs (sha256 `4df524da9561d972…`). It was built
  with the stale `config.h` plus `-DSIXTY_FOUR_BIT`: 8-byte limbs, two
  word paths defined at once — correct on the same vectors, and
  live-proven. `scripts/build-ead-musl.sh` rebuilds it byte-for-byte
  from the tracked inputs plus the build host's cross-compiler (Ubuntu
  `gcc-12-mipsel-linux-gnu` 12.4.0, hashed in each build's manifest;
  stripped sha256 `a90f27604d86…`) and refuses the build while a
  `config.h` sits in the tree.
- `ead-mipsel-fixed` — the 2026-11-27 "fix" build, staged on the unit
  as `/tmp/ead-fixed6`. It has 4-byte limbs; which `config.h` it was
  built with is not established. A record, not a deployable artifact.

Root cause and evidence: conwrt-bench
`data/bench/ead-emergency/shadow-20261203/` and
`sessions/2026-12-03-ead-shadowed-config-root-cause.md`. Status record:
`docs/research/EAD-SERIES-STATUS.md` and
`sessions/2026-12-03-ead-state-and-thread-sweep.md`.

## Building the daemon for a DUT (mipsel example)

For a **stock** daemon, build the package in the official OpenWrt SDK
rather than by hand: the package generates the right `config.h` itself
and built byte-identically in two separately unpacked SDK trees
(25.12.6, 2026-12-03: same inputs, same `.apk` bytes). A fresh
SDK ships with no `.config` — run `make defconfig` first, or `make`
opens menuconfig and waits.

For the **patched** daemon (the fixes are not upstream): toolchain
musl 1.2.5 with `-msoft-float -march=mips32r2` (zig and the host's
cross GCC default to hard-float → SIGILL on FPU-less 24Kc), built by
`data/bench/ead-emergency/scripts/build-ead-musl.sh` from a hash-pinned
source snapshot and toolchain; in its default mode it exits non-zero
unless the result reproduces the banked binary. The two build paths
link different libpcap versions: the recipe pins 1.10.4, the version
the proven binary was built with, while the 25.12.6 SDK package links
libpcap 1.10.6. Their binaries therefore differ in that statically
linked input; a recipe moved to 1.10.6 builds a new binary that has to
be proven on the target first. A shared build tree
loses patches silently — the tree the old recipe pointed at had
reverted to stock `ead.c` — so build from tracked inputs, never from a
working tree. Verify the binary under `qemu-mipsel -cpu 24Kc` for basic
execution, but run the fixed-input BN-ops test **on the target** before
trusting the math (qemu-user is not the target).

## Using it

```
# on the unit (any working door; deploy-on-demand):
setsid /tmp/ead-fixed -d lan -B -p /etc/shadow    # DSA user port, NOT eth0

# on the host (the patched client — stock flags are unusable on
# multi-VLAN hosts):
conwrt-side ead-client -l <local-ip> -b <subnet-bcast> -D <iface> \
    -s <unit-ip> -w 3000                          # discovery: read the nid
ead-client -l <local-ip> -b <subnet-bcast> -D <iface> -s <unit-ip> \
    -w 8000 <nid> root:<password> "id"            # auth + command
```

Gotchas that will cost an hour each if skipped:

- **Discovery is mandatory** — the node id is randomized per daemon
  start; never assume the MAC-derived value.
- **`-w` ≥ 1500** — the stock 400 ms round-trip window races the
  daemon's ~200 ms pcap block retirement.
- **Host firewall**: open interface-scoped rules for **both** dport
  and sport 56026 (replies target the client's ephemeral port); the
  rules vanish on firewall reloads — re-check when "No devices found"
  appears with no code change.
- `rp_filter=2` on the staging VLAN when the host holds several routes
  to the DUT subnet.
- The hash must be MD5-crypt: `openssl passwd -1 -salt NR71 <pw>`, and
  **never interpolate it through SSH double quotes** — `$1$…` expands
  and a truncated hash locks dropbear for every auth method including
  keys (total lockout, no error names it). Push a file and sed from it.

## Persistent deployment (the field shape, proven 2026-11-28)

On a flash-rooted unit the door stops being a per-boot ritual and becomes
a service that survives power cycles with zero re-arming. The proven
recipe (both cold cycles: daemon auto-starts, hash persists, doors
survive, full `uid=0` cycle each time):

- **Daemon**: `/usr/sbin/ead` (the clean build, sha256 `4df524da…`) +
  `/etc/init.d/ead-bench` — the classic detached start
  (`setsid /usr/sbin/ead -d lan -B -p /etc/shadow &`), enabled. procd
  cannot supervise the `-B` fork pair; do not try.
- **The hash**: MD5-crypt in `/etc/shadow` (the uci system password
  does NOT feed ead). Transfer the shadow line by **stdin**
  (`cat hashfile | ssh root@… 'cat > /tmp/s; sed -i …'`) — the v6 scp
  bracket form fails silently and the hash never lands.
- **The LAN netmask**: if the profile's ASU defaults wrote `ipaddr`
  with no netmask, netifd defaults to /32 and every off-subnet target
  (the syslog forwarder's, the relay's) silently fails to route. Set
  `network.lan.netmask` explicitly.
- **The forwarder target**: point `system.log_ip` at a host address ON
  THE UNIT'S OWN SUBNET (for the mac-hash LANs, the host's
  10.<mac-hash>.2 vantage address) — a cross-subnet target dies
  silently, and the first sends drop until the ARP entry is warm.

## Where the full procedure lives

The step-by-step bring-up, the diagnostic ladder (where a drop dies),
and every pitfall above with its evidence: the `dut-emergency-access`
skill (Hermes). Session evidence and the E2E live proof:
conwrt-bench sessions/2026-11-26-ead-emergency-access.md, the issue-835
campaign comments, and the live `uid=0` round-trip on nr7101-78c5.
