# conwrt Agent Rules

Safety-critical rules for AI agents operating on real hardware.

## Branch From origin/master, Never From Polluted Local State

**Feature branches must be cut from `origin/master` (or an explicitly stacked
PR branch), never from a local master that contains unpushed work from other
sessions.** PR #119 originally carried ~16 unrelated VPN/nordvpn commits this
way — 66 changed files, red Python CI, and a multi-hour cleanup rebase
(2026-10-12 external review, P0).

- Before branching: `git fetch origin && git rev-list --count origin/master..master` must be `0` (the ancestry form — a tree diff alone passes cancel-out histories: a change+revert pair, or tree-convergent local commits, still carries unwanted history into branches)
- If your local master has stray commits, branch with `git checkout -B <branch> origin/master`
- Unrelated changes found in a PR diff get moved to their own PR, never "ridden along"

## Decode Before Probe — mandatory RE gates for undocumented interfaces (L-PROBE-01)

**No test, probe, or command shall be sent to any undocumented or
partially-understood modem/router interface until ALL of these gates pass:**

1. **Protocol Structure Decode**: All message/command structures decoded
   from firmware (IDL extraction, disassembly, or protocol analysis).
   Mandatory parameters identified. State-modifying vs. read-only classified.
   Cannot decode → probe does not proceed.

2. **Adversarial Safety Review** (by an agent OTHER than the proposer):
   - Worst case if this probe executes? (crash / persistent corruption / full brick)
   - Recovery path for each failure mode? (reboot / EDL reflash / serial / JTAG)
   - Backups exist? (flash dump, QCN, verified recovery image)
   - Any empty recovery rung → probe does not proceed.

3. **New Parameters = New Risk Class**: Never classify a probe with new
   parameters as "same safety class" as a previous probe. Adding a real
   parameter crosses from "does this exist?" to "execute the handler."

**Full lesson**: conwrt-bench/lessons/L-PROBE-01-decode-before-probe.md
**Evidence**: MF286D modem crash loop (2026-11-11) — 0x67-with-token probe
wrote corrupted EFS state → permanent boot crash loop → EDL reflash required.

## NEVER Force Sysupgrade

**`sysupgrade -F` is FORBIDDEN.** No exceptions.

The `-F` flag bypasses hardware validation and can brick devices by writing firmware for the wrong hardware. If sysupgrade rejects an image with "Device X not supported by this image", the image is wrong for the hardware. STOP.

Do NOT:
- Use `sysupgrade -F` or `--force`
- Override hardware validation checks
- Assume board.json is accurate (it reflects firmware, not hardware)

Instead:
- Investigate why the identity doesn't match
- Use `cat /tmp/sysinfo/board_name` to check device identity
- Download the correct firmware for the actual hardware
- If hardware identity is ambiguous, ask the operator before proceeding

## Always Identify Before Flashing

1. SSH to the device and read board.json AND `/tmp/sysinfo/board_name`
2. Cross-reference with the operator's claimed device model
3. If there's a mismatch, STOP and report it to the operator
4. Never assume the operator's claim is correct if the device says otherwise

## Verify the SPECIMEN, Not Just the Model (MAC/Serial Gate)

Model identity (`board_name`, board.json) is not enough on a bench with
several identical units. "Flash the AP3915i" is ambiguous when there are
four of them. Before ANY flash command, confirm you are talking to the
exact unit you intend to flash:

1. **Read the unit's identity live**: MAC (`cat /sys/class/net/eth0/address`
   or `ip link`), plus serial where available (label, `AT+GSN` for modems,
   stock web UI)
2. **Match it against your specimen record** (your private inventory
   project — see below): full MAC or serial, never "the one on the bench"
3. **If the MAC/serial is unknown, ambiguous, or does not match the record:
   STOP.** Resolve the identity before flashing anything.
4. **Multicast/bootloader methods hit every listening unit, not a chosen
   one.** Zycast flashes EVERY device in the L2 domain whose bootloader is
   in the listen window. Power-cycle only the intended unit into the window,
   or physically isolate the other candidates, so a multicast cannot reflash
   a unit you did not mean to touch.

**Why this matters**: one wrong-unit flash on a shared bench destroys
another lane's work (and with bootloader methods, possibly several units at
once). The MAC/serial check takes seconds; recovering a mis-flashed unit
takes hours.

## Trust Hardware Checks Over Firmware State

- `board.json` = what firmware was flashed (can be wrong)
- `/tmp/sysinfo/board_name` = firmware's device identity (can be wrong)
- `sysupgrade` validation = authoritative hardware check (trust this)
- Physical labels / MAC OUI = ground truth

When in doubt, trust sysupgrade's hardware validation. It is the last line of defense against bricking.

## Test Before You Commit (Post-Flash Configuration Safety)

**New features MUST be manually verified on a live device before being automated.**

Any shell script that modifies device state (uci set, network config, IP changes) must be tested end-to-end via SSH **before** being committed to automated flows (conwrt configure, ASU first-boot scripts, builder.py).

**Mandatory verification sequence for new configuration steps:**

1. **SSH manually first**: Run the exact shell commands on the device and verify the result
2. **Read back the value**: After `uci set`, run `uci get` to confirm the value was set correctly — not the literal variable name
3. **Test persistence**: Reboot and verify the change survives
4. **Verify recovery**: Confirm you know how to undo the change (firstboot, uci revert, failsafe)
5. **Then automate**: Only after steps 1-4 pass, commit the commands to the automation

**Why this matters**: A single-quote bug in `uci set network.lan.ipaddr='$_host'` wrote a literal string as the IP address, making the device unreachable. If this had been an ASU first-boot script baked into firmware, there would be NO recovery without serial. Always ensure changes are reversible before automating them.

**Specific rules:**
- Never `uci commit` a network IP change without verifying `uci get` returns the expected value first
- Uncommitted uci changes live in `/tmp/.uci` (RAM): they SURVIVE separate SSH sessions (shared /tmp), are shown merged by `uci get`/`uci show`, and aborted runs leave staging debris that poisons later diffs and can merge into later commits. Always `uci revert <config>` to a clean baseline before staging; gate commits on value readbacks, never on textual `uci changes` shapes (factory config shapes differ across OpenWrt release families)
- Shell variables in uci commands MUST use double quotes (not single quotes) for expansion
- On-device shell scripts use BusyBox tools only (`sha256sum`, not `md5sum`; no `chpasswd`, no `hostname`). SHA-256 is universally available on OpenWrt (base-files depends on it since 2018)
- Python-side hash algorithms MUST match what BusyBox provides (sha256, matching on-device `sha256sum`)
- For UBIFS overlay devices: `uci commit` is permanent after reboot — there is no "undo" after reboot

### On-device ucode (the floor is OpenWrt 25.12.7's interpreter)

conwrt targets OpenWrt 25.x only (owner ruling 2026-12-25; ADR-0017, `docs/adr/ADR-0017-ucode-on-device-layer.md`), and the ucode floor is set by the minimum supported release, 25.12.7 (owner ruling the same day: focus on 25.12.7 or later, for its security updates). On 25.12 ucode is a platform primitive, with rules of its own:

- **The floor is the interpreter shipped by the MINIMUM SUPPORTED release** — today `ucode-2026.07.09~b885dd0f-r5` on 25.12.7 — pinned in `scripts/ucode-toolchain.json`. A newer point release does not move it, and neither does a branch snapshot: it moves only when the minimum supported release moves, which is an owner call. So neither a branch build nor a newer host build says anything about a unit. (conwrt's own minimum is the same 25.12.7 on every path since U0b, 2026-12-26 — "OpenWrt 25.12.7 is the minimum, everywhere" below — so the two floors move together, in one commit)
- **The interpreter and its `fs`, `ubus`, `uci` and `uloop` modules may be used on-device like BusyBox applets** — `netifd` depends on them, so every image has them. Declare them in the package anyway. The gate resolves exactly these four and nothing more
- **Any other `ucode-mod-*` is a declared package dependency**, never a hand-copied `.so` (`docs/nr7101/PINNED-STACK.md`: 32 files under `/usr/share/ucode/wwand/` belonged to no package). `struct` and `math` are in that class: a 25.12.7 image may carry `math`, but nothing guarantees either
- **Every `.uc` file opens with `'use strict';`** as its first statement: the pragma takes effect where it is written, so a function declared above it is not strict
- **Nothing cryptographic is written in ucode** — verification, decryption and MCU code stay Rust (ADR-0017)
- **Every tracked `.uc` must pass `make ucode-gate`**, which compiles it with the PINNED interpreter (`scripts/ucode-toolchain.sh`; on a fresh host `eval "$(scripts/ucode-toolchain.sh build)"` builds it and prints the environment). The gate is a compile: it catches syntax the floor does not know and imports that do not resolve there. It does not run the file, so it cannot see what is raised at run time — several of the entries below are of that kind. Its own controls refuse an interpreter that is not the pinned build, older or newer; one of them is that a file using `throw` is rejected. **Exit 0 with no report is a failure too**: a wrapper treats any result that is not one JSON document as a failure, whatever the exit code
- **What cost time in the spike and in its hardware runs** (measured on builds of `85922056` and `b885dd0f`, and on units running 25.12.6 and 25.12.7; `docs/ucode/BENCH-BASELINE-2026-12-25.md`):
  - **`throw` is not a statement at the floor** — 25.12.7's interpreter rejects it (exit 255), and so does every earlier 25.12 one; upstream added it on 2026-10-19, after the 25.12.7 commit. Raise with `die(X)`: a catchable exception whose `.message` is `X`, on every 25.12 interpreter. A `.uc` file that uses `throw` therefore fails `make ucode-gate`, and that is one of the gate's own controls
  - **Conwrt always carries flags in the streamed line** — `exit(main_plan(<plan>, ["--dry-run"]));` — never as `ucode - --dry-run`. On interpreters up to 25.12.6 a flag after `-` is consumed as options (`--on-dirty=…` becomes `-o n-dirty=…`, a bytecode file in the cwd), so the program runs WITHOUT the flag and exits 0: a requested dry run applies for real. On 25.12.7's interpreter it reaches `ARGV` (bare `ucode -` gives `[ ]`). The streamed line is the one form that works on both, and units below the minimum are still on the bench
  - **A string cannot be indexed**: `s[i]` is a run-time `Reference error` (exit 254); take a byte with `substr(s, i, 1)`
  - **A regexp value has no method-call sugar**: `re.test(s)`, `re.find(s)` compile and then fail at run time (`Reference error`, exit 254). Use the functions: `match(s, re)`, `replace(s, re, …)`, `split(s, re)`
  - **No environment variable sets the module search path** (`UCODE_MODULE_PATH` is read by no ucode): an import resolves through `-L`, then the path compiled into the interpreter, then the importing file's own directory
  - `for (let k, v in x)` binds the KEY first (index or property name)
  - A function is bound where it is written, not hoisted: under strict mode, calling it above its declaration is a `Reference error`
  - `print()` concatenates its arguments and adds no separator and no newline: `print(v, "\n")` is one line
  - An uncaught exception exits **254** (a syntax error 255), so a wrapper treats ANY non-zero as failure
  - libuci keeps staged deltas in memory until `save()`/`commit()`: a killed one-shot program leaves no `/tmp/.uci` debris, unlike each `uci set` in shell. But `revert()` goes through the delta file, and libuci's API does not check names: an option called `bad option` is accepted, and once saved it is a delta line libuci itself cannot read back. Check names before they reach libuci (`spikes/ucode/apply.uc` does)

## The Unit Tier Never Changes the Host (2026-12-27)

**A unit test never changes the machine it runs on — and since 2026-12-27 the tier's guard refuses it, unless the test says so (what the guard cannot see is below; the namespace closes that).** The account that runs the tests may have passwordless root, and a test with one call site left unmocked does not fail: it runs `sudo -n ip addr add … dev eth0` on the workstation. In one 28-hour window the tier asked for 295 such commands; every one failed only because the machine had no `eth0`.

**One guard for the whole tier** (`tests/host_guard.py`, installed by `tests/conftest.py` before collection):

1. **Spawn guard.** Every process the Python code under test starts — `subprocess.run`/`Popen`/`call`/`check_call`/`check_output`, `os.system`, `os.exec*`/`os.spawn*` — is asked whether it would change the host: a listed program (`ip`, `sudo`, `ifconfig`, `nft`, `reboot`, `mtd`, … behind any wrapper, `nice -n 10 sudo …` included), a shell line naming one as a word or redirecting into `/proc/sys`, `/sys`, `/etc`, `/boot`, `/dev`, the rest of the system or the account's own files (`~/.ssh`, the shell's startup files, `~/.config`), a `tee`/`chmod`/`cp` into one of those. A yes is refused before anything starts, and the test fails once, by name, with the command — also when the code under test swallowed the exception. A module whose **import** runs one fails collection.
2. **PATH shims** (`tests/host-guard-shims/`, first on PATH for the tier; put back in front at every test's setup, should a module or a fixture take them off — and only the shims ever come off PATH). Whatever starts past that guard — a child script's own children, a fork + exec — reaches a shim, which logs the call and exits 126. So `which("sudo")` finds the shim and `sudo -n true` fails: a `which`-based skip skips nowhere, and a probe that runs the program concludes "unavailable".
3. **The opt-in.** A test whose purpose IS a host command — on a rig or a VM — says so: `@pytest.mark.host_command(reason="what it does to the host, and why")` (a few real words are required — a placeholder is refused at setup), or carries a tier marker (`integration`, `bench`, `live`); `--allow-host` opts a whole run in. That test gets the real PATH for its duration. It should be rare: **anywhere else, stub the call site** (`subprocess.run` in the module under test, `shutil.which`, the helper that reaches the program). A module-level `skipif` or constant may not probe a host program — the probe runs at import for every run, `--collect-only` included; a static test fails a module that does (`tests/test_host_guard.py`). Probe in a fixture.

**Limits, plainly — only the namespace closes these.** The two layers do not see a child process that names a program by absolute path (`/usr/bin/ip`), or brings its own PATH (`env={"PATH": "/usr/bin:/bin"}`); `sh <script file>` lines are not read; a stand-in wrapper can pass a listed program through (one that names it by absolute path, or `exec`s it, is refused — a binary, or a script that builds the path at run time, is not read); a renamed copy or hard link of a listed program (a symlink is read by its target); an interpreter's own code (`python3 -c "open('/etc/x', 'w')"`, `perl -e 'system(…)'`: a child interpreter that writes a file, or runs a program by absolute path, is in reach of neither layer); a process started through none of the entry points above (os.fork + exec in C, multiprocessing's spawn and fork server, ctypes); a shell line built from variables, `sed -i`, `awk -i inplace`; a program that runs a line of its own and is not in the guard's tables (`expect`, `socat EXEC:`); a mount namespace. A refusal in a forked child (os.fork, multiprocessing's fork, a pty) is written to the guard's fork log and fails the test from the parent's report. So: **a single test module may be run outside the namespace only after reading it — every spawn stubbed; the whole tier, outside the namespace, is never run on a developer workstation.** `make test` runs the tier under the namespace where the host allows one (`scripts/test-in-namespace.sh`: one harmless probe, `unshare -U -r -n true`), and on a host where it does not — a CI runner that refuses it — runs plain, saying so, with these limits named. Anywhere else the script **refuses** (exit 2) and prints a container recipe instead of running the tier plain: a workstation that refuses the namespace is not rare — Ubuntu 24.04 with `kernel.apparmor_restrict_unprivileged_userns=1` is one, and so is the Amperstrand bench host. `CONWRT_TIER_PLAIN=1` runs the tier plain there on the operator's own account; the recipe the script prints (`docker run --network none`, its own `/tmp`) is the other way.

**Run the whole tier under the namespace on a workstation.** Inside it `id -u` is 0 but the map is `0 <uid> 1`, a dummy interface created there never appears on the host, `touch /etc/x` is refused and `sudo` cannot initialise:

```
unshare -U -r -n sh -c 'ip link set lo up; exec python3 -m pytest tests -m "not integration and not bench and not live"'
```

(`lo` comes up inside the namespace only. The shims enter PATH when pytest starts — after the `ip` that brings `lo` up: putting `tests/host-guard-shims` on PATH by hand first makes that `ip` the shim, `lo` stays down, and every loopback test fails. `CONWRT_HOST_GUARD=record` runs the tier with refusals recorded and not raised — the measurement, for whoever works on the guard.) The guard is on for every run that loads `tests/conftest.py` — `pytest tests`, `pytest tests/test_x.py::t`, `make test` — from before collection. Outside it: a test file run directly (`python tests/test_x.py`), `make smoke` (a shell script), the bats tests (`make check-bats`).

## Irreversible Write Discipline (Boot-Media / Self-Flash Operations)

The section above protects config; this one protects boot media. A bad config
reverts; a bad boot-media write can leave a device whose only remaining
console is a UART header. **These rules apply to ANY write that the next boot
will depend on or validate: raw `nand write`, `mtd write`, `dd` to
`/dev/mtdX`, trigger-image installation, bootloader/env writes.** Enforced by
`prompts/brick-risk-audit.md` §"Payload and write-verification gates".

1. **Reuse the proven artifact — never synthesize a payload from memory.** If
   a prior session produced a working image (trigger, UBI container, firmware,
   bootloader), transfer THAT artifact and verify its sha256 at the target.
   "Reimplementing the concept" with on-the-spot `dd`/zero-fill is how a
   valid recovery trigger becomes a brick. If the artifact cannot be
   transferred, STOP — do not improvise a substitute on the device.
2. **A write is not done until it is read back.** After writing, read the
   target and verify the invariant the NEXT BOOT will check (magic bytes,
   volume table, superblock, CRC). Zeros, erased 0xFF, and a valid header are
   THREE DIFFERENT boot outcomes — verify you got the one you intended. On
   mismatch: abort, do NOT reboot — a device with a bad write but a running
   OS is still fixable over the existing channel.
3. **Probe the device between the write and the reboot.** The running-OS
   window after a destructive write is the LAST easy recovery chance. Confirm
   the management channel still answers (ping/web/readback) before issuing
   the reboot that commits the change. If the runbook says "power-cycle to
   engage recovery", insert a verify-alive step immediately before it.
4. **Attach (or physically verify) the console BEFORE any boot-breaking
   procedure.** Procedures whose intent is "make normal boot fail so recovery
   engages" leave the device single-path by design. Serial must be proven
   working before the first such write — not requested after it fails.
5. **Pair the destructive write with its corrective in the same runbook
   step.** The known-good/rollback image is staged and served alongside the
   write; the undo command is written next to the write command.
6. **Observation channels must be tested end-to-end AND log success.**
   Exfil/callback endpoints get a real upload test (including the HTTP verb!)
   before the operation starts. State monitors log heartbeats or
   last-success timestamps on every poll — never errors only. A silent
   monitor is indistinguishable from a healthy device; errors-only logging
   turns "still alive and fixable" into "looks like nothing is happening".

**Case study (2026-11-08, ZTE MF286D unit 2)**: a flash-trigger script wrote
zeros to the rootfs partition instead of transferring the session-proven UBI
trigger image (valid layout volume, no kernel volume). The bootloader failed
at `ubi part fs` — and the TFTP self-recovery path sits BEHIND a successful
UBI attach, so the device dropped to a UART-only prompt: no web, no TFTP, no
button fallback (all verified compiled-out or empty in that bootloader
build). The running-OS fix window stayed open ~14 minutes, but the exfil
endpoint rejected the log upload (501, untested verb) and the state monitor
logged errors only — so nobody probed before the planned power-cycle. Rules
1-6 each map to a step that would have caught it. Post-mortem: the
distinction "UBI attaches but kernel volume missing (= recovery engages)"
vs "UBI cannot attach (= brick at prompt)" is the single most important
invariant of that species' self-flash path — and it was documented in our own
RE notes before the write happened. The knowledge existed; the execution
gate did not.

## Inventory and Access Hardening After First Access

**The first time you get SSH access to a device, immediately inventory it and install an SSH key.** The COMFAST CF-WR632AX was explored and a model JSON was created, but no specimen-level inventory was recorded and no SSH key was installed. A factory reset wiped the overlay (including the `95-random-lan-ip.done` marker), the device randomized its LAN IP, and the device became permanently inaccessible. The empty-password dropbear config was useless because we couldn't find the device on the network.

**Mandatory post-first-access checklist:**

1. **Record inventory** — Append to `data/inventory.jsonl` via `python3 scripts/inventory.py --add` with MAC address, model, serial, firmware version, and current LAN IP. This file is a **local, gitignored working cache only** — the authoritative specimen inventory lives in your own private project (see next section)
2. **Install SSH key** — `ssh-copy-id` or manually append your public key to `/etc/dropbear/authorized_keys`. This survives factory resets on some firmwares and survives normal reboots on all firmwares
3. **Check for random-IP behavior** — Look for `/etc/config/95-random-lan-ip.done` or similar markers. If the firmware randomizes LAN IP after factory reset, document this in the model JSON and recipe notes
4. **Record current LAN IP and recovery procedure** — Note the current IP, how to find the device if IP changes (WiFi SSID, MAC OUI scan, ARP sweep), and how to recover access

**Why both inventory AND SSH key matter:**
- Inventory = you know the device exists and what it is (specimen-level)
- SSH key = you can actually reach it even if the password changes or IP shifts
- Model JSON = you know what species of device it is, but not where THIS specific unit is

**The discovery prompts (steps 01-04) are read-only by design.** Inventory and SSH key installation happen AFTER discovery, when you have access and are preparing for flashing. This is the gap between "I found and identified a device" and "I can flash and manage this device." **`prompts/step-05-bank-and-qualify.md` fills that gap: bank the device (read-only pulls, two verified copies), map its recovery ladder (every door PROVEN or RUMOR — an empty rung stops the work), and recommend the risk-ordered rehearsal ladder before any flash step.** The patterns, their reasoning, and the NR7102/NR7103 case studies: `docs/DEVICE-ONBOARDING-PLAYBOOK.md` (P1–P13 + the gate checklist — read it before onboarding any new device).

## Specimen Inventory and Network Details Belong in a Private Project, Not conwrt

conwrt is **species-level by design**: `models/*.json`, recipes, and docs
describe what a KIND of device is and how to flash that kind. Anything about
YOUR network is operator-private and belongs in your own separate private
project (each conwrt user maintains one; it must never be a public or shared
repo):

- **Belongs in your private project**: unit-level inventory (full MAC,
  serial, current IP), bench/lab topology, port maps, IP plans, credentials,
  SSH key lists, recovery procedures tied to a specific unit.
- **Belongs in conwrt**: model definitions, flash methods, OUI *prefix
  ranges* (species-level), validated procedures that apply to any unit of a
  model.
- Never put full unit MACs, serials, bench IPs, or network diagrams into
  conwrt recipes, docs, model JSONs, commits, or issues. When a recipe
  example would reveal your network, use placeholders (`<unit MAC>`,
  `<bench subnet>`).
- `data/inventory.jsonl` stays local and gitignored — treat it as a cache of
  your private project's data, never as the system of record.

## Never rmmod Crypto/Kernel Drivers With Live References (2026-10-08)

`rmmod crypto_hw_eip93` while a strongSwan SA held live crypto transforms
wedged the x1860 kernel (network stack dead, wifi still beaconing, SSH
impossible — power cycle required). Unloading a driver is only safe after
its reference count is zero; check `lsmod` usage counts and tear down every
consumer first. When a driver misbehaves, prefer blacklisting it for the
next boot over rmmod on a live system.

## Never Switch the AI Host Off Its Working Internet

The computer running opencode depends on its live connection to reach the AI
provider. Switching that machine's network (joining a test AP, changing WiFi,
moving VLANs, flashing-adjacent interface churn) can silently replace a
working uplink with a dead one and kill the session mid-task.

1. **Never disconnect the AI host's working internet to test a new one.**
   This includes joining a router's WiFi (e.g. a freshly flashed VPN/guest
   AP) from the AI host while it is the machine's only uplink.
2. Test new networks from a different client first, or verify the new path
   passes real traffic BEFORE dropping the old connection. Association plus
   a DHCP lease is not proof — check an actual internet round-trip.
3. If the AI host must move networks, keep a verified fallback ready (the
   wired interface with confirmed internet, a second WiFi, serial) and know
   how to get back (nmcli/route commands written down before the switch).
4. DHCP timeouts and "connected, no internet" states on the AI host are an
   immediate abort: restore the last working connection before continuing.
5. A router under test can become the AI host's default route without
   anyone touching the host. A `wifi reload` or a netifd restart on the
   router restarts its dnsmasq; the wired laptop renews its lease and
   installs the router as gateway (Ethernet metric 100 beats WiFi at 600).
   On 2026-12-25 the MT3000 under test was briefly this laptop's uplink. Before experimenting on any router this host is cabled to, pin
   the wired profile's route metric high (`nmcli con mod <profile>
   ipv4.route-metric 20100 && nmcli dev reapply <dev>`) and re-check
   `ip route get 1.1.1.1` after every router-side change. If it has moved
   onto the router under test, restore it before continuing.

## Brick-Zone Audit — never flash another SoC's manifest; kill auto-reboot loops first (2026-11-08)

Motivating incidents (MF286D campaign, issue #621; full audit in the bench evidence,
EXP-022): **four lockout-class close calls, all survived by luck or stalling, not by
design.**

1. **Wrong-SoC manifest nearly flashed**: the community update package's manifests
   (`partition_nand.xml`, `zte_dload_boot.xml`, `partition.mbn`) describe the *modem*
   SoC's NOR chain (SBL/TZ/RPM, mdm9650), not the router's actual NOR (live: SBL1/
   MIBIB/QSEE/CDT/DDRPARAMS/APPSBLENV/APPSBL — no TZ/RPM). The vendor Windows tool with
   "update boot" enabled would have written a wrong-SoC partition set into the router
   NOR — brick class, no serial. The tool stalling on adapter enumeration was the only
   thing that prevented it.
2. **Armed auto-reboot loop**: an unattended watcher fired factory-mode-Open + REBOOT
   whenever the device appeared in normal mode. Left alive during another lane's flash
   it means an interrupted NAND write mid-flight. It stayed "inert" only because the
   device never stabilized.
3. **Persisted boot-mode flag**: the factory-mode nvram flag persists across reboots;
   the device cycled normal↔factory every ~40 s for hours. One timing coincidence away
   from an interrupted write into a slot that was being modified.
4. **Un-enumerated destructive variant**: the bootloader's mode-switch surface includes
   a `clean` variant that wipes the boot-handoff area (ZTE's own strings: "extremely
   dangerous"). Multiple lanes probed that handler family blind over days; nobody fired
   `clean` — partly discipline, partly luck.

**Rules** (enforced by `prompts/brick-risk-audit.md`, run before any flash/bootloader
write/destructive goform):

- **Verify the image's partition set against the DEVICE'S OWN live partition table**,
  never against the vendor package manifest. A mismatched chain = wrong SoC = STOP.
- **NOR/boot-chain partitions are never in the write set** without an explicit human
  brick-acknowledgment; on no-serial devices treat them as unrecoverable.
- **Kill and verify-dead every auto-retry/auto-reboot watcher before a write window**;
  one device owner for the whole window.
- **Enumerate destructive variants of a surface from disassembly BEFORE probing it.**
- **Know the two-slot/fallback topology and write down the recovery ladder before
  starting** (recovery slot → bootloader auto-TFTP → programmer → serial), with each
  door's preconditions. An empty rung = the operation is not idiot-proof = STOP.
- **Boot-mode flags are write-set members too**: list their post-operation value and
  the return path (including "the flag lives in a partition we hold a backup of").

## Related Projects

- **realtek-poe fork**: [Amperstrand/realtek-poe](https://github.com/Amperstrand/realtek-poe) — AI experimentation workspace for PoE research on OpenWrt switches. All AI work happens on the `ai-experiments` branch. `main` is a pristine upstream mirror. **Never interact with the upstream `Hurricos/realtek-poe` repo** — only humans may create issues or submit PRs there.
- **Test hardware**: Two GS1900-8HP A1 devices — one running OpenWrt (SSH), one running ZyXEL stock V2.90 (HTTP). Both accessible via USB ethernet.

## OpenWrt 25.12.7 is the minimum, everywhere (2026-12-26)

Owner ruling, 2026-12-25: *"we should focus on 25.12.7 or later since it has
important security updates in effect making any previous version no longer
interesting"* and *"set 25.12.7 as a minimum version across all amperstrand
projects because of the security issue"*. Anything below it — 25.12.0 to
25.12.6, every 24.10.x, older — is not a target, not a test leg, not something
to keep working. The floor is stated once (`docs/version-pins-ssot.md`,
"Minimum supported release") and held to one literal everywhere by
`tests/test_version_pins_minimum.py`.

1. **It is refused, not warned.** Plan time (`conwrt plan`, `conwrt apply`,
   `conwrt profile …`, `conwrt flow`), build time (`conwrt source-image`,
   `conwrt flash --source-image`, the ASU request (Python's and the Rust
   `conwrt image`), `conwrt setup-nor-recovery`, the three
   `flash-openwrt.sh` recipes) refuse anything below the minimum,
   in Rust, in Python and in shell, with one message: the version found, the
   minimum, and the way out. The 24.x plan-time warning became this refusal.
   `apply` and `profile run` judge the release the device reports; `flow run`
   reads it over SSH before anything runs (a unit that reports no OpenWrt
   release has none to judge; a unit whose release cannot be read is not run
   against, whatever the override says).
2. **The way out is one environment variable.** `CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1`
   — exactly `1` — proceeds with the same sentence said as a warning. No
   flag, no model field: a deliberate exception is visible in the shell
   history and the transcript.
3. **A version that names no stable release is refused the same way.**
   `snapshot`, `SNAPSHOT`, an `-rc`, a git-describe string (what a local build
   reports): a security floor cannot be verified against it. A bare track is
   its newest stable release — `25` and `25.12` stand.
4. **A model has two version fields, and they are not the same claim.**
   `openwrt.release` is the vanilla image pin (what `source-image` downloads):
   it is 25.12.7 wherever that release publishes the profile's image.
   `openwrt.version` is the qualification claim (what the ASU path bakes, and
   what the planner judges offline): it is **not** moved without a 25.12.7
   flash and apply on hardware. A species below the minimum in either field
   carries `openwrt.below_minimum` with the reason; `make check-pins` fails
   on a missing or a stale one. The queue — one PR per species, after the
   flash and apply — is `docs/UPGRADE-TO-25.12.md`; the record of the 24.10
   line (what is refused where, and how a species leaves) is
   `docs/DEPRECATION-24.10.md`.
5. **A species is refused on its own line, by name.** A species whose
   `openwrt.version` is still `24` (or `snapshot`) is refused by default —
   as its record, with the line, the image published for it, the doors and
   "requalification pending" — on `flow` without `--version`, `lan-migrate`,
   `request-image`, Rust `plan` and `conwrt image` without `--release`.
   **A unit of that species that already runs 25.12.7 is served only through
   the doors until the species' record moves**: `--version 25.12.7`
   (`flow`, `lan-migrate`, `plan`, `flash --request-image` — it targets the
   species unqualified), `--release 25.12.7` (`conwrt image`), or
   `CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1`; commands without such a flag
   (`profile …`) name the override as the door. The record moves with a
   flash-and-apply on hardware, never by editing the label.
6. **In tests, a fixture that merely stands for "a version" names
   `MIN_SUPPORTED_RELEASE`.** The override is per test
   (`@pytest.mark.usefixtures("allow_unsupported_openwrt")` on the function
   or its class), never a module-wide mark, and only in a test that is
   about the old line itself (what a 24.10 flow rendered, what a resolver
   does with a track no record names); a test about the floor passes
   `environ={}` instead. A fixture that stands for a default (the QEMU
   oracle, a model the wizard bakes) is moved to the minimum.
7. **The defaults sit at or above it**: `DEFAULT_RELEASE`, the QEMU oracle
   (`tests/integration/_pins.py`), the SDK image (`scripts/openwrt-toolchain.json`,
   one era — the 24.10 one is gone), the mipsel toolchain tarball
   (`scripts/cross-mipsel.sh`), the example profiles' `min_openwrt`.
8. **Hardware** follows the boot-media envelope (AGENTS.md above): a unit
   below the minimum is upgraded with backups, counted doors and the TFTP
   lifeline armed, or recorded as below-minimum in the bench registry until
   it is.

## Offline Device Package Installation

When a router has no internet access (no WAN uplink yet), installing from the
online feeds fails. Transfer the packages from the host and install them from
`/tmp`. **The files and the command depend on the line the unit runs, so read
the unit first:**

```bash
ssh root@<router-ip> "cat /etc/openwrt_release; command -v apk >/dev/null && echo apk || echo opkg"
```

- **OpenWrt 25.12 — at or above the minimum, 25.12.7 — uses `apk` and
  `.apk` files.** `opkg` became `apk`: there is no `opkg` on it, and `.ipk`
  files do not install.
- **OpenWrt 24.10 — unsupported, below the minimum — uses `opkg` and
  `.ipk` files.** That procedure is kept for *reading* a unit that still
  runs it; conwrt refuses to deploy onto one (`docs/DEPRECATION-24.10.md`):
  `flow run` reads the unit's release over SSH before anything runs, and
  `apply`/`profile run` judge the fingerprinted release. Check before
  choosing a procedure.

The layout below the version is the same on both lines:
`releases/<version>/packages/<arch>/<feed>/` for ordinary packages, and
`releases/<version>/targets/<target>/<subtarget>/kmods/<kernel-dir>/` for
`kmod-*` — NOT the arch feed. The unit names its own feeds:
`cat /etc/apk/repositories.d/distfeeds.list` (25.12) or `cat
/etc/opkg/distfeeds.conf` (24.10). The example paths are for OpenWrt 25.12.7,
`aarch64_cortex-a53`, `mediatek/filogic`; use what the unit reports.

### 25.12 units: `apk`

```bash
# 1. Feed directories on the host
REPO_BASE="https://downloads.openwrt.org/releases/25.12.7/targets/mediatek/filogic"
PACKAGES_BASE="https://downloads.openwrt.org/releases/25.12.7/packages/aarch64_cortex-a53"
# kmod-* : one directory under the TARGET, named after the running kernel
#          (`uname -r` plus a hash — read the name from the index)
KMODS_BASE="${REPO_BASE}/kmods/<kernel-dir>"     # e.g. kmods/6.12.112-1-<hash>/

# 2. Download the .apk files (host has internet).
#    Each directory index gives the exact versioned file names:
curl -s "${PACKAGES_BASE}/base/" | grep -o 'href="dnsmasq-full[^"]*"'      # dnsmasq-full-2.93-r4.apk
curl -O "${PACKAGES_BASE}/base/dnsmasq-full-<version>.apk"
curl -s "${KMODS_BASE}/" | grep -o 'href="kmod-usb-net-rndis[^"]*"'        # kmod-usb-net-rndis-6.12.112-r1.apk
curl -O "${KMODS_BASE}/kmod-usb-net-rndis-<version>.apk"
# ... repeat for each package + its dependencies

# 3. Transfer to router (keep the -O flag — see the key points)
scp -O -i ~/.ssh/id_ed25519 *.apk root@<router-ip>:/tmp/

# 4. Install on router: ALL the files in one call, so dependencies between
#    local files resolve
ssh root@<router-ip> "apk add --allow-untrusted --force-non-repository /tmp/*.apk"
```

- `--allow-untrusted` is required for any local file: `apk`, unlike `opkg`,
  insists on a signature it trusts, and a downloaded file has none it knows
- `--force-non-repository` is the form recorded in "AP3915i No-Serial Flash:
  The Proven Recipe and Its Traps", item 4 (the package manager era map), for
  local packages on a tmpfs root
- On an air-gapped unit `apk add` first tries to refresh its repository
  indexes and prints network errors. `--repositories-file /dev/null` stops
  that (OpenWrt wiki, "apk package manager"). The two flags above are the
  recorded form; the form with this third flag has not been run by us on a
  unit
- Check what is already there with `apk list -I | grep <package>`; remove
  with `apk del <package>`
- **Never run `apk upgrade`** to bring a unit up to date. The OpenWrt wiki
  is explicit about it; a unit moves release by `sysupgrade` (identify the
  unit and the image first — the sections above)

### 24.10 units: `opkg`

```bash
# 1. Feed directories on the host
REPO_BASE="https://downloads.openwrt.org/releases/24.10.2/targets/mediatek/filogic"
PACKAGES_BASE="https://downloads.openwrt.org/releases/24.10.2/packages/aarch64_cortex-a53"
KMODS_BASE="${REPO_BASE}/kmods/<kernel-dir>"     # e.g. kmods/6.6.93-1-<hash>/

# 2. Download the .ipk files (host has internet).
#    Each directory index gives the exact versioned file names:
curl -s "${PACKAGES_BASE}/base/" | grep -o 'href="dnsmasq-full[^"]*"'      # dnsmasq-full_2.93-r1_aarch64_cortex-a53.ipk
curl -O "${PACKAGES_BASE}/base/dnsmasq-full-<version>_<arch>.ipk"
curl -s "${KMODS_BASE}/" | grep -o 'href="kmod-usb-net-rndis[^"]*"'        # kmod-usb-net-rndis_6.6.93-r1_aarch64_cortex-a53.ipk
curl -O "${KMODS_BASE}/kmod-usb-net-rndis-<version>_<arch>.ipk"
# ... repeat for each package + its dependencies

# 3. Transfer to router (note: -O flag required — dropbear has no sftp-server)
scp -O -i ~/.ssh/id_ed25519 *.ipk root@<router-ip>:/tmp/

# 4. Install on router (order matters: dependencies first)
ssh root@<router-ip> "opkg install /tmp/*.ipk"
```

On an initramfs root the kernel package is absent from `opkg`'s status
database, so dependency checks fail on every `kmod-*`: use `opkg install
--force-depends /tmp/*.ipk` there (same AP3915i era map).

### Key points (both lines)

- Always use `scp -O`. The legacy SCP protocol needs nothing on the device
  beyond dropbear, which is all a 24.10 unit has (no
  `/usr/libexec/sftp-server`, so default `scp` fails with "Connection
  closed"). Whether plain `scp` (SFTP) works on a 25.12 image depends on what
  the image ships — do not rely on it
- Download packages matching the exact OpenWrt version, target, and
  architecture from the device. The directory index gives the exact file
  name; a guessed version is a 404
- Kernel modules (`kmod-*`) must match the exact kernel version on the
  device (`uname -r`): take them from the target's `kmods/<kernel-dir>/`
- If the device already has the packages installed (e.g. from a previous
  firmware), skip this step — check with `apk list -I | grep <package>` or
  `opkg list-installed | grep <package>`
- `/tmp` is only the staging area. On a normal squashfs unit the install
  lands in the overlay and survives a reboot; on an initramfs or tmpfs root
  it is gone after one. Reinstall there, or bake the packages into the image
- A package install can enable and start a service (a default-config DHCP
  server next to the real one, for example): after any install on network
  gear, check `/etc/init.d/<svc> enabled` and disable what the profile did
  not ask for — "Package installs auto-start services", under Escape-Hatch
  Discipline

### Variant swaps are not offline installs (25.12)

Swapping a package VARIANT on the unit (wpad-basic-mbedtls → wpad-mbedtls
for 802.11s, for example) is a different operation from the offline flow
above, with three traps (measured on a COVR-C1200 A1, 2026-12-21):

- **A fetched local `.apk` is refused**: `apk add /tmp/pkgs/*.apk` fails with
  `UNTRUSTED signature` — the image trusts the feed index, not a file.
  Install online from the feed when the unit has WAN, and put BOTH packages
  in one transaction at the same release (the r11 wpad needs the r11
  hostapd-common): `apk add wpad-mbedtls hostapd-common`. Version skew
  between a variant and its companion is a wedged radio.
- **The swap leaves the service stopped**: the package hooks restart the
  wireless stack while wpad is gone and nothing starts the new one — every
  AP dead for minutes, `ubus call service list '{"name":"wpad"}'` returns
  `{}`, and every wifi script hangs on `ubus wait_for wpa_supplicant`. Run
  `/etc/init.d/wpad start` after the swap and verify that
  hostapd/wpa_supplicant processes exist.
- **Never gate the result on a piped exit code**: `apk add … 2>&1 | tail;
  echo rc=$?` reported `rc=0` for a refused install — the ERROR line was the
  only truthful output (the "never gate on `$?` behind a pipe" rule, paid
  for again).

## External Repository Etiquette

**Never contribute to, comment on, or file issues against repositories outside the Amperstrand organization.** This includes starring, fork-sync PRs, issue comments, and discussion posts. We reference external repos for research only — we don't want to spam maintainers.

## Verify Serial Baud Rate From Source

**Never assume baud rate. Always confirm from the OpenWrt device tree or patch.**

The NR7101 model JSON said 115200. The actual baud rate is **57600** (from Bjørn Mork's OpenWrt patch). We wasted hours testing at the wrong baud rate.

Before connecting serial to any device:
1. Check the OpenWrt git commit/patch that added device support — it documents the UART baud rate
2. Cross-reference with the device's `chosen` node in the device tree (`stdout-path = "serial0:57600n8"`)
3. Update the model JSON if wrong
4. Use `serial-console.py --auto-baud` to auto-detect if unsure

## Zycast: Bootloader Listens Automatically (Serial Verified)

**Z-Loader enters Multiboot Listening mode on EVERY boot — serial trigger is NOT required.**

Verified via serial console on NR7101 (2026-06-27). The boot sequence is:

```
Z-LOADER V1.30 | 06/03/2020 08:39:30
Hit ESC key to stop autoboot:  1          ← 1-second ESC window
 NetLoop,call eth_init !
 ETH_STATE_ACTIVE!!
Multiboot Listening...                      ← Multicast listen starts
 6 5 4 3 2 1                                ← 6-second countdown
Starting application at 0x8402A800 ...      ← Boots firmware if no zycast received
```

**Total multicast listen window: ~7 seconds** (1s ESC prompt + 6s Multiboot countdown).

This means:
- Start zycast BEFORE power cycle — the bootloader will pick it up during the listen window
- Serial is NOT required to trigger Z-Loader — it enters multicast listen automatically
- Serial IS useful for: watching the flash happen, timing zycast precisely, verifying boot
- If nobody sends zycast during the ~7s window, the bootloader proceeds to firmware boot

**Timing for zycast flash:**
1. Start zycast sender (continuous loop)
2. Power cycle the device
3. Bootloader enters Multiboot Listening within ~10s of power-on
4. Flash happens automatically during the listen window
5. Device boots into new firmware (~20s after flash completes)

## Kill Zycast Immediately After Flash

**The bootloader listens for multicast on every Z-Loader entry.** If zycast is still running after a successful flash:
- Any reboot that enters Z-Loader will reflash the device
- This can cause a boot loop (flash → boot → power glitch → Z-Loader → reflash)

Kill zycast the moment you see kernel boot messages on serial:
```bash
pkill -f zycast
```

## Serial Wiring: Verify Before Connecting

**Always do a loopback test before connecting to a device.** We spent significant time debugging zero serial output when the issue was simply RX/TX swapped.

Mandatory sequence:
1. `serial-console.py --diagnose` — verify adapter detected, check signal lines
2. `serial-console.py /dev/cu.XXXX --loopback` — bridge TX→RX, verify echo (4 test patterns)
3. Then connect to device: adapter TX → device RX, adapter RX → device TX, GND → GND
4. **Do NOT connect VCC** — the device is powered by PoE/DC, not the serial adapter

Common mistakes:
- RX→RX and TX→TX (both listening, nobody talking) → zero output
- Missing GND → no signal reference → garbage or nothing
- 5V adapter on 3.3V UART → can damage the device

## PoE Injector Link State Is Unreliable

**PoE injectors maintain ethernet link to the host regardless of device power state.** The `enX: active 1000baseT` status only confirms Mac↔PoE injector link, NOT that the device is powered.

To verify device is actually powered:
- Check for LEDs on the device
- Check for ANY traffic on the interface (not just host-generated)
- Check ARP table for device MAC
- Use `tcpdump -i enX -c 5 'not src host <your-ip>'` to see if anything comes from the device

## macOS Serial Port Aliasing

**A single FTDI adapter may create multiple `/dev/cu.*` device nodes.** Opening one locks the others with "Resource busy".

For example, FT232R serial BG02QAPG creates both:
- `/dev/cu.usbserial-BG02QAPG` (by serial number)
- `/dev/cu.usbserial-8` (shortened)

These share one physical port. Use `serial-console.py --diagnose` to detect aliases. Never try to open both simultaneously.

## UART Break Recovery (FT232R Power-Cycle Glitch)

**The FT232R serial adapter gets stuck after a UART break condition during device power cycles.** When PoE power drops, the device's UART TX pin goes from 3.3V (idle-high) to 0V. The FT232R sees this as a break condition (sustained low = infinite 0x00 bytes with framing errors) and enters an error state. After power returns and the TX pin goes back to idle-high, the FT232R does NOT cleanly recover — the serial port stays "open" but delivers zero data.

**Symptoms**: Serial reader gets a single 0x00 byte (the break), then nothing — even though the device is booting and producing serial output. The port opens and reads fine, but always returns 0 bytes.

**Fix**: Close the serial port after detecting the break byte, wait for the device to start booting (2-3 seconds), then REOPEN the port fresh. This resets the FT232R's internal state:

```python
# Phase 1: Wait for break byte
chunk = s.read(1)
if chunk == b'\x00':
    s.close()                    # Close port — resets FT232R
    time.sleep(3)                # Wait for power return + early boot
    s = serial.Serial(PORT, BAUD, timeout=0.5)  # Reopen fresh
    s.reset_input_buffer()       # Clear any stale data
    # Now capture boot data normally
```

The `serial-boot-capture.py` tool implements this automatically with `--recovery-wait` option.

**Hardware fix**: A 10kΩ pull-up resistor between adapter RX and 3.3V keeps the line at idle-high during power-off, preventing the break condition entirely.

## Serial Console as Configuration Interface

**When network access is unavailable (wrong IP, IP conflict, no SSH), the serial console provides full root shell access to configure the device.** OpenWrt's serial console shows `root@OpenWrt:~#` after boot — you can run any command.

**What you can do via serial:**
- Change LAN IP: `uci set network.lan.ipaddr='192.168.5.1' && uci commit network`
- Install SSH key: `echo 'ssh-...' > /etc/dropbear/authorized_keys`
- Enable/disable password auth: `uci set dropbear.@dropbear[0].PasswordAuth='on'`
- Check firmware: `cat /etc/openwrt_release`
- Read partitions: `cat /proc/mtd`

Use `scripts/serial-configure.py` for structured configuration. See `prompts/serial-05-configure.md` for the full workflow.

**Pitfall**: Long SSH keys sent via serial may wrap across lines, causing the shell to enter continuation mode (`>`). Send Ctrl-C (`\x03`) to break out, then retry or use a shorter method.

## Serial-First Recovery Principle

**When a device has serial console access, try serial-based methods BEFORE network-based methods.** We wasted hours trying zycast from macOS when the serial cable was working perfectly the entire time.

**Recovery method priority (most reliable first):**
1. **Serial configure** (instant) — change IP, enable SSH, install key via serial
2. **Serial flash** (~22 min) — transfer firmware over serial (XMODEM/base64)
3. **SSH sysupgrade** (~3 min) — once network is up
4. **Zycast from switch** (~5 min) — from OpenWrt switch, NOT macOS
5. **Zycast from macOS** (unreliable) — last resort only

**Lesson (2026-06-28)**: We spent an entire session fighting zycast from macOS (IP removal, link flapping, process crashes). The serial cable worked the whole time. We should have tried serial flash FIRST.

## macOS USB Ethernet Instability

**macOS removes USB ethernet adapter IPs during device power cycles.** When PoE power drops, the ethernet link goes down, and macOS immediately removes the configured IP — even if set as "manual." This crashes any process using that interface (zycast, SSH, SCP).

**Workarounds (in order of preference):**
1. **Use serial instead** — no IP dependency, always works
2. **Use an OpenWrt switch** (GS1900-8HP) — stable networking, software PoE control
3. **Put a switch between Mac and device** — switch keeps Mac's link stable during device power cycle
4. **IP-keeper daemon** — re-adds IP every 0.1s (fragile, races with macOS)

**Never rely on macOS USB ethernet for time-critical operations during power cycles.** The IP WILL be removed.

## PoE Injector Data Passthrough

**Some PoE injectors pass power but NOT data.** Verify the data path before assuming ethernet connectivity:

1. Check device packet counters: `cat /sys/class/net/eth0/statistics/rx_packets` — should be >0
2. `tcpdump` on Mac's ethernet interface — any traffic from the device?
3. Bypass PoE injector with direct cable (use separate PoE brick for power)
4. Check cable pairs: PoE power uses pairs 4-5, 7-8; data uses pairs 1-2, 3-6. A cable with damaged data pairs can pass power but not data.

**Symptom (2026-06-28)**: Both Mac en9 and NR7101 eth0 showed "active 1000baseT" but 0 packets received on either side. The link was up to the PoE injector/switch, but data wasn't passing through to the device.

## Initramfs DSA Port Workaround

**OpenWrt initramfs-recovery images may NOT create DSA switch ports (`lan`, `wan`).** Only raw `eth0` exists. The `br-lan` bridge never comes up. Network interfaces referencing `lan` or `wan` devices fail silently.

**Symptom**: Device boots OpenWrt but is unreachable on any IP. `ip link show` shows only `eth0`, `lo`, `wwan0`. No `br-lan`, no `lan`, no `wan`.

**Fix via serial**:
```bash
ip link set eth0 up
ip addr add 192.168.X.1/24 dev eth0
# Now accessible on 192.168.X.1 via eth0
```

**Note**: The permanent OpenWrt image (sysupgrade) should create DSA ports correctly. This is primarily an initramfs issue.

## Serial Console as Configuration Interface

**When network access is unavailable (wrong IP, IP conflict, no SSH), the serial console provides full root shell access to configure the device.** OpenWrt's serial console shows `root@OpenWrt:~#` after boot — you can run any command.

**What you can do via serial:**
- Change LAN IP: `uci set network.lan.ipaddr='192.168.5.1' && uci commit network`
- Install SSH key: `echo 'ssh-...' > /etc/dropbear/authorized_keys`
- Enable/disable password auth: `uci set dropbear.@dropbear[0].PasswordAuth='on'`
- Check firmware: `cat /etc/openwrt_release`
- Read partitions: `cat /proc/mtd`

Use `scripts/serial-configure.py` for structured configuration. See `prompts/serial-05-configure.md` for the full workflow.

**Pitfall**: Long SSH keys sent via serial may wrap across lines, causing the shell to enter continuation mode (`>`). Send Ctrl-C (`\x03`) to break out, then retry or use a shorter method.

## U-Boot Env Writes: Fallback Bootcmd, Cold-Boot Verify, Record Before Shelving

**Any bootloader environment change must leave the device able to boot itself out of a bad flash — and must be proven with a cold power cycle before the device is left unattended.**

Motivating incident (AP3915i bench, found 2026-09-21): three Extreme AP3915i units were shelved after OpenWrt setup with a `bootcmd` that ran the STOCK boot script (`run boot_flash` / `bootx`). The stock script's watchdog/nboot/failover logic is incompatible with OpenWrt FIT images: `bootm` fails and the unit either boot-loops (Unit 1, documented in the model JSON) or drops to a silent U-Boot prompt and sits there indefinitely. Found months later on GS1900 ports lan6-8: powered, PHY linked, network stack never initializes, flat PoE draw — no remote control path left except serial. The model JSON's CRITICAL warnings were written after the first incident, but process gaps still let three more units go dark.

**Rules:**

1. **bootcmd MUST include a network fallback**: `run boot_openwrt; run boot_net` (semicolon, NOT `||` — semicolon doesn't depend on U-Boot operator support). If flash boot fails, the device still TFTP-tries. A bootcmd without a fallback is a dead end waiting to happen.
2. **Cold power-cycle verification before walking away**: after ANY U-Boot env write, cut power entirely (not just `reboot` — some env/boot errors only manifest from a cold start), watch the device come up fully (serial banner or network reachable), and only then call it done. "The write succeeded" ≠ "the device boots".
3. **Read back the env after writing**: `rdwr_boot_cfg` was broken (exit 255) on AP3915i variant 1 and returned empty on variant 2. An unreliable write path means the device may be running bootcmd defaults you never intended. Verify with `printenv` / read_all / fw_printenv and diff against what you meant to set.
4. **Hardware variants are different devices**: the two AP3915i variants ship different U-Boot builds with different default bootcmds (`run boot_flash` vs `bootx`) and different tool reliability. Never assume variant N's defaults from variant M's. Check per-unit before writing.
5. **Write env from stock firmware, not OpenWrt initramfs**: the OpenWrt DTS marks CFG partitions read-only; stock firmware's flashcp path is writable. If you must write from initramfs, install kmod-mtd-rw deliberately and know you're in brick-risk territory.
6. **No unit gets shelved without an inventory record**: if a device ends a session in ANY non-default state (env changed, half-flashed, bootloader-only, bricked), append it to `data/inventory.jsonl` immediately with the exact state and recovery path (e.g. "parked at U-Boot, 115200, fix bootcmd per model JSON"). Three AP3915i units had ZERO inventory entries — we only reconstructed what happened from the model JSON's warnings. A unit that goes silent with no record is indistinguishable from air.
7. **Strip known-bad args during env review**: e.g. `ubi.mtd=0` left in bootargs causes kernel UBI attach failure on OpenWrt. Review the full bootargs, not just bootcmd.
8. **Testbed ports must reflect reality**: a unit parked on a port with PoE disabled and no VLAN membership (lan8 was in both states) is invisible to every remote check. When shelving hardware on bench switches, verify the port would let you SEE the device if it spoke (PoE on, VLAN with L3, port map recorded).

## Escape-Hatch Discipline (before ANY destructive operation)

Motivating incident (2026-09-22, ap-lan2 / UNIT2): we ran `firstboot` on a
unit with exactly ONE working management door (blank-password SSH over v6).
The overlay was already marginal — dmesg showed `jffs2 ... 24 unchecked,
15 orphan` xattrs (captured, not acted on). The post-wipe jffs2 reformat plus
a bench power loss seconds after a config commit left the unit permanently
unmanageable: it boots, sends RAs, presents an SSH banner — and closes every
session at auth (zero working auth methods; keys and shadow state lost to
overlay replay). The escape hatches we might have reached for do not exist
on this species: NO reset button (no GPIO buttons in the DTS — OpenWrt
failsafe is unreachable), NO LuCI in stock images (:80 dead), TFTP fallback
never runs when flash-boot succeeds (0 RRQs against a verified server), and
the 2012-era U-Boot has no boot-counter/recovery logic. Seven bounded power
cycles: still dark. Serial console was the only remaining door — and it was
not attached. The same class already cost us lan3. Industry guidance (Cisco
OOB best practices, network change-rigor) says the same thing we learned the
hard way: verify EVERY access path before the change, and carry a
pre-checked rollback with no ambiguity.

**Rules:**

1. **Count the doors before you knock anything down.** Before `firstboot`,
   `sysupgrade`, env/bootloader writes, or any `uci commit` touching
   network/auth config: enumerate the INDEPENDENT ingress paths that will
   still work AFTER the change (key SSH, password SSH, LuCI, failsafe,
   TFTP fallback, serial). Fewer than two verified doors — or a change that
   destroys the only one — means STOP: attach the console first.
2. **Inventory the hatches per species, in the model JSON, before relying
   on them.** AP3915i: no reset button, no failsafe trigger, no LuCI in
   stock images, TFTP fallback only when flash-boot fails → serial is the
   only hatch. "Factory reset is lower-risk than reflashing" is a
   PER-DEVICE claim, never a universal one.
3. **Check overlay health before choosing the reset method.** `dmesg |
   grep -i jffs2` showing unchecked/orphan xattrs = marginal overlay. On a
   marginal overlay, `firstboot` (wipe + reformat-on-next-boot via the racy
   tmpfs→jffs2 switch) is the RISKIER option; `sysupgrade -n` (fresh image
   + deterministic fresh-overlay format) is the safer one. Never firstboot
   a dirty overlay, and never stack destructive operations on a sick unit.
4. **Unclean power during — or minutes after — overlay writes is a known
   corruption class** (documented OpenWrt regressions on ipq40xx and
   others: post-first-boot power cuts corrupt overlay files). Treat any
   such event as presumed-dirty: verify overlay health on the next boot
   before making further changes.
5. **Lottery cycling is not recovery.** Every dirty power-off deepens jffs2
   debris. Bound diagnostic cycles (≤2), then stop and use the
   deterministic hatch (console). If a "lucky boot" window opens, use it to
   FIX (flash/adopt immediately), not to poke.
6. **Fail fast in the tooling.** Assert pre-state before mutating: ROM auth
   audit (blank root + PasswordAuth on), overlay health, clean uci baseline
   (`uci revert` first). Gate commits on `uci get` VALUE readbacks, not
   textual `uci changes` diffs (staging debris from aborted runs survives
   SSH sessions in /tmp/.uci and poisons textual diffs; shapes differ
   across release families). Classify auth-death ("Remote closed" with the
   box alive) and STOP with a diagnosis instead of blind retries. Every
   stage owns its own preconditions and waits for its own readiness.
7. **Exercise hatches before you need them.** Periodically verify every
   door: console port map + serial reachability, failsafe procedure, TFTP
   lifeline with a positive-control fetch. An untested hatch is a rumor.
8. **Keep revert material local and verified.** Known-good image (sha
   verified at download time) + `sysupgrade -b` backup BEFORE any change.
   The internet is not guaranteed when you need the rollback image most.
9. **Package installs auto-start services.** `apk add dnsmasq` on the bench
   switch enabled a default-config DHCP service on the mgmt VLAN at next
   boot (rogue DHCP next to the real server). After ANY package install on
   network gear: check `/etc/init.d/<svc> enabled` and disable unless the
   service is intended. Keep the package; kill the service.

## Dark-Device Discovery Discipline (before verdicting "network-dead")

Motivating incident (2026-09-22): two AP3915i units sat FOUR MONTHS as
"stuck, serial-gated" while fully alive at operator-chosen static IPv4s and
EUI-64 IPv6 link-locals. The earlier session had every datum needed (source
MACs on the wire) and lacked only the methodology.

Rules:

1. **No negative without a positive control** (extends rule 11 above): prove
   the probe against a known-good host through the same path/interface in the
   same session before believing any "no answer".
2. **IPv6 before death**: derive `fe80::<EUI-64>` from ANY observed source
   MAC (split MAC, insert FFFE, XOR first byte 0x02) and ping6 it on the
   access VLAN. Linux/OpenWrt/network gear default to EUI-64 link-locals; a
   broken IPv4 config does not take these down. NDP `STALE` ≠ dead; the
   `router` flag means odhcpd is alive.
3. **v4 sweep order**: inventory archaeology for this MAC → the probe host's
   OWN interface subnets (the switch knew about 192.168.13.0/24 all along) →
   operator extras → RFC1918/common defaults.
4. **Passive patience**: listen 2-5 minutes on the VLAN interface (never
   `-i any` with VLAN filters). RAs/MLD/beacons repeat forever; the ~10s
   boot window is the loudest signal, not the only one.
5. **The only genuine serial-gated class**: zero frames EVER including the
   bootloader phase across a fresh PoE cycle. Anything that has emitted one
   frame has an IP-level attack surface.
6. **Zone-scoped v6 transport**: must be dialed FROM the on-link host —
   `DROPBEAR_PASSWORD=<pw> dbclient -y -y root@fe80::...%switch.100X`, with
   scripts piped via `sh -s` stdin (beats quoting through multi-hop SSH;
   `ssh -J` cannot dial zone-scoped targets; probe hosts may have broken
   openssh clients — dbclient is the reliable one).
7. **Password works but pubkey never does** → check `ls -ld /etc/dropbear`:
   non-root-owned or group-writable makes dropbear silently refuse ALL keys
   (image-build artifact, seen in the wild).

Tooling: `scripts/bench_discover.py` (ladder generator + control gate),
methodology: `docs/DARK-DEVICE-PLAYBOOK.md`,
session prompt: `prompts/bench-forensics-01-dark-device.md`,
history mining: `prompts/bench-forensics-02-session-archaeology.md`.

## Network-Gear Config Discipline (deadman switch before any commit+reload)

Motivating incident (2026-09-22, the GS1900 bench switch): a VLAN re-rig was
applied as one bundled command — `uci batch` writing `ports` as a single
space-joined STRING (the original config used uci LISTS), including a
rewrite of the MANAGEMENT VLAN (vlan1), followed by `uci commit network` +
`ubus call network reload` + `/etc/init.d/poe restart` — with no
verification between steps, no rollback path, and no out-of-band access.
The session died at the reload and the switch went dark (carrier up, no
L2/L3 response) with the suspect config COMMITTED. Recovery required
physical power-cycle, potentially failsafe mode.

**Rules:**

1. **Deadman switch first**: before any `uci commit network` + reload on a
   switch/router you only reach over the network, schedule a self-reboot —
   `nohup sh -c 'sleep 300 && reboot' >/dev/null 2>&1 &` — and cancel it
   (`kill` the sleep) only after re-verifying reachability. A wedged box
   then heals itself within 5 minutes instead of requiring physical access.
2. **One change, one verify, one step**: never bundle config write + commit
   + reload + service restart in a single command. When the session dies
   mid-bundle you cannot tell which stage killed it — and neither can the
   post-mortem.
3. **Diff `uci show <section>` against the known-good state BEFORE
   committing** — especially `ports`/list syntax. `set x.ports="a b c"`
   (string) and `add_list` entries (list) both look plausible and can behave
   differently in netifd. The management VLAN is the one config you never
   write blind.
4. **Prefer runtime-apply, verify, THEN commit**: apply the change via
   runtime commands (or commit + reload behind the deadman), prove
   reachability survived, and only then let the config persist. Committing
   before proving is how a transient wedge becomes a boot-time condition.
5. **Know the failsafe door BEFORE you need it** — button location, the
   ~2s LED window, the failsafe IP (192.168.1.1), and what the overlay
   carries that `firstboot` would destroy (e.g. the realtek-poe fork
   binaries on the GS1900). Failsafe + `mount_root` + surgical edit beats
   firstboot whenever the overlay holds irreplaceable bits.
6. **Detach long/mid-flight device commands** from your SSH session
   (`nohup ... &` with output to a file) so a client timeout cannot
   SIGKILL a half-applied sequence.

## AP3915i No-Serial Flash: The Proven Recipe and Its Traps

**The proven tuple (validated end-to-end 2026-09-21, lan4 unit, zero serial)**: OpenWrt **24.10.2** + `bootcmd=run boot_openwrt; run boot_net` + `WATCHDOG_COUNT=0`/`WATCHDOG_LIMIT=0` + `ubi.mtd=0` stripped from bootargs/static_bootargs + CFG1-only writes (CFG2 stays pristine stock as the last resort) + a per-port TFTP server on the switch for the fallback tail.

**Rules:**

1. **The semicolon fallback tail only catches commands that RETURN.** A sourced script that ends in `reset` (the stock `boot_kernel` script behind `run boot_flash`/`bootx`) never falls through — the unit wedges in the stock watchdog loop regardless of what follows the semicolon. This is the May 2026 "Critical Error" from SESSION-WRITEUP.md, and it happened AGAIN in September 2026 despite the lesson being on disk. The tail is a safety net for failing *commands*, not for *scripts that reboot*.
2. **Flash-boot is kernel-version-sensitive on this 2012 U-Boot family**: 6.12 images (OpenWrt 25.12.x) boot fine via `tftpboot`+`bootm` but fail via `sf read`+`bootm`; 6.6 images (24.10.x) flash-boot reliably. FIT forensics (gzip, same load/entry, same structure) do NOT explain it — diagnosing the real cause needs serial. Until then: flash-boot = 24.10.x only.
3. **Never gate on `$?` behind a pipe**: `cmd | tail -2; echo $?` reports *tail's* exit code. This faked two success gates (apk and opkg installs that had actually failed) and cost hours of blind debugging. Use unpiped exit codes or content/hash gates.
4. **Package manager era map**: kmods live at `downloads.openwrt.org/releases/<v>/targets/<target>/generic/kmods/<kernel-hash>/` (NOT the arch feed). 24.10 = opkg: `opkg install --force-depends` on initramfs (kernel pkg absent from the status db). 25.x = apk: `apk add --allow-untrusted --force-non-repository` for local packages on tmpfs roots.
5. **Initramfs session hygiene**: staged `/tmp` files die with every reboot (re-stage after each cycle); every initramfs boot regenerates dropbear host keys (`ssh-keygen -R <alias>` between sessions); flash-rooted boots stabilize keys via the persistent overlay.
6. **Runtime VLAN interfaces sit in no firewall zone** → fw4 silently drops unsolicited inbound UDP: TFTP/DHCP servers on those VLANs never receive requests. Fix: `nft insert rule inet fw4 input iifname "switch.10*" accept` (runtime; vanishes on switch reboot).
7. **Stock service-shell transfers** (admin/new2day + legacy SSH algos): `tftp -g -r file 192.168.1.2` works once rule 6 is applied; the fallback is printf-octal-push over expect — remember **Tcl interprets `\OOO` escapes in double-quoted sends** (double the backslashes or your nulls vanish into the tty).
8. **CFG block format** (reverse-engineered, trusted): CRC32-LE over bytes[5:], byte4=0x01 active, bytes[5:]=null-separated KEY=VALUE, 0xFF pad to 65536. Partial-file writes are legal: unwritten tail of the erased block stays 0xFF — push only the env payload (~1.5KB), verify with a full-64K readback md5.
9. **The stock boot script arms a 34-second hardware watchdog** before `nboot` (QCA WDT @ 0xb017000, bite from `dis_wdt0_bite_time=0x0fffffff`). Stock firmware services it; OpenWrt's early boot races it — that race, not the script itself, is the reset loop. `WATCHDOG_DISABLE` (nonzero) skips arming. The script lives in BootPRI's EMBEDDED DEFAULT ENV (readable: `dd if=/dev/mtd4 | strings`), ends at an interactive shell ("watchdog might trigger"), and only runs `saveenv`×2 (mirroring CFG2) when `WATCHDOG_LIMIT≠0`.
10. **Flash-boot capability is ENV-IDENTITY-DEPENDENT — not fixed hardware (#61 PROVEN 2026-09-23)**: a "run boot_net-dependent" unit (could not sf-read-flash-boot ANY image) became flash-boot-capable after ONLY its CFG1 `ver`/`CURR_VER` strings were changed to the 2022-primary build identity (2-key edit, full-64K readback gate, TFTP-down power-cycle test: flash boot ~83s, zero RRQs). Mechanism refined from BootPRI env+script extraction: the boot script itself does NOT branch on these keys (CURR_VER is write-only, set when DEFAULT_SETTING=1) — leading theory is bootloader env-ACCEPTANCE gating: a CFG1 `ver` mismatching the running bootloader's identity falls back to the embedded default env (`bootcmd=bootx` → stock script → the documented watchdog wedges), a matching identity honors CFG1 (custom bootcmd runs). Full analysis: data/ap3915i-session-artifacts/bootpri-analysis/selector-mechanism-research.md (local). Either way the FIELD REPAIR is proven: 2-key CFG edit; keep CFG2 pristine as last resort. Write path trap: under OpenWrt the MTD numbering SHIFTS vs stock (CFG1 = mtd0 under OpenWrt, mtd1 under stock) — always resolve by `/proc/mtd` NAME, never by number; `mtd-rw.ko` needs `mtdcopy=1 i_want_a_brick=1` and then plain `mtd write ... CFG1` works.
11. **Positive-control every probe before trusting its negatives**: validate ping6/nc/grep patterns/binutils against a known-good target first. Tonight's casualties of skipped controls: an unvalidated ping6 methodology (150-attempt race interpreted as device silence), grep patterns that matched nothing real, and three "confirmed boot @5s" readings that were lingering pre-reboot sessions. A probe's negative result is only evidence if the probe provably works.

## Reset Failsafe Discipline (the ap-lan2 auth-dead incident, 2026-09-22)

Motivating incident: a bench adoption ran `firstboot` on ap-lan2 (AP3915i UNIT2 — healthy, SSH-able, both auth paths verified). The reset left the jffs2 overlay dirty (dmesg on recovery: `jffs2_build_xattr_subsystem ... 24 unchecked, 15 orphan` — a known artifact of interrupted/partial overlay writes; the kernel repairs these lazily at mount). The next boots raced the mount-time jffs2 replay: on some boots replay completed (unit healthy), on others it hung before `/etc` became writable — dropbear was listening, TCP:22 accepted, but with no writable `/etc` it had no host keys and closed every session at auth (`Remote closed the connection`). The unit sat ~45 min "auth-dead", was recorded UNMANAGEABLE ("needs console"), and was revived by a single PoE power cycle (replay completed, self-healed). Verified same evening: adopted (keys + known password + static IP), then survived BOTH a graceful reboot and a cold PoE cycle. Evidence: `data/bench/ap-lan2/20260922-recovery/`.

**Rules:**

1. **`firstboot` is a brick-class operation — treat it exactly like flashing.** Before ANY remote firstboot, arm the full recovery envelope: (a) rom-audit passed (blank root + PasswordAuth in ROM), (b) a KNOWN root password set and verified, (c) SSH keys pushed and BOTH auth paths verified, (d) per-VLAN TFTP lifeline armed, (e) a detached aliveness recorder running. The envelope must exist BEFORE the reset, not after. A reset you cannot recover from is a reset you do not run.
2. **Never firstboot onto a possibly-dirty overlay.** If a prior adopt/reset aborted mid-flow, check `dmesg | grep -i 'xattr\|jffs2'` for `unchecked/orphan` counts and let a full boot complete the replay before resetting again. Double-firstboot = dirty overlay = nondeterministic auth-dead boots.
3. **`Remote closed the connection` with TCP:22 open + RAs alive is a dropbear boot-state failure** (host keys / unwritable `/etc`) — NOT locked root, NOT a network fault, NOT necessarily permanent. It is often boot-nondeterministic: one deliberate PoE power cycle frequently cures it (jffs2 replay retries). NEVER verdict a unit "unmanageable / needs console" without at least one recorded power cycle + retry window.
4. **The `run boot_openwrt; run boot_net` TFTP tail only fires when FLASH boot fails.** A unit that flash-boots fine never enters `boot_net` — proven live during this incident (server armed and listening, zero RRQs). TFTP lifelines protect against flash/bootloader failures, NOT userspace auth failures. For userspace-dead units the recovery ladder is: v6 link-local dbclient → wrong-IP check (`ip neigh` on the switch — the unit may have moved off the address you're probing) → LuCI/uhttpd on :80 if the image has it → PoE cycle → serial.
5. **A stale worst-case verdict in a registry is itself a hazard.** places.json said UNMANAGEABLE for hours after the unit had been revived and adopted — the next agent would have skipped cheap recovery. Update registries the moment state changes; recovery notes must carry timestamps and evidence paths.
6. **Know which auth channels are config-independent**: v6 link-local + dbclient from the switch works no matter what `network.lan` says; `ip neigh` on the VLAN reveals the unit's actual v4; uhttpd/LuCI (:80) is a third door on images that include it. Verify at least two channels before declaring access lost.
7. **uci staging debris**: uncommitted changes live in `/tmp/.uci` (RAM: survives SSH sessions, dies at reboot) and `uci show` displays the MERGED (staged+committed) view. After any aborted uci flow, check `uci changes` and revert debris before staging again — or exact-diff guards will refuse legitimate commits.
8. **Detached daemons on BusyBox**: `nohup cmd &` over ssh DIES when the session closes — use `setsid cmd &`. There is no `timeout` applet; guard hangs from the Mac side. Anything staged in `/tmp` (recorders, TFTP roots, nft rules) is runtime-only and dies on switch reboot — re-arm and say so in the notes.

## Bench operations rules (2026-09-25)

Hardware-touching bench work now has its own rulebook in ~/conwrt-bench: AGENTS.md (hard rules incl. the sops-ciphertext auth trap) + docs/BENCH-CANON.md (index) + docs/BENCH-PLAYBOOK.md (recipes). Read the bench AGENTS.md before operating either GS1900 or any DUT on the bench network. Labgrid specifics (coordinator, exporter fleet, reservation queueing, exclusion domains, trusted-network model) live in the same repo at `docs/labgrid-coordination.md` — updated 2026-10-14 as the org-wide canon; use `LG_COORDINATOR` (native) and queue with `reserve --wait` rather than poll-acquire.

## Rogue-DHCP Discipline — exactly one DHCP/RA authority per broadcast domain (2026-09-28)

The house network has a hard production/lab boundary (design, enforcement, incident record: `docs/NETWORK-SEGMENTATION.md` + issue #28). Authority map — anything else that answers a DHCPDISCOVER or emits an RA on these segments is a rogue:

| Segment | Sole DHCP/RA authority |
|---|---|
| House LAN VLAN 13 (production WiFi + servers; ERX eth3 chain) | ERX dnsmasq/odhcpd 192.168.13.1 |
| Lab island VLAN 12 (ERX eth1+eth4: stock GS1900 at .12.3, ER6P rig at .12.4, + attached DUTs) | ERX dhcp.lab 192.168.12.1 |
| Bench DUT VLANs 100N (OpenWrt GS1900 bays lan2-8) | bench switch per-VLAN dnsmasq |

1. **Fresh OpenWrt is an armed rogue** — default images run DHCP + RA on br-lan. Before a device shares ANY segment: `dhcp.lan.ignore='1'`, `dhcp.lan.ra='disabled'`, `dhcp.lan.dhcpv6='disabled'` → commit, restart dnsmasq/odhcpd, READ BACK values. This class poisoned the house WiFi 2026-05-23 (docs/gotchas.md) and twice on 2026-09-28 (two AP3915i serving stale bench scopes, issue #28).
2. **Automation bakes it in**: sysupgrade overlays keep injecting `dhcp.lan.ignore=1` (scripts/profile/overlay.py) for devices destined for any shared or management segment. Never regress this.
3. **A test needing a DHCP server gets an isolated VLAN** (bench DUT-bay 100N pattern) — never a shared, management, or production segment. One VLAN, one server, owned by the segment owner above.
4. **Never attach a DUT to ERX eth3** (production chain: house AP + servers). ERX eth1/eth2/eth4 terminate on isolated lab VLANs by design; GS1900 DUT bays are the sanctioned attachment point.
5. **After any package install on network gear**, verify dnsmasq/odhcpd did not auto-start serving (Escape-Hatch rule 9 — the `apk add dnsmasq` lesson).
6. **Detection when suspicious is mandatory**: on the ERX, any `Drop-Lab-Rogue-*` counter/log hit means a rogue is transmitting on a lab VLAN — locate it (`tcpdump -i br-lan.12 -n 'udp src port 67'`) and quiet it before continuing. Every DHCP OFFER must be accountable to the segment's authority above.

## Lab Single Source of Truth — conwrt-bench (ADR-0005)

All lab hardware state — devices, topology, labgrid places, and per-device
owner policies — lives in the **private repo `Amperstrand/conwrt-bench`**
(`CONWRT_BENCH`, ADR-0005, 2026-09-28). This public `conwrt` repository is
species-level and does NOT own hardware state: never put unit MACs, serials,
bench IPs, serial-port paths, or credentials in `conwrt`.

**Retired registries (do not write):** `Amperstrand/conwrt-lab` (archived,
read-only) and `data/lab.yaml` were retired as duplicate registries on
2026-09-28 (ADR-0005). Do not update `data/lab.yaml` or commit to `conwrt-lab`.

Rules for code and agents in this repo:

1. **Read the device dossier BEFORE the first write to a device.** Open
   `$CONWRT_BENCH/registry/devices/<id>.yaml` before touching or changing any
   unit — dossiers carry per-device owner policies (for example, no persistent
   changes on designated infrastructure units).
2. **Never hardcode device IPs, MACs, or serial-port paths.** Resolve unit
   details from `$CONWRT_BENCH/registry/devices/<id>.yaml` or a labgrid place.
3. **Access hardware through labgrid places** (coordinator `ai-legion:20408`,
   `LG_COORDINATOR`): `labgrid-client -p <place> ssh|console|power`.
   Acquire/release (or `reserve --wait`) for exclusivity during tests.
   Coordinator places are derived from `$CONWRT_BENCH/labgrid/seed.yaml` and
   converged via `tools/labgrid-sync.py` — never hand-edit places on the
   coordinator.
4. **State changes end with a dossier commit and push in `conwrt-bench` in the
   same session.** After changing a unit (flashed, moved, adopted, recovered),
   update `$CONWRT_BENCH/registry/devices/<id>.yaml` (`history:` newest first,
   `last_seen:` refreshed), run `tools/validate.sh`, commit, and push in the
   same session. Fetch before starting; reconcile drift by merging — **never
   rebase or force-push** `conwrt-bench`.
5. **When surprised, reconcile first.** Check live hardware and coordinator
   state against the bench registry (`tools/inventory-sweep.sh` and
   `tools/labgrid-sync.py --check` in `$CONWRT_BENCH`) to catch dead devices,
   switch reboots, and place drift before acting.
6. **`data/inventory.jsonl` is an append-only local evidence log, never state
   or SSOT.**

Env: `CONWRT_BENCH` (`Amperstrand/conwrt-bench` checkout).

## ERX dnsmasq Guard — MANDATORY before any dhcp config change (2026-09-28)

**Incident**: anonymous `uci add dhcp host` sections duplicated named sections →
dnsmasq treated duplicate dhcp-host lines as FATAL → crash-looped → **house-wide
DNS+DHCP outage** (WiFi users lost internet). The ERX is a single point of failure.

**Rules:**
1. **NEVER use `uci add dhcp host`** — always use named sections:
   `uci set dhcp.HOSTNAME=host; uci set dhcp.HOSTNAME.mac=...` (idempotent).
2. **Run `python3 scripts/erx_dhcp_guard.py validate` BEFORE any
   `uci commit dhcp` + dnsmasq restart.** It catches duplicate MACs/IPs that
   would crash dnsmasq. Non-zero exit = DO NOT RESTART.
3. **Run `erx_dhcp_guard.py check`** after any dhcp change to confirm
   dnsmasq survived. A cron job on ai-legion monitors this every 5 minutes
   and logs CRITICAL if unhealthy.
4. If dnsmasq crashes: the fix is to find the duplicate with `erx_dhcp_guard.py
   validate`, delete the offending anonymous section (`uci delete dhcp.@host[N]`),
   commit, restart.

## Review Feedback Must Be Dispositioned, Never Dropped

A PR is not done when it merges — it is done when every reviewer finding on it
(Codex, Copilot, or human) has a disposition: fixed in code, replied-to with
evidence, or tracked in an issue. Merging with unreplied findings creates
silent review debt (PR #36 shipped three unaddressed Codex/P1/P2 findings this
way; PRs #67/#81/#36 were later audited to clean it up).

- Before merging, answer every inline review thread; react 👍 to findings you
  are addressing so reviewers can see acknowledgment.
- Findings that cannot be fixed in code (hardware-gated, needs research) get a
  tracking issue with the thread permalink, current file:line, severity, and
  next action — a deferral with no destination is a blocker, not a pass.
- Body-only review findings (no inline thread) count too — parse review bodies
  for P0/P1/P2/P3 markers. (#478: the P0/P1/P2-only prescription silently
  dropped P3 findings from the sweep; a P3 still gets a disposition — even
  if it is just a one-line "tracked in #N".)
- Unaddressed feedback on already-merged PRs is audited with the
  `pr-review-audit` skill (runbook + fleet scan + kanban in the private repo
  `Amperstrand/pr-review-audit`). Never re-litigate from memory: re-locate
  each finding at current HEAD before classifying it.
- `gh pr review` on this host (gh 2.45.0) does not say whether a review was
  created: it printed an error for a review that exists (#938) and nothing for
  one it created (#924). After any `gh pr review`, read the list back and match
  on id, state and body length —
  `gh api repos/Amperstrand/conwrt/pulls/<n>/reviews --jq '.[] | [.id, .state, .submitted_at, (.body | length)] | @tsv'`
  — and never retry on the CLI's text alone (#965).
- `gh issue view` on this host (gh 2.45.0) fails the way `gh pr edit` does: exit 1
  on a GraphQL query for Projects (classic), and nothing on stdout (#1362).
  Read an issue with
  `gh api repos/Amperstrand/conwrt/issues/<n> --jq '{title, state, body}'`.

### Pre-merge gate: EVERY automated-review finding gets an explicit response (2026-10-20)

Before a PR merges, every Codex (or other bot) finding **across the PR's
review history** — including findings raised on earlier heads, re-located
at the final head — must be closed by exactly one of:

1. **fixed as part of this merge** (name the commit), or
2. **lifted out** to a follow-up PR/issue (linked — a deferral with no
   destination is a blocker, not a pass), or
3. **refuted with evidence in-thread** (never silently dropped).

A 👍 reaction is acknowledgment, not a disposition — pair it with the fix,
link, or refutation that closes the finding. A 👎 must carry its evidence
comment.

Rationale: the 2026-10-19 fleet scan found **314 merged PRs across
Amperstrand/OpenTollGate carrying never-answered bot findings** — every
one of them merged through review rounds whose feedback was simply never
read. The audit campaign of 2026-10-19/20 cleared the top tier (16 PRs,
~310 threads dispositioned; reports in `Amperstrand/pr-review-audit`,
batches `d7ae193`..`80c9d12` + tail batches) and the `pr-review-audit`
skill remains the sweep path for anything that slips this gate.

## Rogue-DHCP Discipline — never ship or deploy a competing DHCP server (2026-09-28)

conwrt flashes devices that land on shared bench and house segments. The authority map and enforcement live in conwrt-bench (`docs/NETWORK-SEGMENTATION.md`, issue #28): house LAN VLAN 13 and lab island VLAN 12 are served by the ERX ONLY; bench DUT VLANs 100N are served by the bench switch ONLY.

1. **Fresh OpenWrt is an armed rogue** (dnsmasq DHCP + odhcpd RA on by default). Any flow leaving a device on a shared or management segment must set `dhcp.lan.ignore='1'`, `dhcp.lan.ra='disabled'`, `dhcp.lan.dhcpv6='disabled'` — commit, restart, read back.
2. **Keep baking it into firmware**: the sysupgrade overlay flow (scripts/profile/overlay.py) must keep injecting `dhcp.lan.ignore=1`. Removing that injection is a regression that can poison the production house WiFi — it has happened (2026-05-23 and 2026-09-28; conwrt-bench issue #28).
3. **A use case that genuinely needs a DHCP server** (captive portal, tollgate AP, router-mode tests) deploys onto an isolated VLAN/DUT bay, never a shared segment.
4. **Never target or cable a DUT onto ERX eth3** (production). Use bench DUT bays.
5. After package installs on any managed device, verify dnsmasq/odhcpd did not auto-start serving.

## One Route Writer (2026-12-25)

A box gets ONE process that decides which uplink carries a packet and
writes routes, marks or metrics for it: `conwrt multiwan` (the evaluated
backend), `pbr`, or the nr7101 failover role. The audit gate in #1297 / #100
S2 says so, and the MT3000 showed why: `mt3000-ssid-gate` probed uplinks and
demoted routes beside mwan3 for two days on the unit that carried the house.
Full record: `docs/lessons/2026-12-25-mt3000-uplink-gate.md`.

1. **Before adding a probe, a metric change or a mark to a preset, name the
   existing writer that owns the decision.** If there is one, the new code
   is a consumer: it reads the writer's state and acts on something outside
   the dataplane (an SSID, a price, a log line). Entitlement, quota, cost
   policy, the management SSID and payments stay out of the dataplane.
2. **Never derive a demotion target from state the daemon may have written.**
   Read a route metric back from the table this daemon demoted and the metric
   ratchets on every poll. Configuration is the base; a live value that
   differs from it is logged once, not chased.
3. **A "not yet decided" state gets a deadline.** `up`, `down` and
   `unknown` is not a complete design: an uplink alternating good and bad
   stays `unknown` forever. Resolve it to the safe side after a bounded
   number of observations.
4. **A firewall zone is applied when fw4 loads, not when UCI is committed.**
   After changing zone membership, reload the firewall and read the device
   set back (`nft list chain inet fw4 forward`), then verify from a client.
   Router-side checks passing while a LAN client gets nothing is this.
5. **The policy writer steers the router's own traffic too.** A measurement
   bound to an uplink that is not the policy's first choice is dropped. Pause
   the writer, measure, start it again and confirm its rules are back; or
   read the writer's own status. Scope a test blackhole to the probe targets,
   never to the interface.

## Test Doubles Must Remember Writes (2026-12-25)

The gate's first harness faked `ip` with a logger. The daemon had a P1: it
re-read the metric of the route it had demoted itself, so every poll while an
uplink was down raised the metric again and failback restored the ratcheted
value. The stub printed each command and forgot it, so the tests proved the
commands were issued and never saw their effect compound. An independent
review found it; no test did. It was on master and on the live unit for two
days.

1. **A fake of a stateful command keeps the state.** A route table remembers
   `replace` and `del`; a UCI fake remembers `set`. Assert on the state after
   the run, not only on the calls made during it.
2. **Re-introduce the bug once and confirm the test goes red** before trusting
   the test that is meant to catch it.
3. **Embedded shell bodies carry quote parity.** The parity harness joins
   lines by single-quote parity; one apostrophe in a comment inside an
   embedded daemon body breaks tokenization.

## Multi-Agent Coordination on the Shared Host (the 2026-10-13 collisions)

Motivating incidents (two AI sessions sharing one checkout and one Linux
host, 2026-10-12/13): (1) session A switched git branches mid-flight while
session B was committing — B's commits silently landed on local `master`,
exactly the "polluted local master" state the branching rule above forbids,
caused this time by structure, not sloppiness; (2) both sessions' QEMU test
VMs wanted host port 2222 — the loser got 30 cascading fixture errors with
no culprit named; (3) while diagnosing (2), session B ran
`pkill -f "qemu-system-x86_64.*hostfwd"` and killed session A's live
tollgate VM (recoverable only because it ran snapshot-mode with a boot
script), and the same pattern self-matched B's own shell and hung it.

Rules — prefer structure that makes collisions impossible over rules that
merely discourage them:

1. **One worktree per session. The main checkout is a read-only hub.** Never
   commit from the shared checkout; create
   `git worktree add ../conwrt-<session> -b <session>/feat-x origin/master`
   (or run `scripts/dev-session.sh start <name>`, which also registers the
   session and writes a worktree-local `.cargo/config.toml` so cargo
   targets stay inside the lane even when the host has a global
   `~/.cargo/config.toml` target-dir pin). Worktrees share the object
   store and remotes; each has its own HEAD/index/files, so branch
   switches cannot collide. The stash stack is the one piece of per-lane
   state this does not isolate (rule 6).
2. **Kill only what you own.** Every background process an agent starts
   (QEMU, TFTP, recorders, daemons) writes its PID to a session-scoped
   pidfile dir (`/tmp/opencode/<session>/pids/` or a per-session tmp dir).
   Teardown kills only PIDs read from YOUR pidfiles, after a
   `/proc/<pid>/cmdline` sanity check. **`pkill`/`killall` by pattern is
   FORBIDDEN on this host** — other sessions' processes are indistinguishable
   in `ps`, and `pkill -f` matches your own shell's command line.
3. **Ports are claimed, not assumed.** Long-lived listeners must take their
   port from an env var (`CONWRT_VM_SESSION_PORT`, `CONWRT_VM_FLASH_PORT`,
   …) so a colliding session can shift, and must fail fast with the holder
   named (`ss -tlnp` hint) instead of cascading errors. Check
   `data/active-sessions.jsonl` before claiming. The VM fixture's other
   shared paths are a variable or per-session (#1389): its hostfwd binds
   `CONWRT_VM_HOSTFWD_BIND` (`127.0.0.1`; `0.0.0.0` only for a run that needs
   the forward from off-host), its prebake packages go to
   `CONWRT_VM_PREBAKE_DIR` (absolute) or a directory of the session's own,
   and its image mount point is always the session's own.
4. **Claim before you code.** Branch names carry the owner
   (`<session>/feat-x`), the PR opens (draft) before the work starts, and
   `scripts/dev-session.sh` appends `{session, worktree, ports, areas}` to
   the gitignored `data/active-sessions.jsonl` ledger; change a lane's row
   with `scripts/dev-session.sh note <name> key=value`, never by hand
   (#988). Starting a lane for an issue, pass `--issue <n>` so the claim
   is in the row (#1346). Before starting work on an issue, run
   `scripts/dev-session.sh claims <n>` — it reads the live ledger rows and
   the open PRs that reference the issue in one command. Before starting
   work in an area, check `gh pr list` and the ledger — overlapping streams are
   a coordination failure even when git itself merges cleanly.
5. **Expect master to move at machine speed.** Sibling agents merge PRs in
   minutes. Fetch immediately before merging, rebase instead of resolving
   surprise conflicts by hand, and never assume the merge-result you tested
   locally is still current an hour later.
6. **No `git stash` in a shared checkout set.** The stash stack
   (`refs/stash`) is one per repository and every worktree sees it: a lane
   that runs `git stash pop` takes the top entry whoever made it. On
   2026-12-08 a lane that set its own work aside got back another lane's
   entry (an lpac patch and eSIM helper edits from 2026-12-03). It was put
   back byte for byte, but for a moment one lane held four files that were
   not its own, one commit away from riding along in an unrelated PR (the
   PR #119 class). To set work aside inside a lane: commit to the lane
   branch (`git commit -m "wip"`), or `git diff > /tmp/<lane>/wip.patch`
   plus a copy of the untracked files. To clean a lane: `git checkout --
   <own paths>` and `git clean -n` first, both scoped to own paths. If a
   foreign stash entry turns up in a lane: `git stash list` before and
   after, restore it with `git stash store`, and say so in the handoff.

## D-Link Recovery Flashing: One-Request Server, Slow Dual-Image Boots, Stale Keys (2026-10-14/15)

Paid for twice in one session (both dark x1860s, plus the Sept #91 saga).
Full evidence matrix: `models/dlink-covr-x1860-a1.json` bench_observations
(PR #198) and the bench registry dossiers.

1. **Never GET the recovery page before uploading.** The U-Boot recovery
   httpd (uIP stack) serves exactly ONE HTTP request, then RSTs every new
   SYN. Probe arming by ARP only (`ip neigh` for 192.168.0.1, model-wide
   soft MAC) — any curl of the page burns the window and costs a
   power-cycle.
2. **Upload with a real Chromium** (headless Playwright, local form so the
   multipart POST is the first request) — but know the limits: the
   2026-10-14 matrix showed even a byte-perfect Chromium POST can produce
   accepted-but-no-boot. The client was never the #91 variable; suspect
   flash-write or dual-image timing. Never blame the client without a pcap.
3. **The COVR dual-image boot takes 15–20+ minutes** (main→backup copy +
   double reboot). "5+ minutes" in the recipe is wrong; do not declare a
   flash failed before ~25 min of silence.
4. **ASU profile names use DASHES in the model part** —
   `dlink_covr-x1860-a1`, not the all-underscore registry form. The
   underscore form returns HTTP 400 "Unsupported profile" and costs a
   build cycle. Check `openwrt.profile` in the model JSON (or the
   conwrt-image crate's golden filename logic).
5. **Baked dropbear keys go stale.** A parked unit flashed with an old
   ASU image boots fine but locks you out (the key belonged to a
   decommissioned host). Rebuild via ASU with the CURRENT fleet key
   before flashing anything that has been dark — case-sealed, no-serial
   units have no second door.

## Recovery Management Plane: v6-first (2026-11-11)

Motivating session: the MF286D Rust-recovery dogfood (#685). IPv4 burned
~90 minutes across FIVE independent failure modes while the IPv6
link-local door worked through every one of them. The v4 modes, so future
sessions recognize them instantly:

1. **Stale flash-rig routes**: the bench host carried `192.168.1.0/24`
   connected routes on FOUR DUT VLANs (leftover recovery-rig IPs). The
   kernel routes fresh-image traffic out the WRONG bay; replies return on
   the right one and die at rp_filter. Symptom: ARP resolves, v6 works,
   v4 ICMP/TCP silent. `ip route get <ip>` names the winning egress.
2. **ARP/PHY post-flash blindness**: carrier solid, zero frames (the
   documented species PHY wedge) — ping says dead, the device is up.
3. **Fresh-image default-IP roulette**: every flash lands on some default
   (`192.168.1.1`, `192.168.0.1`, calibration IPs) — do not chase it.
4. **`netmask` migration trap**: `uci set network.lan.netmask=255.255.255.0`
   on 22.03 migrates to a `/32` on 25.12. ALWAYS set
   `network.lan.ipaddr=<ip>/24` (CIDR) and delete bare netmask.
5. **Host-key churn**: every full flash regenerates dropbear keys
   (`ssh-keygen -R` between sessions; `-o StrictHostKeyChecking=accept-new`).

**The v6-first ladder (the door that always works):**
- Every OpenWrt device answers on `fe80::<EUI-64 of any observed MAC>`
   from boot — derive it: split MAC, insert FFFE, XOR bit 1 of first byte.
- Zone-scoped v6 must be dialed FROM THE ON-LINK HOST — on the bench
   that is the switch: `dbclient -y -y root@fe80::…%switch.<VLAN>`.
   Use it to: prove life past a PHY wedge, quiet rogue DHCP, set the
   management IP (CIDR), install the SSH key. THEN switch to v4 as a
   convenience.
- Management subnets: non-default (e.g. 192.168.34/24 per DUT), never
   192.168.1.x — every flash rig in the building squats there.

**Post-flash adoption sequence** (in this order, each read back):
`dhcp.lan.ignore=1` + ra/dhcpv6 disabled (rogue-DHCP discipline) →
`network.lan.ipaddr=<ip>/24` → SSH key → hostname. This is the
`conwrt adopt` command-to-be (issue filed 2026-11-11).

**LED patterns lie; dmesg doesn't.** "It keeps power-cycling" on the
MF286D was the MODEM's USB crash-loop (qmi_wwan register/unregister
every ~90s in dmesg) — the router was up the whole time. Check dmesg
for USB cycles before believing a reboot loop. That modem crash-loop
class (QMI service dead + AT alive in ~80s windows + loop survives
router reflash AND cold power) = persistent modem-side corruption;
the repair path is EFS/NV restore from the B12 corpus or modem firmware
reflash — not more router-side recovery.

**Fences are claimed resources.** The device-2 lane's fence ran under a
keepalive supervisor that re-armed within seconds of a kill — stop the
KEEPALIVE first (cmdline sanity-check both), and expect the
`conwrt blankdl fence` flash-mutex to catch stragglers.

## D-Link COVR-C1200 A1 Recovery: Not the One-Request Class (2026-12-18)

The five rules above describe the COVR-X1860's uIP server. The C1200 (ath79,
QCA9563, 16 MB NOR) runs the GPL's tinytcp recovery server, and those rules
are wrong for it in four places. Runbook: `docs/DLINK-C1200-RECOVERY-FLASH.md`.

1. **Requests are cheap; uploads are not.** The server takes any number of
   page loads, probes and resets in a session. It takes **one**
   `POST /upgrade.cgi`: a second one — after an interrupted upload too — is
   answered with "Firmware Invalid" and writes nothing. Every retry starts
   with a power-cycle. `conwrt recovery-flash` keeps a session marker and
   refuses the second upload until `--ack-power-cycled`.
2. **The image is `factory.bin`** (envelope `SHRS`): never `recovery.bin`,
   never an image for the MT7621/NAND COVR units.
3. **The upload alone does not flash.** The write starts when the session
   closes with the accepted image — any packet on the upload connection
   after the loader's FIN, or a request whose FIN rides in the same segment
   on a new connection. After an accepted upload, never close the upload
   connection "to clean up": that close is a trigger nobody is watching.
4. **Boot is about 2.5 minutes**, not 25: the unit goes dark a second after
   the trigger and answers about 150 s later.
5. **The first hardware run of `conwrt recovery-flash` is still pending.**
   What flashed the unit is a paced raw-socket uploader; the command is
   proven against a loopback stand-in of the GPL state machine. Rehearse
   with `--dry-run` and treat the first run on a unit as an experiment.

## MF286D modem crash-loop: the stabilization move (2026-11-11)

When device-1's modem is in the post-v8 crash loop (QMI-dead, AT-alive
in windows, module resets every 40-200 s from BELOW Linux — no kernel
panic line, subsys stays ONLINE, reset is SBL/watchdog-level):

1. **Stabilize FIRST, repair with the time bought**: with the modem
   enumerated, `qmicli -d /dev/cdc-wdm0 --dms-set-operating-mode=low-power`
   parks the baseband — the escalation trigger disappears. It can take
   TWO tries (first SET may land as the crash hits; first read-back may
   still say online while the transition is in flight). Verify: mode
   reads low-power, uptime climbs past 200 s, the router's
   `dmesg | grep -c "qmi_wwan.*register"` counter FREEZES.
2. **The loop is runtime-only**: stabilization is lost on reboot/power
   cycle — the EFS corruption replays. Re-apply after any reset.
3. **What stays alive in low-power**: ADB (root), QMI CTL/DMS/WDS reads;
   UIM/NAS stay dead (the EFS-dependent services). AT answers. adb
   pull/shell work without window-racing.
4. **The reset chain, mapped**: kernel log silent since ~27 s of boot →
   death at 40-200 s → no "Restarting system" line (not a Linux reboot;
   `/dev/rebooterdev`-based `reboot-daemon`/`diagrebootapp` are DIAG-
   commanded servants, not the trigger). The trigger is the baseband
   never completing init (EFS corruption class) → SBL/watchdog reset.
5. **Do NOT read mtd1/mtd2 on the modem** (species-proven crasher,
   community-confirmed); DIAG port has never been alive on unit 1
   (ttyUSB0 silent since day one) — qfenix/DIAG EFS paths are dead ends
   HERE even though the research docs describe them.

## Long-Running Remote Work Dies With Its Pane (2026-10-14)

Herdr panes churn (operator closes tabs, sessions restart). Anything
started as a pane background job — builds, watchers, tunnels, pcaps —
dies with it, usually silently. Rules: stage work as ON-DISK launcher
scripts (`/tmp/*.sh`) started with `setsid nohup … < /dev/null &`, write
logs to files, and have supervisors/tunnels re-established by idempotent
launchers rather than trusted to survive. If a log file "was never
created", that is this rule, not a mystery.
## Worktree Lifecycle and Disk Reaping (2026-10-15)

A full disk is a shared-host outage: every lane's tooling dies at ENOSPC
before commands execute (2026-10-15 incident — `conwrt-esp32` mid-PR lost
its shell to a disk filled by N worktrees × `target/` + toolchains).
Worktrees are the unit of cleanup.

**Rules:**

1. **Retire on merge.** When your PR merges (or the session ends), run
   `scripts/dev-session.sh stop <name>` — it refuses on leftover pidfiles
   (a refusal keeps everything, the ledger row included), reaps `target/`,
   removes the worktree, deletes the branch if it is merged into
   `origin/master` whatever the hub's HEAD holds (#988), prunes stale
   registrations, drops the ledger entry, and batch-deletes merged local
   branches whose remote is gone (unmerged-gone branches are only
   reported). A merged lane that leaves its worktree behind is debris,
   not a fallback.
2. **Idle lanes lose their build cache, not their work.**
   `scripts/dev-session.sh sweep` classifies every worktree: PRUNABLE
   registrations are pruned with their ledger rows, MERGED lanes are
   retired (worktree + branch),
   and a worktree whose open PR has had **no activity for 4 days**
   (`--days N` to change) has its `target/` reaped — the worktree, branch,
   and uncommitted-safe classification are untouched; a resumed lane pays
   a rebuild, nothing more.
3. **Hard guards, always.** Sweep never touches a worktree with
   uncommitted changes (DIRTY), a branch that exists nowhere on the remote
   (UNPUSHED), the hub checkout, or the worktree it runs from. Dry-run is
   the default; `--apply` acts. If `gh` is unavailable, PR-idle states are
   unknown and nothing is reaped.
4. **Check before you build big.** Before esp-toolchain installs, OpenWrt
   image builds, or any multi-GB step: `df -h /` and
   `scripts/dev-session.sh sweep` (dry-run). Free space proactively —
   `rm -rf <idle-worktree>/target` is always safe for a lane you own.
   **Under disk pressure (free space below ~10G): run
   `scripts/dev-session.sh sweep --pressure`** — it reaps the `target/`
   of every idle-PR lane immediately (a resumed lane pays a rebuild,
   nothing more). This is the 2026-10-23 runbook: six ENOSPC events in
   one day, each costing a lane mid-build, before this existed. Check
   `df -h /` again after; if still critical, report with reclaimables
   per rule 5 — do not thrash.
5. **ENOSPC discipline.** If commands start failing with "No space left
   on device", STOP writing immediately — even `rm` through agent tooling
   may fail to run. Report the blocker with your reclaimable artifacts;
   do not thrash the host with retries.

## AP391x Bring-Up Lessons (2026-11-18, ap3915i-3893 zero-serial bring-up)

Field-proven during the first fully no-serial stock→OpenWrt bring-up of a
brand-new unit. Full evidence: conwrt-bench sessions/2026-11-18-ap3915i-3893-bringup.md
and docs/BOOT-SAFETY-AP3915I.md.

1. **Flash-boot load address**: `boot_openwrt` must sf-read into
   **0x83600000** (the stock boot_net destination), NOT 0x88000000 — same
   image bytes, same flash offset; 0x88000000 + bootm fails (this was the
   real cause behind the Sept-2026 "kernel-version-sensitive flash boot"
   framing). Model JSON corrected; Rust codec tests pin the recipe.
2. **`ubus poe manage` can be a silent no-op** (realtek-poe MCU-side wedge):
   verify with `poe info` status + carrier_changes + rx counters around
   every cycle. Recovery: `/etc/init.d/poe restart` (owner-ratified; PDs
   hold through restart — 2/2 prior + 1/1 this session).
3. **`nohup` long ops over ssh die with the session** (hit for real: a
   sysupgrade "completed" without writing PriImg). Use `setsid` or keep
   the command in the foreground of the SSH session.
4. **Stock AP391x service shell absences**: no base64/od/uuencode/
   chpasswd/hostname. Backup via raw `dd` over ssh stdout; passwords via
   host-side `openssl passwd -6` + stdin-delivered `sed -f /dev/stdin`.
5. **Unadopted stock firmware self-reboots every few minutes** (no
   controller) — access windows ~3-5 min. Scripted retry loops make
   forensics/backup/write flows reliable; never assume a session persists.
6. **CFG writes are readback-gated, CFG1-only** (CFG2 pristine = fallback),
   identity keys (BOOT_BOOTROM/CURR_VER) never modified, bootcmd only ever
   the verified `run boot_openwrt; run boot_net` semicolon shape.

### Correction (2026-11-18 wiki research): the AP3915i DOES have a DT reset button

The "no GPIO buttons in the DTS" lore was wrong in mechanism: the DTS has
`keys/reset` (tlmm 18, ACTIVE_LOW, KEY_RESTART) since the original support
commit. In practice the conclusion stands — on 25.12.6 no input device ever
materializes (gpio-keys does not bind; the AP3805i-lineage forum suggests a
stuck or active-HIGH button), so **failsafe remains practically unreachable
by button**. True last-resort doors: serial console (Cisco-pinout RJ45 jack,
115200 8N1, **RX requires removing R176** — RX is grounded through it) and
the bootloader-resident failsafe webpage (`run failsafe_boot` /
`bootm 0x9fd70000` → unauthenticated upload page at 192.168.1.1). Details:
conwrt-bench docs/WIKI-RESEARCH-WS-AP3915I.md.

## Campaign Lessons (2026-11 multi-window engagement, ~52 PRs)

Rules distilled from the 2026-11-23/25 unattended campaigns (full
retrospective: docs/LESSONS-2026-11-CAMPAIGNS.md). Each was paid for
at least once.

1. **Fix the class, not the instance.** When a root cause is found,
   grep for its siblings in the same minute — the #432 hardcoded
   `./target` resolution existed in THREE test harnesses and fired
   twice more after the first fix. A fixed instance with living
   siblings is a scheduled recurrence.
2. **Verify against fresh state before acting on any plan.** Stale
   local checkouts produce phantom regressions (the `.target-rustvm`
   "re-commit" scare was a stale `master`); stale briefings charter
   already-finished work (an entire campaign-4 lane was done by a
   sibling); host and supervisor clocks disagreed twice. Fetch,
   measure, `date -u` — then execute.
3. **Characterize before you fix; pin while you find.** Writing an
   honest test for "untested" code surfaced a live on-device bug
   (the #809 qip key-split). Pin the buggy behavior with a loud
   comment, file the issue, fix in its own lane, flip the pin —
   the regression is then mechanically caught forever.
4. **Fakes must model protocol semantics, not shapes.** A flat-read
   fake HTTP response hung a download loop forever (no EOF); a
   first-draft orchestration test let a REAL request out to a bench
   address because the code-under-test posted via a direct urlopen,
   not the stubbed transport. Unit tests never touch the wire; stub
   every layer the code actually uses.
5. **Piped terminal output lies; captured files don't.** `cmd | tail`
   masked exit codes and produced phantom "12 failed" runs that
   vanished when output went to a file. Before pushing on a red or
   green you care about: redirect to a file and read the file.
6. **Mass fixes on shared hot files are coordination attacks.** 301
   pedantic-lint findings sat in the three most-edited files of the
   repo; fixing them overnight would have churned every sibling
   lane's conflict surface. Policy-scale changes get filed with a
   recommendation (#791), not executed unilaterally.
7. **Bank every unit before starting the next.** Commit + push +
   handoff-entry per unit is what let two agents run four overnight
   windows over the same repo with near-zero collision damage. The
   ledger (data/active-sessions.jsonl) is claimed BEFORE the first
   edit and released AFTER the worktree is clean.
8. **Registries: generate, then curate.** Hand-authored
   device/model/target registries drift against upstream (the
   D-Link dashes class); generate stubs from the vendor's own
   metadata and curate only the bench-observed delta (model-gen,
   #766; the probe-rs target-gen precedent).

## Every Friction Gets Filed (the conwrt bug/UX rule)

**Any time work in conwrt (or its tooling, docs, or dependencies) is not
quite as you would expect or gives you trouble, file an issue or open a
PR — never just work around it and move on.** The bug you route around
today is the one the next agent spends hours rediscovering; the fix you
don't file is the UX debt that never gets paid. This applies to:

- Surprising behavior in our tools, scripts, presets, or docs
- Upstream dependency bugs that bite us (file the upstream candidate +
  our fork fix; see the lpac #857/#862/#865/#866 series and the
  upstream-PR pattern — verified, evidence-first, owner-gated)
- Missing preflight/detection that would have caught a failure you hit
  (the esim-dryrun gates exist because each one was paid for)
- "This works for me but I don't remember exactly how" — file the pin
  (see docs/nr7101/PINNED-STACK.md and keep it current)

A run that hit friction and filed none of it is a run that left the repo
no better. A wrong theory filed as an issue with its evidence is still
worth more than a silent correct workaround — the issue is searchable,
the workaround is not (see #841's retraction chain: filed, disproven,
corrected, all in public).

## eSIM Campaign Lessons (2026-11-29 → 12-02, the nadanada/SGP.22/SGP.32 engagement)

Rules from the NR7101 eSIM campaign (the complete record: the public
`docs/NR7101-ESIM-PLAYBOOK.md` + the private bench session log). The
species-specific rules (the `at_csim` driver rule, the activation-code
consumption semantics, the channel-wedge recovery ladder) live in the
playbook; these are the cross-cutting ones. Each was paid for.

1. **Documentation drift is a failure root cause — grep for the old path
   the minute a new one is proven.** The split-transport note said
   `LPAC_APDU=at`; the production install proved `at_csim`; the docs were
   never updated. A replicator followed the docs exactly and lost a paid
   activation code at the load stage. Fixing the instance (the install) and
   leaving the docs pointing at the superseded path is a scheduled
   recurrence — the "fix the class" rule applied to prose.
2. **A release asset is proven by its contents, not by its provenance —
   run the closure check on the artifact itself.** The rule first read
   "verify it was built AFTER the build-script fix it depends on", and
   that is not enough: converge r1 and r2 were built after the `cp -aL`
   fix, carry no dangling symlink, and still cannot load on a clean unit
   (their bundled libssl/libcrypto NEED a `libatomic.so.1` the tarball
   does not ship). `usr/bin/lpac` is byte-identical in r1, r2 and r3;
   only r3 loads. Seven distinct bundles preceded it (eight release
   assets across two repos): five had dangling soname links, none
   carried libatomic, and all eight passed a verifier built from sha256
   + string fingerprints. An install check that never loads the library
   proves nothing either: `lpac version` prints its version on a clean
   unit with the curl driver dead (the drivers are dlopen'ed; our own
   relay used the stdio driver and never noticed). Gate on closure at
   both ends of the hand-off — the build script refuses to package
   (`CLOSURE FAIL`), `conwrt esim-bundle --verify-only` refuses to
   side-load — and on the unit the loader is the arbiter, in two steps:
   `ldd <driver>` exits 0, then `LD_PRELOAD=<driver> /bin/true` exits 0
   **and prints nothing**. The preload status alone is not evidence on musl:
   an entry it cannot load is skipped in silence with status 0, so the
   preload alone passes a bundle that was never extracted (#966, #981).
3. **Empty ≠ success — any "it's empty" verdict checks the call's own
   status.** A notification drain was declared complete because the
   follow-up list returned zero items; the list call had actually failed
   (a transport timeout) and an error payload has no items to count. Seven
   notifications sat pending until a closing sweep caught it. A count of
   zero from a call that could fail is not evidence of zero.
4. **A converged lane is retired, not polled.** After every artifact is
   banked and every remaining action sits on an external clock (reviewers,
   a maintainer, the owner's gates, an expiry), a lane polling "unchanged"
   every twenty minutes is quota for nothing. Write the handoff
   (outcome/state/validation/blockers/next) into the lane notes, say so,
   and let the sequencer retire it; a fresh lane resumes from the handoff
   when a real input lands.

## Review and Hatch Lessons (2026-12-07 → 12-09, the wifi-guard round)

Rules from PR #1061 (the bare-`wifi` guard) and the bench work around it
(full retrospective and footgun table:
docs/LESSONS-2026-12-GUARDS-AND-HATCHES.md). Each was paid for.

1. **A guard is only as good as its must-flag table.** Write down the
   inputs that MUST be caught, with the exact expected result per row,
   and the inputs that must stay silent, before the pattern. Then have
   an agent other than the author try to get past it. The first
   bare-`wifi` pattern caught 6 of 14 forms.
2. **A count is a weak control, and an empty control is none.** Assert
   on names and lines, not totals. A control that returned nothing made
   a secrets check read "0 matches" against 0 reference values.
3. **Read `runs-on` before explaining a pending check.** The
   `test (3.x)` legs run on GitHub-hosted runners and take about 7
   minutes. Pending there is not "waiting for a runner".
4. **Run CI's legs by hand before the push, not instead of CI.**
   pyright (`make typecheck`) found a real type error that pytest and
   ruff let through. A test that parses the whole tree is run on every
   Python in CI's matrix.
5. **A negative result belongs to the context that produced it.**
   "No module named", "no route" and "not installed" are facts about
   one interpreter, one account, one path. Before writing "missing":
   which account runs the service, and does the call work from there.
6. **An untested hatch is a rumor, written down or not** (Escape-Hatch
   rule 7). Call a rung, read-only, from the account that will use it,
   before it goes into a ladder. A PoE backend's `on` means "port
   enabled"; only the switch's own port status says power is delivered.
7. **A detached job is launched as its own statement**, with stdin,
   stdout and stderr redirected, and its pid recorded in a second step.
   `a && setsid nohup … & echo $! > pid` can leave an empty pidfile and
   holds the calling tool until its timeout. `dev-session.sh stop` names
   an empty or malformed pidfile instead of reporting a process for it
   (#1062, #1063).
