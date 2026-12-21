# NR7102 and NR7103: what each write path can do to the unit

Review date: 2026-12-21. Scope: every path by which software can write to these
two units, and what is left if the result does not boot. Method: offline only.
It rests on the static decode of the NR7102 bootloader
(`docs/zycast/re-findings.md` section 7, extended by this review), the stock
daemons and scripts of both units, and a re-verification of the banked stock
images against the receivers' own arithmetic. Nothing was sent to either unit and
no partition was written for this review. Everything here is species-level. The
campaign that owns the units keeps its own record in
`docs/NR7102-NR7103-PORTING-STATUS.md`; where the two overlap they agree.

**Verdict.** Neither unit has a write path that is safe to use unattended, and
the reason is structural. On the NR7102 a multicast transfer replaces the one
image the bootloader ever boots. On the NR7103 a multicast transfer hands
whatever it accepted to the stock `sysupgrade`, which writes whatever the payload
names, including the partitions that decide what boots. Both units are on the
campaign's stop-list for exactly that reason; the list is process, so this
review also names what conwrt does and does not enforce in code.

## 1. The paths, and what is left if the result does not boot

| unit | path | what it writes | if the result does not boot | unattended |
| --- | --- | --- | --- | --- |
| NR7102 | stock daemon (multicast, RAS) | `Kernel` only, the whole file | nothing automatic: the bootloader tries `Kernel` again on every reset while its header, length and CRC check passes. `Kernel2` is tried only when that check fails | no (stop-list) |
| NR7102 | stock daemon (multicast, RAS2) | `Kernel2` only | nothing changes at boot: `Kernel` is still what boots. Risk is confined to getting the partition right | no (stop-list; conwrt does not offer it for this model) |
| NR7102 | bootloader console `ATUR`, `ATMB` | `Kernel` or `Kernel2` | as the first row. Needs a serial console; its pads are not located. `ATMB` finds no listener by static reading (`re-findings.md` section 7.3) | not reachable |
| NR7102 | root shell in the stock system (`mtd write`) | any partition, one command at a time | bootloader, Config or Factory: unrecoverable. Kernel or Kernel2: as above | only in a reviewed procedure |
| NR7103 | stock daemon (multicast) | whatever the payload names: kernel, rootfs, bootloader (`lk*`), TEE, preloader, modem images | the A/B slot switch after three failed starts (decoded, never observed). A preloader or bootloader write: nothing | no (stop-list; profile `blocked`) |
| NR7103 | root shell (`dd` to a partition) | any partition | inactive slot: nothing changes until a slot switch. Boot areas: nothing | only in a reviewed procedure |
| NR7103 | boot-slot switch | the A/B boot record | the switch itself is the risk: not undone by a power cycle | never agent-timed |

## 2. NR7102: the bootloader boots Kernel, and only Kernel

**What was decoded** (static reading of the banked Bootloader partition; grades as
in `re-findings.md` section 7):

- **Corrected 2026-12-21.** An earlier version named the bootloader's `linux`
  console command (handler 0x83FB1B94, command table at file offset 0x3F494)
  as the autoboot action. The boot path is its own function, 0x83FB99F8, reached
  from `main` through 0x83FDDD20. It makes the same two checks in the same
  order, so the table of outcomes below stands. The serial command is a second,
  console-only way to boot an image by hand. [P]
- The boot function first checks the image at flash base + the `Kernel`
  partition offset (0x83FB9A6C). The offset is written in exactly two places in
  the whole stage: the `Kernel` partition lookup (store at 0x83FCF418) and, for
  one SoC class, the constant 3 inside the check function (0x83FB7CFC). Neither
  depends on boot history. [P]
- When that check fails it moves to `Kernel2`: the address is rebuilt from the
  two partition lookups 0x83FCF104 (`Kernel2`, string 0x83FF4288) and
  0x83FCF0B4 (`Kernel`, 0x83FF4270) as base + off(Kernel) + off(Kernel2) −
  off(Kernel). It then calls the check with argument 1, which verifies the
  image at `Kernel2`; success prints `from slave`, the main path `from main`.
  A first fallback to a valid `Kernel2` also makes the bootloader write one
  byte into flash, a boot-flag digit, when that digit reads 0. The stock value
  of the digit was not read. [P]
- The check reads three hardware registers and nothing else: the chip id
  (0xBFB00064), a strap-class bit (0xBFA10114) and 0xBFB40004. No reset-cause
  register, no watchdog status and no boot counter is read. One more input
  reaches the boot function: a byte of the bootloader partition at flash offset
  0xFFB6. When its low bit is set the function boots the image a flash digit
  names, without the check. It is 0x00 on the banked stock partition and
  nothing in the stage writes it. [P]
- **Corrected 2026-12-21.** An earlier version called the `boot flag` and
  `MSTC … commit` messages dead code, from a search that used string addresses
  one or two bytes past their start. They are live: the digit is read after a
  failed check and written on a fallback to `Kernel2`; three `MSTC …` functions
  have no callers; and the flag write after an upgrade is a stub
  (`writebootflagtoflash does not support.`). There is still no commit protocol
  that a running system could take part in. [P]
- When both checks fail on the boot path the function prints
  `Dual image check failed, turn on red led!` and returns −1. The caller in
  `main`'s path then prints `!!! Fail to booting kernel !!!` and enters
  0x83FE0800: the message `Reset your board! system halt...` and a loop that
  only a fixed four-byte sequence on the serial port leaves, into the console
  loop (`ZHAL> `). Nothing of the network is started there. The message
  `no choose any image ,error!` belongs to code no caller reaches. [P]

**What the check proves, and what it does not.** It proves that the header
parses, the declared length fits, and the compressed payload matches its CRC
(plus an RSA step only when a hardware strap bit is set; both banked stock
images carry an all-zero signature block and boot, so it is not enforced on this
build [I]). A CRC says the bytes are what the sender sent. It says nothing about
whether those bytes boot. So a write to `Kernel` has three outcomes:

| outcome | what happens next | recoverable |
| --- | --- | --- |
| the image fails the check | the bootloader boots `Kernel2`, the stock copy that was never touched | yes, by itself |
| the image passes and boots to a system with a door | the new system runs | yes |
| the image passes and hangs | every reset boots it again; a power cycle included. No stock system runs, so no stock daemon and no multicast rollback | no: serial console (pads not located) or nothing |

Two additions of 2026-12-21. In the first row, the first fallback to a valid
`Kernel2` makes the bootloader write one byte into flash, a boot-flag digit,
when that digit reads 0 [P]. In the third row the "no" is exact: when both
images fail the check, the bootloader halts in a loop whose one exit is the
serial port, and its `TC Rescue Page` is served only after a console command
(`re-findings.md` section 7.3).

The third row is the whole risk of the NR7102. The stock daemon arms about 55 s
after boot, listens for 3 s, writes `Kernel` and then parks: it is an install
path into the slot that has no fallback. The path is known to work (seven
accepted transfers in the bench record), which is what makes it dangerous: an
`HDR2` file with the right model id and two valid CRCs is written, whatever it
contains.

**Rollback artifact.** A stock RAS image is the first `len_t` bytes of a banked
`Kernel` or `Kernel2` dump. What the partition holds after `len_t` is not part
of the image: 0xFF up to an erase-block boundary, then old bytes (mostly
zeros). A whole partition dump is therefore not a valid multicast file. Checked
against the receivers' arithmetic on both banked stock images: +0x174 equals the
raw CRC register over the 656-byte header with that field zeroed, and +0x0c
equals the raw CRC register over `[0x290, len_t)`, which is the same range the
bootloader and the daemon check. So the bytes for a multicast rollback exist and
are well defined. They help only in the first two rows, where a stock system is
running to receive them; in the third row there is none. The `len_p` field
(+0x50) is not consistent with `len_t` on one of the two stock images; neither
receiver reads it.

**What would make the third row recoverable.** Only the image itself can, since
nothing outside it reacts to a hang. A design sketch for the campaign's review,
not a procedure: the image carries an early-boot fail-safe in the kernel, before
anything that can hang. On each boot it increments a counter kept outside
`Kernel` and `Kernel2`; when the counter passes a limit without a later
"committed" mark, it restores or invalidates a few header bytes with one small
write and resets, so the bootloader's own fallback does the rest. With the stock
copy in `Kernel` and the trial image in `Kernel2` that means restoring the saved
magic bytes of the stock header; with the trial image in `Kernel` it means
invalidating its own. Either way the unit is back on stock without an operator.
Three RAM boots on this unit reached their first checkpoint in about 10 ms each
(`docs/NR7102-NR7103-PORTING-STATUS.md`), which is the evidence that early
kernel code runs reliably here; a flash boot has not been tried.

**Added 2026-12-21, from the decoded check** (`docs/zycast/re-findings.md`,
section 7.3). The bootloader tests both slots with one function that gives up at
the first failing gate: the magic `HDR2` and the declared length (0x83FB809C),
then the copy of the payload from flash (0x83FB80E8), then its CRC (0x83FB8120).
So four bytes at the start of a slot are enough to turn it off, before the
bootloader reads any of its payload, and the same four bytes restore it. The
bootloader keeps no boot count: a slot whose magic is damaged is skipped on every
reset until its bytes are whole again. Two facts to plan the counter around: the
first fallback to a valid `Kernel2` makes the bootloader write one byte of its
own into flash, at an address computed from the partition table that was not
resolved, so the counter's home has to stay clear of it; and if both slots fail,
the unit halts with the serial port as the only door.

**Flags.** Flag 0x01 is a persistent engineering write on this model; a send
must carry flags 0x00, which is why the profile's default flags are empty.

## 3. NR7103: the daemon hands what it accepted to `sysupgrade`

The stock daemon (`sbin/zyMultiboot`) listens once, for 10 s, on one interface
with a fixed address. It accepts an unencrypted 380-byte-header image whose
model digits read 7103, strips the header, touches `/xnvfile/.upgraded_halt` and
runs `/sbin/sysupgrade` on what is left.

**Correction to the record of 2026-12-20.** The halt file does not switch the
launcher into a permanent "done" mode. `etc/rc3.d/S00zymtbtd.sh` is the first
script of run level 3; when the file exists it deletes it, shows the success LED
pattern and then **blocks in a foreground loop** ("system upgrade success --
please reboot device") until someone removes power. The rest of that boot never
runs: no network, no shell. After the power cycle the file is gone and the
daemon listens again. So every accepted transfer costs at least one manual (or
PoE) power cycle, and it does not matter whether the transfer installed
anything.

**What a payload can write.** `sysupgrade` checks a gzip magic and nothing more
(`platform_check_image`), then extracts the payload as a gzip tar whose member
names select the partitions to write, each with `tar -xzf … -O | dd of=<partition>`:
`boot*.img` (kernel and device tree), `*.squashfs` (rootfs), `lk*.img` (the
bootloader), `tee*.img`, `preloader_*.bin`, `modem*.img`, `mcupm*`, `sspm*`,
`medmcu*`, `mcf*`, `dpm*`, `spmfw*`, `pi_img*`, `loader_ext*`. A payload that is
not such a tar writes nothing but still costs the halted boot. A payload that is
one can replace the bootloader or a preloader.

**Fallbacks, as far as they are known.** The A/B logic in the stock bootloader
switches slots after three failed starts; it is decoded from banked bytes and
has never been observed on the unit (`docs/NR7102-NR7103-PORTING-STATUS.md`).
The two eMMC boot areas hold two different preloader builds, and only the older
one has the BootROM download window; a damaged running preloader is the one
failure with no door. The stock vendor package is encrypted and the daemon
refuses it, so there is no known-good payload to send: the multicast path on this
unit has produced nothing but a refusal. Keep it that way until a payload exists
that has been rehearsed offline and named in an owner's row.

## 4. What stands between a mistake and a brick today

- **Process (the campaign).** The stop-list names the flash write on the NR7102,
  the stock firmware receiver on both units, a second attempt of any stage
  without an evaluation, and the NR7103 boot-slot trial. Nothing on it is
  dispatched without a row in the decision log, each live session has a written
  risk assessment reviewed by a different agent, one attempt per stage with
  pre-registered verdicts, partition hashes are compared before and after, and
  the stock images are banked in two places.
- **conwrt, the NR7103 profile:** grade `blocked`; `send` refuses and no flag
  lifts it.
- **conwrt, the NR7102 profile:** grade `derived`; `send` needs
  `--allow-unverified`, so nothing goes by default. Since 2026-12-21
  `conwrt hdr2 check` evaluates an `HDR2` image against exactly the gates the
  daemon and the bootloader's boot path apply, `hdr2 build` derives an image
  from a stock header, and `analyze image` and the send gates recognise the
  format (#1267). That closes the gap where a file could be sent without its
  CRCs ever being checked here. The same day the profile took over the rest
  (#1269): it carries the stop-list as a **send hold**, so `send` and
  `validate` refuse until `--release-hold` and no other flag lifts it; it
  carries the daemon's window, so the plan refuses a stream that would end
  before the daemon arms (every image under about 370 KiB at the default 15
  loops) and the dry run states the start rule; and it carries the write map
  and the partition layout, so an oversized image fails a gate instead of a
  daemon. One limit stays: conwrt cannot see the decision log, so the flag
  is for whoever holds the row, and a released send still writes `Kernel`
  with no door behind it.

## 5. Recovery artifacts, checked 2026-12-21 (read-only)

- **NR7102:** the full stock backup verifies, 15 of 15 partitions, with the md5
  taken on the unit equal to the host copy and the sha256 equal to the manifest.
  It is byte-identical, on the boot-deciding partitions, to the campaign's bank
  and to three later tripwire pulls taken around a live session. The partition
  map from that backup: bootloader 512 KiB, Config 512 KiB, Factory 256 KiB,
  `Kernel` and `Kernel2` 30 MiB each.
- **NR7103:** the bank verifies, 199 of 199 entries: both slots of every
  boot-chain partition, both eMMC boot areas, the GPT heads and the modem
  images. The second copy, on another machine, was not checked from here.
- **Power control:** a remote PoE cycle exists and brought the NR7102 back once
  after a frozen RAM boot. It was not exercised for this review. It returns a
  unit to its boot ROM; it does not help in the third row of section 2, where
  the bootloader then boots the same image again.

## 6. Rules for any future send to these two units

1. A named row in the decision log, written by the owner, that says which unit,
   which image, which path and what the verdicts are. A general approval is not
   a row.
2. For the NR7102, an image that has already booted to a management door from
   RAM, with a demonstrated way back, and an early-boot fail-safe as in section
   2, before anything is written to `Kernel`.
3. Partition hashes of the unit before and after, compared by a checker that is
   not the sender.
4. The image checked offline against the receivers' own arithmetic first: magic,
  the two CRC ranges, the model digits, the length against the partition.
5. Flags 0x00.
6. For the NR7103, no send at all until a rehearsed payload exists; then into
   the inactive slot only, never a boot-area or bootloader member, and with the
   power cycle for the halted boot planned in.
7. One attempt. A second attempt of the same stage is itself on the stop-list
   until the first is evaluated.

## 7. Open questions

- Whether the RSA step is ever enforced: it depends on a strap bit never read on
  the unit.
- The NR7103 A/B switch, decoded and never observed.
- A serial console for either unit: no pads located.
- The stock value of the boot-flag digit, and whether a watchdog resets the
  unit out of the bootloader's halt loop. Neither changes a rule above.
- The helper 0x83FE2DCC, called on every file the bootloader's own client
  downloads before the validation. It deals with flash page buffers and was
  not traced to its end. It matters only if that client can receive, and by
  static reading it cannot (`re-findings.md` section 7.3): its wait runs at
  every boot for five countdown steps, with the interface at 192.168.1.1, but
  no path delivers a datagram to its packet handler. A resident part of the
  platform outside the partition cannot be excluded by reading it, so the rule
  stays: no stream for another model on a segment where this unit is.

**Answered 2026-12-21, by static reading** (`re-findings.md` section 7.3): what
starts the `TC Rescue Page`, and what the bootloader does when both images fail.
The page is served only after the console command `httpd`, and after a failed
boot the bootloader halts in a loop whose one exit is the serial port. Neither
is a recovery path for a unit whose serial pads are not located. An earlier
version of this section named 0x83FCDD80 as the function that serves the page;
that function is an option parser.

## Sources

- `docs/zycast/re-findings.md` section 7 (NR7102 bootloader), section 7.1
  (boot selection, extended 2026-12-21) and section 7.3 (the boot path, the
  wait before it and the halt after it, added 2026-12-21).
- `docs/zycast/issues/006-image-format-generations.md` (receiver classes and
  windows), `docs/NR7103-PLATFORM-RESEARCH.md` (NR7103 ladder and receiver),
  `docs/NR7102-NR7103-PORTING-STATUS.md` (campaign state and stop-list).
- The stock scripts `etc/rc3.d/S00zymtbtd.sh`, `lib/upgrade/platform.sh` and
  `lib/upgrade/bootctrl.sh` of the NR7103, and the banked stock images of both
  units, read offline.
