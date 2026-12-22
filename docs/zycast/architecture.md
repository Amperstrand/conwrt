# Architecture

## Layers

```
apps/conwrt-cli            zycast send/validate/profiles/simulate/observe
                           zytrx build/info, hdr2 check/build, analyze image/bootloader
        │
crates/conwrt-zycast       profile registry (embedded models/*.json)
                           safety gates + flash mutex
                           sender (SendPlan → PacketSink)   ← generic
                           receiver simulator + virtual NAND ← profile-driven
                           ZIP-FOTA archive reader (NR7302): members, manifest,
                           the HDR1 boot image nested in them
                           observe helper
         │
crates/conwrt-protocols    no_std: zycast packets + checksum
                           receiver state machine (rollback model)
                           zytrx (HDR0) header + vendor CRC-32
                           zyhdr2 (HDR2) header, receiver gates, template builder
                           zyhdr1 (HDR1) header (the boot image of a ZIP-FOTA archive)
```

## Key design decisions (the audit items, addressed)

1. **Flash mutex** — sender binds its source port (default 5634)
   exclusively; the bind is the mutex. `flock` backup for port 0.
2. **Model-ID validation is mandatory** — profile `zytrx.model_id` vs the
   image's `HDR0` model id; mismatch is fatal (no override). Profiles
   without a model id require `--allow-unknown-model`, which covers ids
   the registry does not know — an id registered to another bundled model
   is refused above every override (#1313).
3. **Full-image validation** — `HDR0` magic, both CRC-32s (vendor
   variant: zlib CRC-32 register **without** final XOR), length fields,
   uImage payload detection, size vs the bootloader's write targets.
4. **Country/flags from the profile** — defaults `FF` / `set-debug`
   (upstream defaults); destructive erase flags are explicit-only.
5. **Loop policy** — bounded by default (15 loops, conwrt policy: the
   bootloader listens on every boot, so an unbounded sender is a reflash
   loop); `--forever` is the explicit opt-in.
6. **Image types** — profiles list only evidenced types; `bootbase` is
   structurally impossible (profile validation refuses it).
7. **No receiver assumptions** — every receiver behaviour (allowed types,
   write map, erase geometry, signature gate, dual-partition write,
   receiver class, image generation, send hold) is injected per profile.
8. **No ACKs** — receiver silence is documented; `observe` +
   `tcpdump igmp` are the wire-side evidence tools; the simulator is the
   pre-flight verification.
9. **Simulator is profile-driven** — the NR7101 is one profile; the same
   sim runs every model in the matrix test.
10. **Two receiver classes** — a profile without a `receiver` block is
   assumed to have a bootloader-level receiver, and the receiver gate says
   only that: the profile records no receiver, so whether its window
   opens on every boot is not stated (#1308). A `receiver` block
   (`class: userspace`) describes a daemon in the vendor firmware: it arms
   `arms_after_s` after power-on, waits `waits_s` for a first packet and,
   with `after_write: parks`, takes one transfer per power cycle. The plan
    refuses a bounded stream that ends before such a window; the simulator
    places every datagram on the sender's clock and feeds only what falls
    inside it.
11. **Three image generations, one gate** — a profile's `image_format` names the
    generation its receiver takes: the plain `HDR0` package, the NR7102's `HDR2`
    header, or the NR7302's ZIP-FOTA archive (a ZIP of FOTA partitions around an
    `HDR1` boot image). The `image-header` gate judges an image against that
    generation, so an image that is valid for another model fails it by name.
    The ZIP-FOTA generation is the strict case: only the archive passes — and only an
    archive of exactly the tooling's six members, each stored or deflated, with no byte
    outside its members, its central directory and its end record, is read as
    one — a bare
    `HDR1` boot image is refused with no override, and what is verified inside
    depends on how the archive was packed — every stored member's CRC-32 and the
    boot image down to its `HDR1` CRCs, deflated members only the archive's layout (each
    local header and data span where the directory says) and a warning
    (the model-id gate then sees no model id in the image). conwrt reads that
    archive and builds none; the field tooling does
    (`docs/zycast/issues/007-nr7302-zip-fota-hdr1.md`).

## Evidence-first profiles

`evidence.grade` (proven → blocked) drives the profile gate. The write
map always comes from bootloader evidence (serial captures), never from
the DTS partition layout; DTS data is labelled as such in the notes.

A profile may carry `zycast.send_hold`: text that names who may lift it.
`send` and `validate` refuse until `--release-hold`; the flag is not a second
`--allow-unverified` — it turns the hold into a warning — and nothing in conwrt
can check who passes it. `simulate` ignores a hold: no packet leaves the host.

`zytrx.model_id_order` names the byte order of the four `modelid` bytes in an
image file: `digits` (the default; `07 01 00 01` for the NR7101) or `reversed`
(the NR5101's vendor package; `01 00 01 05`). `zytrx build` writes the bytes in
that order and the model-id gate compares the file's bytes with it, so an image
that carries the right digits in the other order is refused. `analyze image`
lists such a profile with a note instead of matching it silently. `kernelChksum`
is the dummy `0x12345678` in every conwrt image; no receiver read so far loads
the field, and `zytrx info` and `analyze image` say so.

## Test architecture

* unit tests in each module;
* `profile_matrix.rs` — every simulatable profile must complete an
  end-to-end virtual flash; blocked/signature/unverified profiles must
  be refused;
* `oracle_compat.rs` — compiles the unmodified upstream C tools, records
  their streams with an `LD_PRELOAD` shim (no network, no privileges) and
  asserts byte-identical output from the Rust sender/builder; the
  recorded C stream must flash the simulator;
* `cli.rs` — full user journeys through the real binary;
* `scripts/nr7302_container.py` + `tests/test_nr7302_container.py` — the
  ZIP-FOTA reader against an independent Python build of the field tooling's
  recipe (two packings; every value both sides can see must agree).
