# nr7101-apdu probes

Two small static C probes that measure the Quectel RG502Q-EA's `AT+CGLA`
transport directly, without lpac in the loop. They exist because lpac's AT
driver (`driver/apdu/at.c`) collapses a modem `ERROR` into a bare `-1`, so a
transport-level failure surfaces as `unknown,unknown` with no indication that
transport was the problem.

Findings these probes produced are recorded in
`docs/nr7101/ESIM-TRANSPORT-MEASUREMENTS.md`.

## Safety

**Both probes use SELECT APDUs only** (`CLA=00 INS=A4`, DF-name). A SELECT
writes nothing: the card answers `6A82`/`6A86`/`6700` and its store is
unchanged. Neither probe sends STORE DATA, ENABLE PROFILE, or anything that
touches an installed profile, and neither involves a download order or an
activation code. Running them costs nothing and cannot consume a credential.

Verify afterwards with `lpac profile list` — it should return the same set as
before.

## Build

Uses the OpenWrt SDK toolchain so the binary runs on the router:

```sh
SDK=openwrt-sdk-25.12.4-ramips-mt7621_gcc-14.3.0_musl.Linux-x86_64
GCC=$SDK/staging_dir/toolchain-mipsel_24kc_gcc-14.3.0_musl/bin/mipsel-openwrt-linux-gcc

$GCC -static -O2 -o atprobe-length atprobe-length.c
$GCC -static -O2 -o atprobe-pacing  atprobe-pacing.c
```

`STAGING_DIR not defined` warnings are harmless.

## Deploy

OpenWrt's dropbear has no `sftp-server`, so plain `scp` fails with
`Connection closed`. Either use `scp -O`, or pipe over ssh:

```sh
cat atprobe-length | ssh root@<router> 'cat > /tmp/atprobe-length && chmod +x /tmp/atprobe-length'
```

## atprobe-length

Settles the `AT+CGLA` `<length>` convention, then sweeps short-form APDU sizes.

```sh
/tmp/atprobe-length /dev/ttyUSB2
```

Expected: `length=42 (chars)` accepted for a 21-byte APDU and `length=21
(bytes)` rejected, then sizes 21..255 all accepted. Anything else means the
probe or the port is wrong, not the modem.

Note: extended-length APDUs (`00 A4 04 00 00 LL LL`) are rejected by this
modem at every size. That is a real limit, not a probe bug — but an earlier
version of this probe wrote only two length bytes, which produced a malformed
APDU and a false "255-byte cap" reading. If you change the encoding, re-check
against a known-good short-form APDU first.

## atprobe-pacing

Bursts 20 APDUs at zero delay, then a 4-APDU spaced control, to test whether
back-to-back transmission is what fails during a profile load (lpac sends ~46
APDUs in immediate succession for a real package).

```sh
/tmp/atprobe-pacing /dev/ttyUSB2
```

Expected on this hardware: 20/20 in the burst, 0/4 failures spaced. A uniform
failure across both phases means the APDU itself is malformed — check `Lc`
against the actual payload length before concluding anything about pacing.

## Why they are separate

Neither probe needs lpac, an activation code, or a live download order, so they
can be re-run at any time to re-establish the transport baseline after a modem
firmware change or a different USB binding.
