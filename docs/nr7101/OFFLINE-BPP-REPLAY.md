# Offline BoundProfilePackage replay — debugging the ES10b load with no SM-DP+ and no order

Field note, 2026-11-28. Written after an activation code was destroyed by a
`cancelSession` we did not need to send, on a stage that had not touched the
card.

## The problem this solves

`profile download` runs ES9+ (HTTP to the SM-DP+) and then ES10b (APDUs to the
card) in one process. When the **load** stage fails, lpac's error path calls
`es10b_cancel_session` + `es9p_cancel_session` — and at the DP, `cancelSession`
is **terminal for that matching ID**. The activation code cannot be downloaded
again. Measured: after one failed load, every retry returned

```
8.8.5 / 3.8  subjectIdentifier: "Download order"
"Profile Download Cancelled by End-User"
```

So the one stage you need to debug (ES10b) is the stage that destroys your
ability to retry it. And it is **entirely local**: every step of
`es10b_load_bound_profile_package_r()` is a STORE DATA APDU to the eUICC. No
DP, no network, no order.

## The instrument

`patches/lpac/0001-offline-bpp-replay.patch` adds `-b FILE` to
`profile download`:

```sh
# offline: load a CAPTURED package straight into the card
lpac profile download -b captured-bpp.json
```

It accepts either the raw base64 `boundProfilePackage` body or the whole ES9+
JSON response as captured by the relay. It skips ES9+ completely, so it cannot
cancel anything.

Two properties that make it trustworthy:

- **It reaches the card.** Verified with a deliberately malformed input: fails
  in ~1 s with a *decoded* error (`initialise_secure_channel`) rather than
  `unknown,unknown`. The `unknown,unknown` string is lpac conflating "card
  returned an unmapped code" with "response did not parse"
  (tracked here as #866; the upstream counterpart is
  `estkme-group/lpac#474`).
- **It cannot poison an order.** The `err:` path's cancel is gated on
  `bpp_file == NULL`. Offline replays have no ES9+ session to cancel.

## Rule that follows: never cancel a stage you did not reach

If the load fails, the session is already dead from the DP's point of view the
moment lpac cancels it — and you lose the code. Prefer, in order:

1. Capture the full `getBoundProfilePackage` response **before** the load runs.
2. Debug the load offline with `-b`.
3. Only run a live `profile download` when you believe the load will succeed.

The relay must log responses untruncated for this to work. The earlier log
capped each body at 4000 bytes, which silently truncated a 7823-byte
`getBoundProfilePackage` response into an unusable fragment — a "reproducible
artifact" that could not be decoded. Check the declared byte count against the
logged byte count before trusting a capture:

```sh
grep -A1 'getBoundProfilePackage' runs/http-exchange.log | grep -o 'rsp([0-9]*B)'
```

If `declared` > what you actually decoded, the capture is partial. Re-capture.

## Full sequence used on the NR7101

```sh
# 0. one owner of the modem, ports free
for d in /dev/ttyUSB0 /dev/ttyUSB1 /dev/ttyUSB2 /dev/ttyUSB3; do fuser $d; done

# 1. build the patched binary against the SDK already on this host
cmake <lpac-2.3.0> -DCMAKE_C_COMPILER=<mipsel-openwrt-linux-musl-gcc> \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_SKIP_RPATH=TRUE \
  -DLPAC_WITH_APDU_AT=ON -DLPAC_WITH_APDU_PCSC=OFF -DLPAC_WITH_APDU_MBIM=OFF \
  -DLPAC_WITH_APDU_QMI=OFF -DLPAC_WITH_APDU_QMI_QRTR=OFF \
  -DLPAC_WITH_HTTP_CURL=OFF
make -j4 && sha256sum output/lpac

# 2. stage, verify the hash at the target
scp -O output/lpac root@<router>:/tmp/lpac-bpp
ssh root@<router> 'sha256sum /tmp/lpac-bpp'

# 3. offline load, with per-APDU status words
ssh root@<router> '
  export LPAC_APDU=at LPAC_APDU_AT_DEVICE=/dev/ttyUSB2 LIBEUICC_DEBUG_APDU=1
  setsid /tmp/lpac-bpp profile download -b /tmp/captured-bpp.json >/tmp/load.log 2>&1 &
  P=$!; i=0; while kill -0 $P 2>/dev/null && [ $i -lt 60 ]; do sleep 1; i=$((i+1)); done
  kill -9 $P 2>/dev/null; echo elapsed=${i}s; tail -20 /tmp/load.log'
```

`LIBEUICC_DEBUG_APDU=1` is the diagnostic to use — it sits at
`euicc_apdu_transmit()`, the single choke point every APDU passes through, with
SW1/SW2 per exchange. A dump placed *after* `es10x_command()` will never fire
for a transport-level failure, which is a good way to spend a day debugging an
instrument instead of a card.

## Traps already paid for

- **`profile download -h` hangs and initialises the eUICC.** Do not use `-h` to
  check a build; use `strings -a <bin> | grep` for the usage text
  (`estkme-group/lpac#478`, tracked here as #857).
- **`busybox` has no `timeout` and no `pkill` on 25.12.x.** Self-manage the
  watchdog with `setsid` + a `kill -0` loop, and note `pgrep -f <name>` matches
  its own shell — an apparent leftover process may be the probe itself.
- **A cancelled order is not recoverable client-side.** Replaying the DP's own
  signed `cancelSession` back with a different reason returns
  `8.10.1 / 3.9 TransactionId Unknown`. Once cancelled, only the provider can
  reissue.
