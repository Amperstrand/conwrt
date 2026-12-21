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

## What it reports: three last lines

Measured on an ECP eUICC on 2026-12-04 with `LPAC_APDU_DEBUG=1` on stderr.

| last line | STORE DATA sent | meaning |
|---|---|---|
| `initialise_secure_channel,(no_str_available)` | **none** | lpac could not parse the file: **nothing was sent to the card**. The caller zeroes the result and `0` is `INITIALISE_SECURE_CHANNEL`; reason `0` has no name. Causes: not base64 or JSON, no `BF36`, or `BF23` not a **direct child** of `BF36` (the parser searches one level) |
| `<command>,<reason>` with a `seqNumber` | 1 or more | the card answered with a signed ProfileInstallationResult. It also queued a notification: `notification list`, then `notification remove <seq>` |
| `unknown,unknown` | attempted | no ProfileInstallationResult came back: a bare status word (`69 85`, `6A 80`, …), `90 00` with no data, or the transport failed. The `[APDU] [RX]` line after the first `INS: E2` says which; no `[RX]` line means the carrier failed |

**Correction (2026-12-04).** Until today this page said the instrument "reaches
the card — verified with a deliberately malformed input: a decoded error
(`initialise_secure_channel`)". That reading was wrong: the malformed input
produced the first row. `unknown,unknown` is lpac printing `UNDEFINED,UNDEFINED`
after a STORE DATA went out and no result came back (the #866 class).

- **It cannot poison an order.** The `err:` path's cancel is gated on
  `bpp_file == NULL`. Offline replays have no ES9+ session to cancel.
- **A captured package is bound to one card session.** Its
  `initialiseSecureChannel` carries the `serverChallenge` the card gave in the
  session that fetched it. In a later session the card holds a new challenge
  and refuses the old one (`69 85`, no result) by construction. A capture is a
  record, not a retry: only the `profile download` that fetched the package can
  complete the load.

## The probe set: what a card answers when nobody signed the package

Nine inputs were run; none can install anything. On a card that is not in a
download session:

| input | bytes | card | last line |
|---|---|---|---|
| the text `AAAAAAA=` | — | nothing sent | `initialise_secure_channel,(no_str_available)` |
| `BF23` nested inside `A1` (valid DER, not lpac's layout) | any | nothing sent | same |
| `BF36{BF23{173 zero bytes}}` | 184 | `61 87`, then a 135-byte result | `initialise_secure_channel,install_failed_due_to_unknown_error` |
| `BF36{BF23{A0{80 10 <16 bytes>}, A1{04 10 <16 bytes>}, zeros}}` | 184 | `69 85` | `unknown,unknown` |
| the same, 400 bytes (two STORE DATA blocks) | 400 | `90 00`, then `69 85` | `unknown,unknown` |

`69 85` on a `-b` run is therefore what a healthy card says to content it
cannot validate. It says nothing about card state. From 2026-11-29 such
replays were read as a session-state wedge (conwrt #912); they were the card
refusing a stale challenge.

Generate the files on the host and copy them to the unit:

```sh
python3 - <<'PY'
import base64
def tlv(tag, content):
    n = len(content)
    length = bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 255])
    return tag + length + content
def package(total, lead=b""):
    for n in range(total):
        blob = tlv(b"\xBF\x36", tlv(b"\xBF\x23", lead + bytes(n)))
        if len(blob) == total:
            return base64.b64encode(blob) + b"\n"
plausible = bytes.fromhex("A0128010") + bytes([0x11]) * 16 + bytes.fromhex("A1120410") + bytes([0x22]) * 16
for name, blob in (("zeros184", package(184)), ("plausible184", package(184, plausible)),
                   ("plausible400", package(400, plausible))):
    open(name + ".b64", "wb").write(blob)
open("garbage.b64", "wb").write(b"AAAAAAA=\n")
PY
```

Run them with the debug switch on and stderr kept, 10–15 s apart (on a unit
that runs wwand a session that overlaps a daemon poll starves for its whole
30 s deadline; wait 15 s and run it once more):

```sh
for f in garbage zeros184 plausible184 plausible400; do
  ssh root@<unit> "LPAC_APDU=at_csim LPAC_APDU_AT_HEX=UPPER LPAC_APDU_AT_DEVICE=/dev/ttyUSB2 \
    LPAC_APDU_DEBUG=1 LPAC_APDU_AT_DEBUG=1 lpac profile download -b /tmp/$f.b64" 2>&1 | tee $f.log
  sleep 15
done
lpac notification list      # zeros184 queues one result notification; remove it
```

What this proves on a unit before any paid run: the long `AT+CSIM` line (about
380 characters for 184 bytes) reaches the modem, the card's answer comes back,
and how long each AT command takes. What it does not prove: that a real package
will be accepted.

## Rule that follows: never cancel a stage you did not reach

If the load fails, the session is already dead from the DP's point of view the
moment lpac cancels it — and you lose the code. Prefer, in order:

1. Capture the full `getBoundProfilePackage` response **before** the load runs
   (the record of what the card was asked to install).
2. Debug the **transport** offline with `-b` and the probe set above — never
   with a capture from an earlier session.
3. Instrument the live `profile download` itself: both debug switches inline
   on the router command line, stderr kept, the relay logging bodies. A live
   failure leaves nothing that can be replayed afterwards.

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
# 0. one owner of the modem: no lpac, no uqmi, no other AT reader.
#    On a unit that runs wwand the daemon legitimately holds ttyUSB2 and ttyUSB3.
#    It polls the same port lpac uses: keep 10-15 s between runs and never loop.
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

# 3. offline run, with per-APDU status words (stderr kept: every diagnostic prints there)
ssh root@<router> '
  export LPAC_APDU=at_csim LPAC_APDU_AT_DEVICE=/dev/ttyUSB2 LPAC_APDU_DEBUG=1
  setsid /tmp/lpac-bpp profile download -b /tmp/probe.b64 >/tmp/load.log 2>&1 &
  P=$!; i=0; while kill -0 $P 2>/dev/null && [ $i -lt 60 ]; do sleep 1; i=$((i+1)); done
  kill $P 2>/dev/null; sleep 5; echo elapsed=${i}s; tail -20 /tmp/load.log'
```

SIGTERM, then a grace period — never `kill -9`. The 2026-11-29 order on
another unit was lost to a `kill -9` from a bounding wrapper, 29 APDUs into a
live load.

`LPAC_APDU_DEBUG=1` is the diagnostic to use — it sits at
`euicc_apdu_transmit()`, the single choke point every APDU passes through, with
SW1/SW2 per exchange. (`LIBEUICC_DEBUG_APDU` is its old name: it still works and
prints a warning.) A dump placed *after* `es10x_command()` will never fire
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
- **A session that dies after its MANAGE CHANNEL open leaks that channel.**
  Two leaked channels and every read fails with `6A81`. Never run the probe
  set in a loop: that is how the bench locked its own card on 2026-12-04. The
  close is `AT+CSIM=10,"0070800NN00"` (`NR7101-ESIM-PLAYBOOK.md` §5, conwrt #977).
