# eSIM on an NR7101 — field notes from a second unit

> Written after installing and enabling a nadanada profile on a **second**
> NR7101 (`d4:1a:d1:xx:xx:xx`, RG502Q-EA) on 2026-12-05, following
> `NADANADA-NR7101-PLAYBOOK.md`. The install worked. The data path did not,
> for a reason that is visible in the playbook itself and easy to skim past.
>
> These are the things that cost time or money on a unit that was **not** the
> one the playbook was written on. Read this *after* the playbook, not instead
> of it.

## The one thing to read first

`NADANADA-NR7101-PLAYBOOK.md` §5 verifies with:

```sh
wwandctl status
```

That is not a cosmetic choice. **`wwand` owns the PDN lifecycle.** On a unit
without it, the install succeeds, the bearer comes up with a real IP — and then
dies. Measured here, four times:

```
uqmi --start-network --apn data.esim --ip-family ipv4   -> PDH 1217920656
uqmi --get-data-status                                  -> "connected"
5 s later                                               -> "disconnected"
10 s, 15 s, 20 s, 25 s, 30 s                            -> "disconnected"
```

With the address and route applied by hand from `--get-current-settings`:

```
ip 100.99.212.169/30  gw 100.99.212.170  dns 185.110.177.210  mtu 1388
ip -s link show wwan0  ->  tx_packets 46  rx_packets 0
```

Packets leave, nothing returns. `--wda-get-data-format` already reports
`raw-ip`, so the link type is not the problem.

**Before you spend a code, check that `wwand` (or something equivalent) is
installed.** If it is not, you will get an installed profile and no internet,
and the failure will look like a carrier problem rather than a missing daemon.

Stated honestly: the bearer drop is *consistent with* nothing persisting the
WDS client, and the playbook's own verify step implies `wwand`. I did not prove
it by running `wwand` on this unit — there is no `mipsel_24kc` build here yet.
If you have one, run it before concluding anything about the carrier.

## The expensive mistake: the relay protocol

Two paid activation codes were lost to this. It is the single most important
item in this document.

The router has **no WAN until a profile is installed**. The HTTPS leg to the
SM-DP+ therefore cannot run on the router. It must run on your host:

```
lpac on the router --stdio--> relay on your host --TLS--> SM-DP+
```

`tools/nadanada/esim-http-relay/relay.py` implements the protocol, and the
protocol is *exactly* this — nothing more, nothing less:

```
request   {"type":"http","payload":{"url":<url>,"tx":<hex>,"headers":["K: V"]}}
response  {"type":"http","payload":{"rcode":<int>,"rx":<hex>}}
```

Notes that are easy to get wrong:

- `tx` and `rx` are **hex strings**, not base64 and not raw bytes.
- `headers` is a **list of `"Name: value"` strings**, not an object.
- The reply carries `rcode` and `rx`. Nothing else is required.

I wrote a relay with base64 payloads and object-shaped headers. lpac never
received a reply and printed:

```
es9p_initiate_authentication: HTTP transport failed
```

That reads exactly like a network fault. It was my protocol error. Two codes
went into learning that the file `tools/nadanada/esim-http-relay/relay.py`
already solved it.

**Do not write your own relay from the spec. Use the one in the tree.**

## Prove the relay before you spend a code — free

This is the highest-value thirty seconds in the whole procedure. Send a
download with a **deliberately bogus matchingID** against the real SM-DP+:

```sh
python3 tools/nadanada/esim-http-relay/relay.py -- \
    profile download -a 'LPA:1$rsp-3104.idemia.io$BOGUS-PROBE-0000000'
```

What a working path looks like:

```
POST /gsma/rsp2/es9plus/initiateAuthentication -> 200 (1303B)
POST /gsma/rsp2/es9plus/authenticateClient     -> 200 (253B)
es9p_authenticate_client: Refused
```

Two 200s and a **credential** refusal. That proves DNS, TLS, the CA chain, the
SPKI pin, the relay protocol, and DP reachability — everything except the
credential itself — and costs nothing.

If you instead see `HTTP transport failed`, the path is broken and the code
would have been wasted.

### The gate-design lesson

**Any HTTP status means reachable.** A 403 or 405 proves the path works. Only a
*transport* failure — no response at all — means the path is broken.

Conflating "the DP said no" with "the network is broken" is precisely what hid
this bug across two attempts. If you write a pre-flight gate, encode that
distinction or it will lie to you in the expensive direction.

## The GSMA CA bundle is not optional

Production SM-DP+ endpoints chain to GSMA's **private** CI roots, which are in
no public trust store. Without the bundled CA file every handshake dies with:

```
CERTIFICATE_VERIFY_FAILED: self-signed certificate in certificate chain
```

Use `tools/nadanada/gsma-ci-bundle.pem`. A probe run with a bare system context
will report a perfectly healthy SM-DP+ as unreachable — the same false negative
class as the relay bug, one layer down.

## Layout traps that produce false failures

Each of these made a healthy unit look broken. If you are writing tooling for
"any NR7101", assume none of it is stable:

| Assumption | Reality on a stock unit |
|---|---|
| binary is at `<root>/bin/lpac` | it was at `/usr/bin/esim-lpac` and `/usr/bin/lpac` |
| libs at `<root>/lib/lpac/lib` | `/usr/lib/lpac/lib` |
| driver at `<root>/lib/lpac/driver/` | `/usr/lib/lpac/driver/` |
| `uqmi --help` exit 0 means output is valid | **it prints full usage and exits 1.** Discarding output on non-zero rc reported `--uim-power-off` as absent on a unit where it works |
| `LD_PRELOAD=<driver> /bin/true` proves the driver loads | on musl, a **nonexistent** `.so` also returns 0. The check cannot fail, so it proves nothing |
| `ldd \| grep -c 'not found'` returns 0 when clean | `grep -c` returns **1** when the count is zero. Capture the count, not the status |

For the last one, the working check is to run the binary and look at the JSON:

```sh
LD_LIBRARY_PATH=/usr/lib/lpac/lib /usr/bin/esim-lpac version \
  | grep -q '"code":0'
```

`lpac version` printing a version is **not** proof the driver works — the
drivers are `dlopen`ed lazily. Only the closure of the specific driver you will
use, or a call that actually uses it, settles that.

## Card and modem sequencing that matters

- **Cold reset before a paid attempt.** The card's load-session state is
  invisible to reads. `uqmi --uim-power-off` → observe the card genuinely
  *gone* (`{}`) → `--uim-power-on` → `ready`. If the card does not disappear,
  you did not reset anything — wrong slot or a no-op. Do not spend the code.
- **Enable needs a reboot to take effect on the modem.** `profile enable`
  switches the card but the modem keeps its stale USIM session. The playbook
  documents this; it is real. Never `AT+CFUN=1,1` — it is in the crash-loop
  class.
- **`--set-plmn` makes provisioning look like a rejection.** On a fresh
  profile, registration can sit at `searching` for minutes on good RF while the
  carrier provisions the line. Pinning the PLMN (`--set-plmn --mcc 262 --mnc 01`)
  flipped it to an explicit `not_registered`, which looks like a hard refusal
  and is not. It resolved on its own later, on a *different* PLMN. Prefer
  waiting over pinning when you are testing a new profile.
- **Never `kill -9` lpac.** It strands the modem's logical channel and every
  later run fails with `6985` or `6A81`. Use a SIGTERM-first wrapper with a real
  deadline.
- **Settle ~10 s between lpac invocations.** Back-to-back sessions contend on
  the shared AT port.

## Order of operations that avoids wasting money

1. Prove the relay with the bogus matchingID. Free.
2. Cold reset, and *observe* the card disappear. Free.
3. Check `wwand` (or equivalent) is present. Free — and skipping this is how you
   pay for an install you cannot use.
4. Only now run the download.
5. Enable, then reboot for the modem to re-read the card.
6. Bring up the bearer and verify with a real HTTP fetch, not with
   `--get-data-status`.

Step 3 is the one this unit failed, and it is invisible in the playbook because
the playbook was written somewhere it was true.

## What was not established

- The bearer drop was not proven to be `wwand`'s absence by running `wwand`.
- The `raw-ip` / MTU 1388 interaction was not investigated beyond confirming the
  data format is already `raw-ip`.
- No cross-platform validation: everything here is one unit, OpenWrt 25.12.4,
  `mipsel_24kc`, RG502Q-EA.

If you run this on another unit and any of the above is wrong, correct this
file rather than working around it.
