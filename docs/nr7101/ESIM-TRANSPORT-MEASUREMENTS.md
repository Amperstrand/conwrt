# NR7101 eSIM install: transport options, measured

Field record, 2026-11-28. Purpose: state which APDU transports actually work on
this unit, so the next person does not repeat the dead ends. Every claim below
was measured on hardware in this session; unmeasured claims are marked as such.

## The transport question

`scripts/conwrt/esim.py` provisions through:

```
LPAC_APDU=mbim LPAC_HTTP=curl LPAC_APDU_MBIM_UIM_SLOT=2
```

That is the repo's proven path and it is the right default. It cannot run on
this unit as configured, and the reason is worth recording precisely because it
is a property of the modem's USB binding, not of the script.

## What the modem actually presents

```
/dev/cdc-wdm0  DRIVER=qmi_wwan  PRODUCT=2c7c/800/414
```

The Quectel RG502Q-EA is bound to `qmi_wwan`, not `cdc_mbim`. Consequences,
each measured:

- `uqmi -d /dev/cdc-wdm0 --uim-get-sim-state` -> `"Failed to connect to service"`
- `uqmi ... --uim-channel-open <AID>` -> `"Failed to connect to service"`
- `uqmi -d /dev/cdc-wdm0 --get-version` -> `"Unknown error"`

The QMI UIM service is not reachable in the current modem state, although
`/dev/cdc-wdm0` exists and `cdc_wdm` is loaded. So the QMI APDU route
(`--uim-apdu-send`) is present in the `uqmi` binary but unusable here.

> **Correction, 2026-12-04 (#970).** That message has a second cause, and it
> is not a harmless one. With a daemon (wwand) holding `/dev/cdc-wdm0`, the
> same command printed exactly this — `Request timed out` / `Failed to
> connect to service` — and was still not harmless. **One reader per QMI
> control device.** `uqmi` and a daemon both open the device directly, and
> the driver hands each reply to whichever reader reads first: a `uqmi` next
> to a running daemon loses its own replies and takes the daemon's (that day
> it most likely cost wwand two UIM channel opens, and the eUICC answered
> `6A81` to every MANAGE CHANNEL until the SIM slot was toggled). Whether the
> 2026-11-28 readings above were that or a modem that was really down was not
> recorded. Before any `uqmi` on a unit that may run wwand:
> `sh nr7101-esim-gates.sh qmi_owners` — and the gates refuse `uqmi`
> themselves when there is a holder. The "Net" below still holds for the unit
> as it was configured that day.

> **Second cause, same state (2026-12-04, evening; #977).** `6A81` at every
> MANAGE CHANNEL was reached again that evening with no `uqmi` anywhere in
> the path. On a unit that runs wwand, lpac and the daemon share the AT port
> (`at_tty: /dev/ttyUSB2`): a session that overlapped a daemon poll starved
> after its channel open and leaked it, a read loop did it a second time, and
> with two channels leaked none was free. They were closed on the basic
> channel (`AT+CSIM=10,"0070800NN00"`), with no slot toggle and no QMI. The cheap fix is
> first in `NR7101-ESIM-PLAYBOOK.md` §5.

- No `libmbim`, no `libqmi-glib`, no `umbim`, no `mbimcli` on the image.
- No package index on the device (`apk list` returns nothing), so these cannot
  be installed offline.
- `modem-at` (used by `_at_run` in `esim.py`) is not present either.

**Net: the repo's MBIM provisioning path cannot run on this unit without
installing libmbim/libqmi and rebinding or re-powering the modem into MBIM
mode. AT is the only working APDU transport.**

## The build gap

`lpac` 2.3.0 hides this behind cmake defaults:

```
option(LPAC_WITH_APDU_MBIM "Build MBIM backend ..." OFF)
option(LPAC_WITH_APDU_QMI  "Build QMI backend ..."  OFF)
```

A default cmake build therefore contains **only** `driver_apdu_at`,
`driver_apdu_stdio` and `driver_http_stdio` — verified with `strings` on the
deployed binary. `LPAC_APDU=mbim` then cannot work no matter what the script
sets, and the failure is a missing-driver error rather than a card error.

Anyone building lpac for this device should either:
- pass `-DLPAC_WITH_APDU_MBIM=ON` with libmbim available in the SDK sysroot, or
- know explicitly that they are on the AT backend and its limitations below.

## AT backend limits, measured

All probes used SELECT APDUs only (`CLA=00 INS=A4`), which write nothing. The
card store was byte-identical before and after; `profile list` returned `[]`
throughout.

| Claim | Measurement |
|---|---|
| `<length>` arg is hex CHARACTER count, not bytes | 21-byte APDU: `length=42` accepted (`+CGLA: 70,"6F1F8410...9000"`), `length=21` -> `ERROR` |
| Short-form APDUs up to 255 bytes accepted | sizes 21/32/64/128/192/255 all accepted, card answered `6A82`/`02029000` |
| Extended-length APDUs rejected | every size 255..2048 with `00 A4 04 00 00 LL LL` -> modem `ERROR`, no card response |
| No inter-APDU pacing needed | 20 consecutive 127-byte APDUs at zero delay: 20/20 accepted; spaced control 0/4 failures |
| lpac's default ISD-R AID is correct | `A0000005591010FFFFFFFF8900000100` (as in both probes' code) opened the channel twice in a row |

Two of those rows cost a false conclusion first: extended-length APDUs appeared
to "prove" a 255-byte cap, and a hand-written APDU literal claimed `Lc=122`
while carrying 92 bytes, which made every size fail. Both were probe bugs. Any
probe that reports a uniform failure across all sizes is suspect — check the
encoding before believing the result.

## Fragmentation is already handled

`es10x_command()` calls `es10x_command_iter()`, which splits at
`ctx->es10x_mss` (default 120, overridable via `LPAC_CUSTOM_ES10X_MSS`,
range 6..255) and sets P1 to `0x11` (continue) or `0x91` (last). The 784-byte
`A1` segment of a real BoundProfilePackage therefore becomes ~7 STORE DATA
APDUs and the 4652-byte `A3` segment ~39, each safely inside the 255-byte
short-form limit. **Payload length is not the install blocker.**

## Where the diagnostic should sit

Do not instrument `es10b_load_bound_profile_package_tx()`: its dump runs
*after* `es10x_command()`, so a transport failure returns before the dump and
the instrument stays silent — which is indistinguishable from "the card
rejected it" and was mistaken for that once in this session.

Use the built-in:

```
LIBEUICC_DEBUG_APDU=1
```

at `euicc/interface.c:60` / `:74`, in `euicc_apdu_transmit()`. That is the
single choke point for every APDU and it prints SW1/SW2 for each, including
transmissions that fail, so the failing stage is visible directly.

## Observed failure, for the record

A commercial order (Idemia DP) reached:

```
initiateAuthentication -> 200 (1303B)
authenticateClient     -> 200 (2221B)   success
getBoundProfilePackage -> 200 (7823B)   "Executed-Success"
cancelSession          -> 200
```

so `es10b_authenticate_server` succeeded against a production GSMA DP, and a
genuine `BF36` BoundProfilePackage was retrieved (5727 bytes DER: `BF23` 175,
`A0` 26, `A1` 784, `A2` 74, `A3` 4652). The install then failed before any
ES10b load APDU reached the card, and lpac's own error path cancelled the
session. Subsequent attempts against that matching ID return `8.8.5` /
"Download order cancelled by end-user" — a cancelled session is terminal at the
DP, so a fresh download order is required before any further install attempt.

lpac reports this stage as `es9p_authenticate_client ... Profile Download
Cancelled by End-User`, which misattributes the failure to client
authentication. That misattribution is the same class of defect as the
`unknown,unknown` ambiguity: the reported stage is not the failing stage.

## Driver timings, same port (2026-12-04, measured)

Same unit, one evening, `LPAC_APDU_AT_DEBUG=1` stamps (seconds from the
driver start; nanoseconds unpadded, so `0.130290992` is 130 ms). Fork build at
`b3b9789`, 25.12.x:

| command | `at_csim` | `at` (CGLA) | slowest single AT command |
|---|---|---|---|
| `chip info` | 0.129 s | 0.119 s | 31 ms / 34 ms |
| `profile list` (3 profiles) | 0.149 s | 0.147 s | 109 ms / 112 ms |
| `notification list` | 0.035 s | 0.042 s | 12 ms / 15 ms |
| `profile download -b`, a 184-byte block the card signs a result for | 0.225 s | not run | 190 ms |

The two drivers are equivalent for reads on this unit. A replicator's unit
reported `at_csim` "close to a 120 s wrapper budget" for `chip info`
(conwrt #933, 2026-12-01): three orders of magnitude apart, unexplained, and
the reason the playbook asks for a stamped trace before anything else.
