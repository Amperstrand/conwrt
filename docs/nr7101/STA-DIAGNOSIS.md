# Diagnosing a Wi-Fi client leg that will not associate

The NR7101 has one radio (MT7603, 2.4 GHz only) and it is either an AP or a
client. When a client leg will not come up, `logread` shows the same few lines
for causes that are weeks apart in remedy, and the natural first move — retype
the password — is a guaranteed no-op for the most common ones.

This page is about telling them apart before touching anything.

## Run it

```sh
make sta-diagnose HOST=192.168.1.1 SSID=MyHotspot
```

Read-only. It writes nothing to the unit: no `uci set`, no reload, no service
action. Exit status is non-zero when the leg is blocked, so it can gate other
work.

Hardware-free tests for the classifier:

```sh
make sta-tests
```

## The four verdicts

| Class | Means | The fix is |
|---|---|---|
| `ASSOCIATED` | the link is up | nothing — this is the good outcome |
| `ASSOC_TIMEOUT` | the kernel's auth frames go unanswered | **not** the password |
| `AUTH_FAIL` | the AP replied and rejected the credential | the PSK / encryption mode |
| `NO_ATTEMPT` | nothing in the log | check the interface is enabled and bound |

The distinction that matters is the first two. `ASSOC_TIMEOUT` means the
handshake died *before* any key was used, so retyping the PSK cannot help no
matter how many times you do it.

## The three measured causes of ASSOC_TIMEOUT

All three were hit on the bench unit on 2026-12-11.

### 1. The AP is on a band this radio cannot hear

The MT7603 is 2.4 GHz only. A hotspot left on 5 GHz is not "refusing
authentication" — it is invisible. This produced hours of auth-timeout
investigation against an AP the radio could not have joined.

The verdict names the band explicitly:

```
PROBLEM: 'MyHotspot' is only present on 5GHz (5180 MHz) and this radio has one
         2.4 GHz band. It will never appear as a usable uplink. Force the
         AP/hotspot to 2.4 GHz.
```

### 2. The AP has no airtime

Measured at **channel utilisation 254/255**. An AP that busy cannot complete a
handshake, so every auth frame times out regardless of credentials:

```
PROBLEM: 'StarGate' reports channel utilisation 254% ... every authentication
         frame times out. The AP has no airtime to answer, so this is not a
         credential problem and retyping the password cannot help.
```

(`254%` here is the tool's own rendering of 254/255; read it as "saturated",
not as a percentage that can exceed 100 in any physically meaningful way.)

### 3. The AP is enforcing something on its side

A client limit, a MAC filter, or an AP with no route back to the station. The
verdict says so rather than guessing:

```
PROBLEM: authentication to 'MyHotspot' times out with no saturation reported.
         The AP is not answering this station: it may be enforcing a client
         limit, a MAC filter, or be unreachable from its side.
```

## Two limitations worth knowing before you trust a CLEAN or BLOCKED

### iwinfo cannot see saturation

`iw dev <if> scan` **does not work on an interface that is already a station**:
it returns `Resource busy (-16)` while the interface is up and
`No such device (-19)` while it is down. Scanning has to claim the radio, and a
bound STA vif will not give it up.

`iwinfo <if> scan` goes through netifd, asks the driver without taking the
interface over, and works on the same interface in the same state. So that is
what the role gathers.

The cost is real: **iwinfo does not print the BSS Load IE**, so per-AP channel
utilisation is unavailable. When a timeout is found from an `iwinfo` scan, the
verdict says so explicitly instead of implying saturation was ruled out:

```
note: this scan came from iwinfo, which does not print the BSS Load IE, so a
      saturated AP would NOT have been detected here. `iw scan` reports it but
      refuses to run on an interface that is already a station, so saturation
      can only be ruled out from a scan taken while disconnected.
```

To actually check saturation, take an `iw`-shaped scan while the interface is
**not** associated.

### An associated link is never blocked by a missing scan entry

Measured: the phone hotspot was associated and passing traffic while absent
from `iwinfo scan`. An earlier version of this tool reported that as
`BLOCKED` — a false negative on a demonstrably working link. Absence is now a
**note** when the class is `ASSOCIATED`, and a **problem** only when it is not.

## What this tool does NOT do

It does not change anything. It will not fix the band, disable a competing AP
vif, or adjust the uplink. That is deliberate: a diagnosis that also mutates
cannot be trusted to report honestly about the state it just changed.

## The competing-AP-vif trap

If an AP interface is enabled on the same radio, every `wifi reload` restores
the AP config and kills the client leg. This is the real answer to "why does my
STA setting keep reverting" — and it is invisible in `logread`, which only shows
the client failing to come back.

Check both, and remember that a `wifi reload` can leave them swapped:

```sh
uci get wireless.sta.disabled
uci get wireless.default_radio0.disabled
```

Expected for a client uplink: `sta.disabled=0`, AP `disabled=1`.

## Related

- `docs/nr7101/PHONE-TETHER-UPLINK.md` — configuring the hotspot uplink itself
- `ansible/roles/nr7101_sta_diagnose/` — the role
- `tools/nadanada/plan-nr7101-sta.py` — the classifier
- `tests/test_plan_nr7101_sta.py` — 34 hardware-free tests
