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

## The five verdicts

| Class | Means | The fix is |
|---|---|---|
| `ASSOCIATED` | the link is up | nothing — this is the good outcome |
| `ASSOC_TIMEOUT` | the kernel's auth frames go unanswered | **not** the password |
| `HANDSHAKE_TIMEOUT` | the AP accepted the station, then the 4-way handshake timed out | the PSK/passphrase, or the AP's WPA2/WPA3-PMF mode |
| `AUTH_FAIL` | the AP replied and rejected the credential | the PSK / encryption mode |
| `NO_ATTEMPT` | nothing in the log | check the interface is enabled and bound |

The distinction that matters is between `ASSOC_TIMEOUT` and
`HANDSHAKE_TIMEOUT`. `ASSOC_TIMEOUT` means the handshake died *before* any key
was used, so retyping the PSK cannot help no matter how many times you do it.
`HANDSHAKE_TIMEOUT` means the opposite: association succeeded, EAPOL failed, and
the password — or the AP's security mode — is the first thing to check. Getting
these two confused is the failure mode this class exists to close; see the
evidence below.

## dmesg is the only source for the handshake, so the role now gathers it

On OpenWrt 25.12 / MT7603E, the kernel's association and 4-way-handshake state
machine prints **only to the ring buffer**. Measured 2026-12-16 on
`192.168.1.1`:

- the kernel log showed `authenticated`, `RX AssocResp ... status=0 aid=3`,
  `associated`, then `deauthenticated ... (Reason: 15=4WAY_HANDSHAKE_TIMEOUT)`,
  repeated **121 times** over ~35 minutes;
- `iw dev phy0-sta0 link` said `Not connected` — live state, no link;
- `logread` carried **no** `wpa_supplicant` handshake line at all;
- `iwinfo phy0-sta0 scan` showed the AP at **-37 dBm on channel 10**, psk.

So the classifier, reading only scan + log + link, reported `ASSOC_TIMEOUT` and
said it was not the password — while the node had demonstrably associated and was
losing EAPOL. That verdict is the reason `dmesg` is now a gathered source:

```sh
dmesg | grep -E 'phy[0-9]+-sta[0-9]+' | tail -40
```

Read-only, on the unit, 40 lines. The role writes it as `dmesg.txt` next to
`scan.txt` / `log.txt` / `link.txt` and passes it as `--dmesg`. If the ring has
wrapped (or `dmesg` is restricted) the file is empty, which the classifier reads
as "no kernel evidence" — never as a new verdict. A scan source cannot detect
this class at all: a scan reports what the AP advertises, and the failure happens
after the AP has already accepted the station.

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

## The one measured cause of HANDSHAKE_TIMEOUT

### Association succeeds, EAPOL does not

Measured 2026-12-16 on `192.168.1.1` (OpenWrt 25.12, MT7603E), 121 cycles:
`authenticate` → `authenticated` → `RX AssocResp ... status=0 aid=3` →
`associated` → `deauthenticated ... (Reason: 15=4WAY_HANDSHAKE_TIMEOUT)`. The AP
was at `-37 dBm` on channel 10 and answered every frame that mattered — the
station got an association ID (`aid=3`). The failure is inside the EAPOL
exchange, which is the first point at which a key is used.

```sh
make sta-diagnose HOST=192.168.1.1 SSID=MyHotspot
class: HANDSHAKE_TIMEOUT
PROBLEM: 'MyHotspot' accepted the station and then dropped it before the 4-way
         handshake completed (Reason: 15=4WAY_HANDSHAKE_TIMEOUT). Association
         itself worked ... The likely cause IS the credential — a wrong
         PSK/passphrase ... or a WPA2/WPA3 mode mismatch: an AP in WPA3 or
         WPA2/WPA3 mixed mode requires PMF ... Retype the PSK, then force the
         AP to plain WPA2-PSK (CCMP) with PMF optional. Retyping the password
         for this class is NOT pointless.
```

`Reason: 2=PREV_AUTH_NOT_VALID` after a completed association also lands here:
the AP dropped the station's auth entry between `AssocResp` and the first EAPOL
frame. It is treated as an AP refusal instead — and does **not** land here — when
the same buffer carries an `authentication ... rejected`/`denied` line or a
`Reason: 9` deauth, because a MAC filter or a policy refusal is not a credential
problem.

A deauth with **no** completed association before it is still `ASSOC_TIMEOUT`,
and it keeps the "not the password" advice. That is the shape the 2026-12-11
fixtures were measured on, and it remains covered by tests as a negative control.

## Three limitations worth knowing before you trust a CLEAN or BLOCKED

### A scan cannot see the handshake at all

`iwinfo` (the only scan that runs on a live STA vif) reports what the AP
*advertises*: SSID, band, signal, encryption mode. The association and 4-way
handshake happen afterwards, between the kernel and the AP, and print only in
`dmesg`. So no scan source can detect `HANDSHAKE_TIMEOUT`, and no scan source can
tell it apart from `ASSOC_TIMEOUT`. That is why the role gathers `dmesg` — and
why a run against a unit whose ring has wrapped reports the class it can prove,
not the class it cannot.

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
- `tests/test_plan_nr7101_sta.py` — 58 hardware-free tests
