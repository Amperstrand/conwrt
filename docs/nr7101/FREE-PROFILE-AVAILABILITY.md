# Why every free/public activation code fails on this card

Field record, 2026-11-27. Captured from the SM-DP+ responses themselves, not
inferred. This closes the "is there a free profile we can still use?" question
for this eUICC.

## The card's PKI, which decides everything

```
euiccCiPKIdListForVerification: 81370f5125d0b1d408d4c3b232e6d25e795bebfb
euiccCiPKIdListForSigning:      81370f5125d0b1d408d4c3b232e6d25e795bebfb
euiccFirmwareVer: 4.2.0   svn: 2.2.2   profileVersion: 2.3.1
sasAcreditationNumber: ED-ZI-UP-0826
rspCapability: [additionalProfile, testProfileSupport]
```

That CI key is a **production (GSMA Live) CI**, not an SGP.26 test CI. Compare
the published test-CI key IDs:

| Server | Key ID |
|---|---|
| sysmocom `smdpp.test.rsp.sysmocom.de` | `f54172bdf98a95d65cbeb88a38a1c11d800a85c3` |
| Infineon `testsmdpplus.infineon.com` | `f54172bdf98a95d65cbeb88a38a1c11d800a85c3`, `c0bc70ba36929d43b467ff57570530e57ab8fcd8` |
| Google `prod.smdp-plus.rsp.goog` | `b60f0b897fd630b88cfed6161f8ea808c5382ac3`, `665a1433d67c1a2c5db8b52c967f10a057ba5cb2` |

**So the unlimited-download SGP.26 test servers are ruled out by hardware, not
by policy.** This card cannot authenticate to them and they cannot sign for it.
`testProfileSupport` in `rspCapability` is not the same thing as carrying an
SGP.26 test certificate — easy to conflate, and it misled me at first.

## The production-CI free codes, and exactly how each failed

All four codes published as "freely downloadable any number of times" were
tried. Each server answered with a specific GSMA status; these are the raw
`functionExecutionStatus` blocks.

**`rsp.truphone.com`** — `QR-G-5C-1LS-1W1Z9P7`, `QR-G-5C-KR-1PCDWP9`,
`QRF-BETTERROAMING-PMRDGIR2EARDEIT5`, `QRF-SPEEDTEST` all fail identically at
`authenticateClient`:

```json
{"functionExecutionStatus":{"status":"Failed","statusCodeData":{
  "subjectCode":"8.1.1","reasonCode":"3.8",
  "subjectIdentifier":"EID","message":"Refused"}}}
```

`8.1.1 / 3.8` decodes as **"EID doesn't match the expected value"**. The
`subjectIdentifier` is literally `EID`. This is the documented behaviour of a
code that has already been bound to a specific eUICC — and a code published on a
public docs page gets bound to the first card that uses it. Upstream confirms
this reading (estkme-group/lpac#239: "this profile has been downloaded onto
another eSIM card or locked to the fixed device identified by EID … it's not the
issue of lpac").

Worth recording alongside it: the follow-up `cancelSession` on that host returns
`8.1 / 6.1`, *"eUICC signature is invalid or serverChallenge is invalid"*. That
is expected here (the session was already dead, so the challenge no longer
matches) and is **not** evidence of a card fault — but it is exactly the kind of
secondary error that gets misread as one.

**`rsp-eu.redteamobile.com`** — `<id>` gets *further* (it is not
EID-locked) and then fails at `authenticateClient`:

```json
{"functionExecutionStatus":{"status":"Failed","statusCodeData":{
  "subjectCode":"9.4","reasonCode":"10.1",
  "message":"campaign resource pool is empty",
  "subjectIdentifier":"<id>"}}}
```

A completely different failure class: **the promotional pool is exhausted
server-side**. Not a card problem, not a tooling problem, and not something any
client change can fix. Seen 2026-11-21, 2026-11-27 and again 2026-12-04 (the
same answer through the relay, after the card had accepted the server
signature at `authenticateServer`): three refusals in two weeks, so it is
the pool's steady state, not a bad hour.

## What this means

1. **There is no free profile obtainable for this card right now** through any
   of the published free codes. Two independent causes, both server-side:
   EID-lock (truphone) or exhausted supply (redteago).
2. **The SGP.26 route is closed by the card's own certificate**, so retrying
   sysmocom or Google is not a workaround.
3. **The next step requires an actual order** — a free trial through an RSP
   that issues a per-EID code, or the paid test profile. Nothing else will make
   progress.
4. **The install-stage failure is still unexplained and still unreachable.**
   Every current attempt dies at `authenticateClient`, before ES10b is ever
   entered — so the `LPAC_DEBUG_ES10B` diagnostic built for #866 has not fired
   once, and the question of whether the ES10b load failure (and the MSS theory
   in estkme-group/lpac#474) is the real cause remains open. It cannot be
   settled without a code that gets past authentication.

## Method note

The relay logs the full request/response body of every ES9+ exchange to
`runs/http-exchange.log`. That is what turned "Refused", a one-word summary
from `lpac`, into `8.1.1/3.8 subjectIdentifier=EID` and then into
`9.4/10.1 campaign resource pool is empty`. **Log the transport bodies.** A
client's summarized error string is not diagnostic; the server's own status
block is.

That relay was the bench one. The public `tools/nadanada/esim-http-relay/relay.py`
prints one status line per exchange (`[relay] …/authenticateClient -> 200 (1382B)`)
and no bodies. The bodies are lpac's own, printed as `[lpac]` lines when
`LPAC_HTTP_DEBUG=1` is set — the relay forwards that switch. Same rule, other
switch (2026-12-07).

## Correction, 2026-12-05: the QRF codes are not one order — `8.2.6 / 3.8 "Matching ID"` follows the notifications

Two statuses were folded into one paragraph above. The `8.1.1 / 3.8 / EID`
block belongs to codes bound to another eUICC. The four QRF codes were refused
with a different block:

```json
{"functionExecutionStatus":{"status":"Failed","statusCodeData":{
  "subjectCode":"8.2.6","reasonCode":"3.8",
  "subjectIdentifier":"Matching ID","message":"Refused"}}}
```

and that one is a statement about the record the SM-DP+ keeps for the EID, not
about the code. Field record from one eUICC:

| when | BetterRoaming profile on the card | answer to a QRF-BETTERROAMING code |
|---|---|---|
| 2026-11-27, 2026-12-04 | present | `8.2.6 / 3.8 "Matching ID"`, three different codes |
| 2026-12-05, after `profile delete` **and** after the card's delete notification was delivered | absent | `authenticateClient` Executed-Success for all three codes; a full download then completed |

So "Matching ID / Refused" from this SM-DP+ means "my records say this EID
still has this profile", and the record follows the notifications: an install
notice closes the code for that EID, a delivered delete notice reopens it. The
record is per product — the Speedtest code was refused again the same day,
while the BetterRoaming codes were open. It changes only when the server is
told:

- after every delete, deliver the notice: `lpac notification list`, then
  `lpac notification process -r <seq>`. Put `-r` BEFORE the number: on a musl
  build, options after an operand are ignored and the notice is delivered but
  left on the card.
- a profile removed without its delete notice being delivered leaves the code
  closed for that EID. Nothing on the card can regenerate the signed notice
  afterwards.

This supersedes item 1 of "What this means" for the QRF codes (item 2, the
SGP.26 point, is unchanged): a free profile IS obtainable for a card whose
record says the profile is absent, and the code is reusable once the deletion
has been reported.
