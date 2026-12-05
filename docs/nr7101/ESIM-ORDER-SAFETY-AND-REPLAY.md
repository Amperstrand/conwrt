# ESIM order safety — the cancelSession footgun, the pinned procedure, and how to repeat us exactly

Written 2026-11-29 after the order-destruction incident (conwrt #896) and the
fix that landed for it. This is the document to follow when provisioning any
eSIM profile on the NR7101 bench shape: every artifact is pinned, every step
has an expected outcome, and the one way to lose money is documented first.

## 1. THE FOOTGUN: a tooling failure can destroy a paid order

**SGP.22 `cancelSession` is TERMINAL for the matching ID.** Once the
SM-DP+ has issued a transaction, a cancel tells it to hard-delete the
download order: every later attempt with the same activation code returns

```
8.8.5 / 3.8   subjectIdentifier: "Download order"
"Profile Download Cancelled by End-User"
```

There is **no client-side recovery** — replaying the DP's own signed cancel
returns `8.10.1 / 3.9 TransactionId Unknown`. Only the provider can reissue
(a support request with the order number; not a new purchase).

**lpac v2.3.0 auto-cancels on ANY error once the DP transaction exists** —
transport failure, load failure, parse failure: the error path called
`es10b_cancel_session` unconditionally. The incident: a load-stage failure
(never diagnosed, the card never even saw the BPP) sent the cancel and
destroyed a paid nadanada order (conwrt #896, 2026-11-28). A stop at the
wrong time is NOT the danger — a killed client cannot cancel anything — the
danger is the *error path itself*.

**Mitigation ladder (use ALL of them):**
1. **Free profiles first, always.** The published free codes are EID-locked
   (8.1.1/3.8 at `authenticateClient`) — they exercise the ENTIRE chain
   (transport, TLS, auth, card) at zero cost. See `esim-dryrun` below.
2. **r484+ builds: the gate.** Fork commit `b8f921b` sends `cancelSession`
   ONLY on the user's own abort (Ctrl-C) of a live session. Every error
   path prints `no_cancel_on_error_order_preserved` and leaves the DP
   session to time out server-side — the order survives the retry window.
   PROVEN live: a refusal run with r484 makes **zero** cancelSession
   exchanges (every pre-gate run sent them); the local `-b` error path
   and the synthetic-BPP load path both fire the gate.
3. **The capture-only guard** for pre-gate binaries: SIGTERM the process
   after `getBoundProfilePackage` returns and before the load stage — a
   dead client cannot cancel. (Protects only that window. Never `kill -9`:
   on 2026-11-29 an order on a replicator's unit was lost that way, 29 APDUs
   into the live load.)
4. **The `-b` offline run** (r484+): the **transport** to the card is
   debuggable with no DP and no order. Use synthetic packages, never a
   capture from an earlier session — a captured package is bound to the card
   session that fetched it and is refused later by construction. And a
   synthetic package does not report a rejection stage: one lpac cannot parse
   prints `initialise_secure_channel,(no_str_available)` and **nothing is
   sent to the card**; an unsigned one that parses gets `69 85` and prints
   `unknown,unknown`. The three last lines are tabulated in
   `OFFLINE-BPP-REPLAY.md` (corrected 2026-12-04).

## 2. The pinned stack (exact commits and sha256 — verify before trusting)

| Component | Pin |
|---|---|
| OpenWrt (bench shape) | 25.12.6, r33311-981c978eff, ramips/mt7621 |
| lpac | Amperstrand fork `fix/no-cancel-on-error` @ **b8f921b** = release **v2.3.0-amperstrand-r484**, artifact `lpac-25.12.4-ramips-mt7621-mipsel.tar.gz`, sha256 **da92ec7911518c928867bec823f71193ae78d32a4226e1f46f6e6c34af16609b** |
| Carried in that build | MSS 250 default (SGP.22 §2.5.5; estkme #474/#473) · `LPAC_APDU_AT_TIMEOUT_MS` override (fork PR #9) · bounded at_expect + termios (#862) · `--help` without card access (#857; upstream estkme#478) · TLS on by default (#865) · `LPAC_DEBUG_ES10B` (#866) · `-b` offline replay + the no-cancel gate (b8f921b) |
| Build toolchain | OpenWrt SDK 25.12.4 ramips/mt7621 via `build-lpac-openwrt-25.12.sh` (lpac-openwrt main) |
| Bundle caveat | the r484 artifact's curl HTTP driver does not load on a clean unit (dangling `libcurl.so.4`/`libnghttp2.so.14`, no `libatomic.so.1`). Irrelevant to the proofs on this page — they run through the `LPAC_HTTP=stdio` relay — but for on-router direct HTTPS use converge r3 (see PINNED-STACK.md) |
| AT-tty resolver | `lpac-at-tty` (conwrt-bench) — sysfs `bInterfaceProtocol` filter, no raw probe |
| Flow harness | `esim-dryrun.sh` + `esim-http-relay/relay.py` (conwrt-bench) |
| SM-DP+ TLS trust | the GSMA CI bundle (`ci-bundle.pem`) — the DEFAULT CA store CANNOT verify the SM-DP+ chain |
| Card (bench) | 9eSIM ECP3, EID 89086030202200000025000080784062, production GSMA CI — no free code obtainable (EID-locked family; see FREE-PROFILE-AVAILABILITY.md) |

Full stack table: `docs/nr7101/PINNED-STACK.md`.

## 3. The procedure (follow in order; every step's expected outcome)

0. **Install the pinned build** (sha-check the tarball, `tar xzf -C /`),
   verify: `lpac version` → `2.3.0.r471.b8f921b…`; regression:
   `lpac profile list` answers through the resolver.
1. **Dry-run FREE first** (`esim-dryrun.sh`): 7/7 gates
   (reachability, build, shuffle-resolver + cheap read, card baseline,
   seat, SM-DP+ TLS via the CI bundle, expectation) + the EID-locked
   code → the expected `8.1.1/3.8` refusal + `no_cancel_on_error_order_preserved`
   + card-unchanged. All green = the chain is proven; only then spend.
2. **Buy the code** (nadanada.me $0.99/1GB/7d — manual code on the
   confirmation page; or the BetterRoaming top-up if the profile is
   already installed). ACTIVATE WITHIN 6 WEEKS (nadanada rule).
3. **The live download**: `LPAC_APDU_AT_TIMEOUT_MS=30000` + BOTH debug
   switches inline on the router command line (`LPAC_APDU_DEBUG` =
   transport truth, per-APDU SW1/SW2; `LPAC_DEBUG_ES10B` = the raw card
   reply), stderr kept, the relay logging bodies. If the load fails the
   gate prints `no_cancel_on_error_order_preserved` — but **assume the
   order spent** once the package was fetched (§1; measured 2026-12-01,
   conwrt #933). The verdict is the first `[APDU] [RX]` line after an
   `INS: E2`, and it exists only in that run's log: a live failure leaves
   nothing that can be replayed afterwards.
4. **Before buying again**: do not plan to replay a capture into an
   install — it is bound to the card session that fetched it. `lpac
   profile download -b` is a transport probe (`OFFLINE-BPP-REPLAY.md`).
5. **Verify after**: `profile list` (the new profile), enable, attach,
   registration, data round-trip.

## 4. What upstream needs (the 2.4 pile) — and how anyone repeats this without our fork

Upstream (estkme-group/lpac) changes required, each with our evidence trail:
1. **The no-cancel gate** (fork b8f921b): error paths must never send
   `cancelSession` — only the user's own abort. Evidence: #896.
2. **`-b FILE` offline run** (conwrt patches/lpac/0001, ported in
   b8f921b): the card transport debuggable without an order. (Its first
   claimed evidence — a synthetic run printing `initialise_secure_channel` —
   was the parse-failure artifact; see `OFFLINE-BPP-REPLAY.md`.)
3. **MSS 120→250** (fork PR #11; estkme #474/#473): the spec's own 255
   boundary; strict cards reject the split initial segment.
4. **The ES10b error conflation** (#866): map the sentinels to real
   stages (partially in our lineage's result reporting).
5. **`--help` without card access** — already upstream: estkme PR #478.
6. **TLS verification ON by default** (#865; fork `ssl-verify-default-on`).
7. **The AT driver rework** (#862): EOF-safe reads + termios.

Without our fork: use upstream v2.3.0 + the conwrt patch
(`patches/lpac/0001-offline-bpp-replay.patch`) + the capture-only guard,
and accept that a load failure destroys the order — until upstream
merges the gate, the free-first ladder is your only protection.

## 5. Current bench state (2026-11-29)

The bench card: BetterRoaming profile ENABLED and registering (242/02,
zero data entitlement by design — the "free SIM, paid data" model; the
$2.99/1GB top-up rides the Welcome-SMS portal link, found in the modem's
ME storage: `wwandctl sms ME`). No silent.link profile is installed —
silent.link is the researched $9 PAYG candidate (crypto-only, never-expiring
balance, order-page manual codes), not a current card occupant. The
nadanada incident was felix's unit (#896); the bench card has only ever
carried free profiles.
