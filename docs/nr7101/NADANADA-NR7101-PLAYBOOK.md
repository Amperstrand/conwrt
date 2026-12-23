# Deploying a nadanada eSIM on the NR7101 — the proven playbook

> Purchase → mutual-auth download → install → PIR → enable → data. Proven
> end-to-end against a **production IDEMIA SM-DP+** on 2026-11-29 (the
> full byte-level transcript and the hardware-free offline suite live in
> this repo): every hop succeeded — `initiateAuthentication` 200 → card
> `AuthenticateServer` signature → `authenticateClient` 200 → 7823 B BPP
> → `load_bound_profile_package` code:0 → install notifications acked
> 204 ×2 → enable → registered LTE, ~50-60 Mbps, public IPv4.
>
> For the on-ramp (flash → OpenWrt → cellular stack) see
> `NR7101-ZERO-TO-DATA.md`. For the order-safety background see
> `ESIM-ORDER-SAFETY-AND-REPLAY.md`. Pins: `PINNED-STACK.md`.

## 0. What you need

| Thing | Pin / where |
|---|---|
| lpac on the unit | the Amperstrand fork build (see `PINNED-STACK.md`; the MSS fix is MANDATORY — upstream's MSS 120 splits the initial SBPP segment and dies at `loadBoundProfilePackage` with `unknown,unknown`) |
| The relay | `tools/nadanada/esim-http-relay/relay.py` (split transport: `LPAC_APDU=at_csim` on-router, `LPAC_HTTP=stdio` relayed to your host; TLS verified against the bundled GSMA RSP2 Root CI1 — chain, host name, and the SM-DP+'s SPKI pin (the #1355 fold: a pinned host must match on first use; an unpinned one is refused under `NADANADA_RELAY_REQUIRE_PIN=1`). 2026-12-07 wording said "no SPKI pin" — that was true then and is not now) |
| The purchase tool | `tools/nadanada/nadanada-buy.py` (nadanada's public API: creates the checkout, renders the Lightning QR, polls, extracts the code) |
| The provisioner | `tools/nadanada/nadanada-provision-lpac.sh` (phases 0-8, every artifact captured; phase 4b is the gates script's `preflight --collect-cold-reset` — the G3 cold re-power with attempt-scoped evidence plus the full verdict (BLOCKED stops before the paid step; the old `NADANADA_SKIP_REPOWER=1` bypass is gone, #1355 — on a held unit open the daemon-stop window instead). Its `run.log` is stamped in the host's LOCAL time, not UTC) |
| The pre-flight gates | `tools/nadanada/nr7101-esim-gates.sh` (unit-side: artifact, closure, transport, card, notifications, IMEI, slot identity, and the opt-in `--repower` cold re-power; plus the HOST-side `preflight` subcommand — the one pre-flight verdict surface (conwrt#1355), which the provisioner calls before its download phase) |
| A bounding runner | never `kill -9` an lpac mid-transaction (a live load was lost that way on 2026-11-29: 29 APDUs in, order spent); the provisioner runs detached with its own discipline |

All three tools are env-configured: `NADANADA_ROUTER` (the ssh target,
default `root@192.168.1.1`), `NADANADA_CA_BUNDLE` (default: the bundled
`gsma-ci-bundle.pem`), `NADANADA_EVIDIR` (the evidence directory).

## 1. Buy the code (Lightning, ~43 seconds, no account/KYC)

```sh
python3 tools/nadanada/nadanada-buy.py --bundle fixed_1GB_7D_NO --slug norway
# prints the Lightning QR + bolt11; pay from any wallet (5% discount),
# the tool polls and prints the activation code when paid (~$0.94)
```

The purchase facts that shape your timing:
- Bundle validity starts on FIRST USE in the country — buy early, the
  clock starts at attach.
- Activate within **6 weeks**; the eSIM lives **6 months** without a
  connection (each connection re-extends).
- Top-ups are by ICCID and run **consecutively**.
- **The consumption rule — `getBoundProfilePackage` is the point of no
  return.** A failure BEFORE the BPP fetch leaves the code usable (the
  pinned fork build preserves the order; an unfixed lpac's auto-cancel
  destroys it instead — `ESIM-ORDER-SAFETY-AND-REPLAY.md` §1). After the
  BPP fetch, **assume spent** even when the install then fails: the
  2026-12-01 probe of exactly that case answered `8.2.6/3.8` (conwrt
  #933). The vendor dashboard cannot overrule this — it still showed the
  order as `queued / firstInstalled: null` after it was spent.
- **Check before buying a replacement — never buy on inference.** The
  check is one `authenticateClient` with that matching ID **that stops
  before `getBoundProfilePackage`**: `8.2.6/3.8` = spent, an
  `Executed-Success` answer = still open at that moment. Plain
  `lpac profile download` is NOT that check: if the order is alive it
  fetches the package and runs the load — that is the paid attempt, under
  whatever invocation you used. The relay has the stop:
  `NADANADA_RELAY_STOP_BEFORE=getBoundProfilePackage` (conwrt `7503480d`),
  and the relay's exit status is always 0, so read its lines:

  ```sh
  NADANADA_RELAY_STOP_BEFORE=getBoundProfilePackage \
  LPAC_HTTP_DEBUG=1 \
  python3 tools/nadanada/esim-http-relay/relay.py -- profile download \
      -s <smdp> -m <matching-id> -i <imei>
  # alive:  [relay] …/authenticateClient -> 200 (1382B)
  #         [relay] …/getBoundProfilePackage -> not sent: stopped before getBoundProfilePackage
  # The relay prints status lines, not bodies; with LPAC_HTTP_DEBUG=1 lpac
  # prints the authenticateClient answer, and its functionExecutionStatus is
  # the verdict: Executed-Success = still open, 8.2.6/3.8 = spent.
  ```

  *Correction 2026-12-07: this bullet said the relay needed such a mode and
  that the run was free only on an order already believed spent. The mode has
  existed since `7503480d`; nothing under `docs/` named the variable. It ran
  against an accepted order that day — authenticateClient 200, nothing
  fetched — and on 2026-12-05 against accepted and refused orders alike.*

## 2. Prove the transport with a cheap read (before spending the code)

```sh
python3 tools/nadanada/esim-http-relay/relay.py -- profile list
# must return ICCIDs — this exercises the exact argv-quoting/TLS/AT-port
# path the download will use, at zero cost
# diagnostics set in front of the command reach the unit's lpac — unset, nothing is sent:
#   LPAC_APDU_AT_DEBUG=1          every AT line sent and received: the MANAGE CHANNEL
#                                 exchange, i.e. the first place a unit without a working
#                                 eUICC fails
#   LPAC_APDU_DEBUG=1             APDUs as hex, once a card session is up
#   LPAC_DEBUG_ES10B=1            the card's raw replies during a download
#   LPAC_HTTP_DEBUG=1             the SM-DP+ requests and responses
#   LPAC_APDU_AT_TIMEOUT_MS=<ms>  the per-AT-command deadline
```

## 3. Run the gated provisioner

```sh
export NADANADA_ROUTER='root@<your-unit>'
tools/nadanada/nadanada-provision-lpac.sh 'LPA:1$<smdp>$<matching-id>'
```

Eight phases, each gated: environment snapshot → activation-code parse →
CA-bundle + SM-DP+ DNS/TLS pre-checks (no protocol messages — the code
is not touched) → Gate-0 profile/notification lists through the same
relay path → IMEI collection (`-i`) → **the download** (detached,
survives tool timeouts — a SIGKILL mid-BPP leaves no CancelSession) →
PIR delivery (`notification process -a -r` — the `-r` matters: without
it lpac delivers but leaves the queue on the card) → Gate-0 AFTER: the
new-ICCID diff, which is the ONLY success verdict (textual error greps
false-positive on success JSON — do not verdict on them).

Every artifact lands in the evidence dir (`nadanada-lpac-<ts>/`):
activation code (redacted in the log), full ES9+ transcripts, the
download run, notification states, before/after environment.

## 4. The enable — and the gotcha nobody documents

```sh
# on the unit (positional ICCID — the iccid= keyword form fails):
lpac profile enable 89<...>
```

**Gotcha 1 (hit live): the enable does not re-read the modem's SIM.**
The card switches but the modem keeps its stale USIM session ("card
error", "no service"). `AT+CFUN=0`→`1` does NOT fix it. The fix:
**reboot the router** — the modem power-cycles with it, re-reads the
eUICC, registers. Never `AT+CFUN=1,1` (the crash-loop class).

**Gotcha 2: don't touch the APN first.** The eSIM Go host core accepts
the already-configured APN. Verify the session before changing uci.

## 5. Verify (expect the provider's NAT egress)

```sh
wwandctl status   # registered, roaming=yes (the profile roams by design)
curl -s --max-time 20 https://ifconfig.me; echo
```

nadanada's egress announces as their NAT pool (their docs say UK/USA/SG;
the bench observed a cloud-range IPv4) — a non-local egress IP is
SUCCESS, not a misroute. Record the ICCID (top-ups), the purchase date
(the 6-week window), and the egress IP (the tripwire baseline).

## Failure-mode index

| Symptom | Class | Cure |
|---|---|---|
| `unknown,unknown` at loadBoundProfilePackage | no result came back after a STORE DATA: a bare status word, an empty `9000`, or the transport failed. Upstream's MSS 120 splits the first block wrong and lands here too | read the first `[APDU] [RX]` line after an `INS: E2` in that run's stderr; the fork build (MSS 250/255) removes the MSS cause |
| `69 85` on the first STORE DATA of a `-b` run | a healthy card refusing content it cannot validate | nothing to cure: a stored or synthetic package is refused by construction (`OFFLINE-BPP-REPLAY.md`). On a live run it is a real refusal — keep the trace |
| `euicc_init` AT-timeout on the download, cheap read OK | port contention | the provisioner retries once after the settle delay. A session that starved after its channel open leaked it: see the `6A81` row |
| `6A81` at every MANAGE CHANNEL open, so every read fails at `euicc_init` | leaked logical channels: sessions died after their open (starved or killed) | close each leaked channel on the basic channel: `AT+CSIM=10,"0070800NN00"`, `NN` = the channel id lpac opened (rung 1 of the playbook ladder). No slot toggle, no uqmi. Then a cheap read |
| ISD-R SELECT answers `6999` on a fresh session (`euicc_init`), while the MANAGE CHANNEL open still succeeds, one id higher than the session before | ONE leaked logical channel — the applet takes one (2026-12-07: `gate_slot_identity` had opened a channel through QMI-UIM and returned on a false FAIL without closing it) | close that channel through the door that opened it: `uqmi -t 8000 -d /dev/cdc-wdm0 --uim-channel-close --uim-slot=1 --uim-channel-id=<id>`, in a window on a unit that runs wwand; then a cheap read must be back on the old id with code 0 |
| `AT command timeout (30000 ms)` on an occasional read, on a unit that runs wwand | the session overlapped the daemon's poll on the shared AT port (2 of 65 reads at 5–6 s spacing) | wait 15 s, run once more, never in a loop. A paid download on such a unit needs the daemon stopped for the window (#977) — a command since 2026-12-05: `tools/nadanada/wwand-window.sh open <tag> <limit>` before, `close <tag>` after (live 2026-12-05 and 2026-12-07) |
| relay transport check fails | argv/TLS/AT-port | fix before spending the code — the check exists for this |
| cold re-power (`gate_cold_repower`, provisioner phase 4b) fails | the card did not disappear on power-off, or did not come back | do NOT spend the code — the card's load state is unknown; the gate prints the manual `--uim-power-on` command if it had to leave the slot off |
| phase 4b fails in `gate_slot_identity` with "did not answer the ISD-R AID with 9000", quoting an answer whose sw1 is 144 and sw2 is 0 | uqmi printed the 9000 on several lines and the gate matched the one-line layout (2026-12-07, production unit; fixed in conwrt #1021). That FAIL left the gate's channel open: the next reads fail as in the `6999` row | on the gates before #1021: close the channel first (that row), then re-run. On a unit that runs wwand the cold re-power is uqmi and must not run beside the daemon at all — the #1355 fold removed the old `NADANADA_SKIP_REPOWER=1` bypass; the window is the remedy |
| enable succeeds, "no service" | the stale-USIM gotcha | reboot the router |
| `illegal coding` on enable | the keyword form | positional ICCID |
| textual "FAILED" but the install landed | the false-positive grep class | Gate-0 ICCID diff is the verdict, not text |

## Where the deep evidence lives

- **Read `ESIM-FIELD-NOTES-SECOND-UNIT.md` before spending a code.** It is the
  account of the same procedure on a *different* unit, where the install worked
  and the data path did not: a missing `wwand` (so `wwandctl status` in §5 has
  nothing to talk to), the relay protocol written from the spec instead of from
  `tools/nadanada/esim-http-relay/relay.py` (cost two codes), the GSMA CA bundle,
  and the layout/`uqmi --help` traps that make a healthy unit report as broken.
- `tools/nadanada/` — the three tools + the GSMA RSP2 Root CI1 bundle
- `tests/test_nadanada_tools.py` — the hardware-free regression tests
  (the parsing/verdict/quota logic; placeholder data only)
- The byte-level campaign transcript and per-unit evidence stay in the
  private bench repo (species-level facts only here)
