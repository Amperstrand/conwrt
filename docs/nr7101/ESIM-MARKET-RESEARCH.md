# The eSIM data market — portal findings, the PAYG landscape, and the bid-to-pay direction

Field record, 2026-11-29. Three layers: (1) what we measured on the live
1GLOBAL portal bound to our card, (2) the verified provider landscape, and
(3) the long-term direction this surfaces — spot-market data negotiated by
TollGate. Companion issues: the try-later purchase test and the bid-to-pay
exploration topic.

## 1. The 1GLOBAL/Speedtest portal (measured live, 2026-11-29)

**The "register the eSIM first" workflow is the interesting part.** The
profile installs FREE (a zero-cost identity on the provider's billing
system), registers on the production network at no charge, and the
personal portal (`my.1global.com/speedtest/<token>` — no login, no
account, the token from the Welcome SMS) sits ready with a checkout.
Every other provider we surveyed gets paid BEFORE you have an identity;
1GLOBAL inverts it: the identity is free, only the data costs.

Portal facts (walked in a real browser, checkout reached, not completed):

- **Checkout**: plan card → Checkout → **Card / Google Pay / PayPal**
  (Apple Pay on Apple devices); a billing-country selector; "Your plan
  will activate on arrival" (we are already attached in Norway, so
  activation is immediate). Card payments consent to future charges.
- **Norway catalog**: 1GB/7d **$2.99** · 3GB/30d $7.99 · 5GB/30d $9.99 ·
  10GB/30d $14.99 · 20GB/30d $19.99. Europe+ from $4.49, Global from
  $8.99. A **voucher path** ("Enter Voucher Code" → Redeem) exists.
- The "$1.99" in the Welcome SMS is the global marketing floor across
  countries — not a Norway price.
- **The portal carries its own fresh activation code** (the page QR:
  `LPA:1$rsp.truphone.com$QR-G-5C-2I2-SKSTRH`) — generated for our
  account, so outside the EID-locked public-code family. This is the
  re-install path for the profile (currently deleted from our card;
  the portal token belongs to the Speedtest identity, and "My Plans: no
  active plans" is that profile's account state).

**Pricing verdict: not competitive.** $2.99/1GB against nadanada's
$0.99/1GB (same country, same 7-day shape) — 3x — and against
silent.link's $2.65/GB never-expiring PAYG on Telenor. The only reasons
to buy here: (a) zero install work (a profile we already hold), (b)
unmeasured speed (their own backhaul could be better; unverified), (c)
the voucher path being machine-redeemable (see §3).

## 1b. The zero-entitlement walled garden (measured live, 2026-11-29)

The zero-allowance bearer is not a dead pipe — it is a curated allowlist.
Measured from the bench unit through the live 5G path (wwand0, CGNAT,
no plan active):

| Probe | Result |
|---|---|
| Arbitrary DNS A lookups (google.com, github.com) | **resolved** by the carrier's PDP resolver |
| DNS TXT records (the classic tunnel channel) | **answered** |
| External resolvers (8.8.8.8, 1.1.1.1 UDP/53) | **blocked** — only the PDP resolver answers |
| ICMP (ping 8.8.8.8) | 100% loss |
| HTTP :80 to any host (incl. the portal) | blackholed |
| HTTPS :443 my.1global.com (portal + /7eNld6/topup) | **OPEN** (63 KB page) |
| HTTPS :443 customer-care-api.io3.com/v1/* (the portal API) | **OPEN** (4.5 KB logo response) |
| HTTPS :443 checkout.stripe.com | **OPEN** (727 KB) |
| HTTPS :443 pay.google.com | **OPEN** (947 KB) |
| HTTPS :443 www.paypal.com | **OPEN** (216 KB) |
| HTTPS :443 www.betterroaming.com | **OPEN** |
| HTTPS :443 api.stripe.com, rsp.truphone.com (SM-DP+), js.stripe.com | blocked |

**Implications:**

- **The full purchase flow works over the zero-data 5G bearer**: portal +
  its API + all three payment processors are on the allowlist. The
  device can buy its own data — the "topping up even when out of data"
  line in 1GLOBAL's Tech & Travel partner pitch is engineered, not
  marketing. This closes the chicken-and-egg loop for the provisioning
  product: free profile → registration → SMS link → checkout → data,
  with no external internet at any step.
- **The DNS leak surface (analysis only — never to be actioned):**
  arbitrary names and TXT records resolve through their resolver, so the
  textbook DNS-tunnel primitive exists. It is a bad idea in practice:
  the only reachable resolver is the carrier's own (monitored,
  rate-limited, and the high-entropy-label pattern is trivially
  detected), it violates the terms, and the ceiling is a few KB/s. No
  other leak channel: no ICMP, no UDP/53 to third parties, and the
  443 holes are exactly the payment/portal domains, not general egress.
- **SM-DP+ is blocked** in the zero state — profile *installation* needs
  real internet, which the install-time WiFi provides; only the
  *purchase* is self-contained.

## 1c. Discounts available (scanned 2026-11-29, Black Friday weekend)

- `BLCK-FAD20` — live in the portal page right now, 20% off, but scoped
  **GB, CH, AU and LATAM only** — not Norway.
- `ESIM-DB1XH` — a 10% one-time BetterRoaming voucher (esimdb): entered
  in the portal's Vouchers field before payment. Norway 1 GB would be
  ~$2.69. One use per account.
- Other providers' Black Friday codes (not our profile): Ubigi
  `BLACKFRIDAY` 20% off until 3 Dec; Airalo `BLACK25`; Saily
  `Sailybf26`. nadanada needs no code — $0.99/1 GB already.
- The "7-day free trial" homepage claim remains **unverified**.

Net: no meaningful cheaper path to exercise *our* installed profile;
the discount question is moot until the price competitiveness question
(the trial/speeds) is answered anyway.

## 2. The verified PAYG landscape (from the cited digest, 2026-11-27)

Full digest with 41 citations: `docs/nr7101/PAYG-ESIM-RESEARCH.md`.

| Provider | Entry | Norway rate | Expiry | App-free | Identity cost |
|---|---|---|---|---|---|
| **nadanada.me** | **$0.99**/1GB/7d | $0.99/GB (bundle) | 7d bundle; 6mo card | yes (manual code on the confirmation page) | paid with the bundle |
| **BetterRoaming/1GLOBAL** | $2.99/1GB/7d (profile FREE) | $2.99/GB | 7d | yes (web QR / SMS link) | **free** |
| **silent.link** | $9 ($4 fee + $5 balance) | $2.65/GB (Telenor) / $9.26 (Telia!) | never | yes (order-page manual codes) | paid ($4 fee) |
| Ubigi | $5/3GB/15d | ~$1.67/GB | 15d | email code | free profile request |
| NXTL | $11.99 incl. $10 balance | ~$0.89/GB | never | manual details | paid |

Bench-critical: per-NETWORK rates matter (silent.link's API: Telenor
$2.65/GB vs Telia $9.26/GB — our card camps Telia; a lock to 242/01 is
mandatory there).

## 3. The long-term direction: bid-to-pay spot data via TollGate

The 1GLOBAL inversion (free identity, paid data) is more than a pricing
quirk — it is the substrate for a **negotiated data market**:

**The concept.** Today every provider sells retail bundles: $2 for 1GB
usable anywhere in a country for 7 days. But a router's workload is often
flexible in time and location: bulk syncs, updates, CI artifacts — work
that can happen *now on this tower* or *not at all*. So offer the
provider the constrained deal instead:

> "$0.50 for 1GB, tied to tower X, expiring in 2 hours."

**Why the provider might take it.** Spare tower capacity in a given
window has near-zero marginal cost; idle spectrum is pure loss. A spot
offer prices the provider's actual situation (tower load, time of day)
instead of a flat retail rate. This is the wholesale/spot logic that
exists inside the MVNO and roaming world, brought to the device edge.

**Why it needs the free-identity model.** You cannot negotiate a spot
deal without a standing billing relationship — which is exactly what the
free 1GLOBAL-style profile gives: a registered, authenticated, zero-cost
identity with a checkout behind it. The paid-entry providers
(silent.link's $9, nadanada's bundle-first) gate the market behind a
purchase.

**TollGate's role — the negotiation and payment rail.** The pieces we
already have:

- The NR7101 knows its tower: the modem's serving-cell identity (CID,
  EARFCN, PLMN — readable via QMI/wwand) is the constraint input.
- The entitlement path exists: the portal's **voucher redemption**
  ("Enter Voucher Code") — if 1GLOBAL's API can issue vouchers
  programmatically, a negotiated entitlement lands as a code the router
  redeems itself.
- The payment rail: **ecash (Cashu)/Lightning via TollGate** — a
machine-to-machine bid/offer/pay/issue exchange with no card, no
account friction, and privacy on the payment side.
- The negotiation protocol sketch: the device publishes
  `{tower, window, volume, bid}` → the provider's API answers
  accept/reject/counter → the ecash token pays → the voucher code (or
  direct account credit) is issued and redeemed → the data flows within
  the window. The SGP.32/eIM work (conwrt #884) is the provisioning
  machinery this plugs into.

**Research questions (the exploration issue tracks these):**
1. Does 1GLOBAL expose a voucher-issuance API? (The portal's Redeem
   button is the consumer face of it.)
2. Precedents: MVNO wholesale spot markets, LBO (location-based offers)
   in roaming, Google Fi-style network switching economics, academic
   "data spot market" work.
3. Can an entitlement be scoped to a cell/tower at the billing layer,
   or only to a country/region? (The technical floor for the tower-X
   constraint.)
4. The counterparty: who actually answers the bid — the MVNO (1GLOBAL),
   the host MNO (Telenor/Telia), or a clearinghouse between them?
5. Regulatory shape: dynamic pricing + machine payments + per-tower
   discrimination inside regulated telecom retail.

**Who is on the other side (the 1GLOBAL dossier, researched 2026-11-29):**

- **1GLOBAL** (trading name of 1GLOBAL Holdings B.V., HQ Amsterdam, R&D
  hub Lisbon): founded 2022 by **Hakan Koç and Pyrros Koussios**, sole
  proprietors, **no external equity or debt**. Acquired Truphone's
  global mobile assets Jan 2023 (after UK/DE/US national-security
  reviews). ~550 employees, 16 offices; MVNO in 10 countries, licensed
  in 43 markets, 600+ network partnerships, **70M+ SIM connections,
  15,000 new profiles/day**. Board chair: Dr. Hannes Ametsreiter
  (ex-CEO Vodafone Germany / A1, ex-GSMA board). Koç previously
  co-founded AUTO1 Group (Europe's largest used-car marketplace,
  €6.5bn revenue) — **marketplace DNA at the top**.
- **Product surfaces that already contain our primitives**:
  - **Tech & Travel** (the white-label program): partners resell
    1GLOBAL eSIMs under their own brand ("on your website, app, or
    on-location… including **topping up even when out of data**").
    Our portal IS this: tenant "speedtest", `client_id: "ookla"` —
    the Speedtest-by-Ookla partnership. The walled garden (§1b) is the
    productized feature.
  - **Events/enterprise codes**: `events@betterroaming.com` sells
    "tailor-made eSim codes that come with **set start and expiration
    dates, along with customizable free allowances**" — i.e. the
    time-boxed, volume-scoped entitlement is already a SKU.
  - **The voucher API**: the portal's Vouchers/Redeem flow (with
    documented error semantics: campaign-ended, redemption limits,
    per-user caps) — a machine-redeemable entitlement code.
  - **IoT**: the Connectivity Management Portal + M2M Remote SIM
    Provisioning ("managed remotely and at scale… every hardware
    generation from 2G to 5G") — the SGP.32-shaped machinery a
    device-side market plugs into.
  - **Newly launched**: SafeRetail (POS failover connectivity) and
    SmartEnterprise prepaid shared data — both adjacent to
    bandwidth-as-a-service.
- **BetterRoaming** = the direct-to-consumer trading name (TP Global
  Operations Ltd., London, reg. 14109189) over the same platform.

**How to approach them (when we choose to):**

1. **Channel**: `enterprise@betterroaming.com` (the B2B front door,
   "first users up and running in less than 24h") or 1GLOBAL's
   "Contact sales" / partnerships page. The events and sponsorship
   mailboxes show they already service non-standard deals.
2. **The pitch shape** — lead with what we *measured*, not the idea
   alone: their platform already ships every primitive a spot market
   needs (free identities, time-boxed custom-allowance codes, a
   machine-redeemable voucher API, and an out-of-data self-purchase
   channel). What's missing is *dynamic pricing on top*: devices bid
   `{tower, window, volume, price}`, the platform accepts/counters,
   settlement lands as a voucher/plan — and we bring the
   machine-payment rail (ecash/Lightning via TollGate) plus the
   router-side agent that already runs on real hardware (the NR7101
   stack in this repo).
3. **The pilot offer**: a single tower (bench: Telenor NO 242/02),
   a 2-hour window, a bid we pay in Lightning — a weekend experiment
   on idle capacity. Zero risk to their retail pricing (the spot tier
   can be strictly cheaper-but-constrained; the retail bundles stay
   the "anywhere, anytime" tier).
4. **Why they might listen**: MVNO economics are wholesale/rate-card
   driven; the owners built a marketplace business before (AUTO1);
   15k profiles/day gives the volume a market needs; and the out-of-data
   walled garden proves they already think about zero-entitlement
   states as a sales surface, not a dead end.



- The try-later purchase test: see the companion issue (the $2.99
  walk-through is fully documented above; the portal QR re-install runs
  through the pinned r484 chain).
- The order-safety procedure: `docs/nr7101/ESIM-ORDER-SAFETY-AND-REPLAY.md`.
- The pinned stack: `docs/nr7101/PINNED-STACK.md`.
