# The 1GLOBAL/Speedtest portal — measured findings for the NR7101 provisioning chain

Field record, 2026-11-29 (trimmed to the device-lane findings; the market
analysis moved to its proper homes):

- **The market landscape / which-SIM-to-buy research** (the cited 41-source
  PAYG digest + the promo scan): conwrt-bench
  `docs/nr7101/PAYG-ESIM-RESEARCH.md`.
- **The bid-to-pay spot-market concept** (tollgate-for-5G, the 1GLOBAL
  dossier, the approach plan): t-a7670g-tollgate
  `docs/5G-SPOT-MARKET-BID-TO-PAY.md` (the cellular-tollgate line).
- **The deferred purchase test**: conwrt issue #905.

## 1. The portal (measured live, 2026-11-29)

The profile installs FREE (a zero-cost identity on the provider's billing
system), registers on the production network at no charge, and the
personal portal (`my.1global.com/speedtest/<token>` — no login, no
account, the token from the Welcome SMS) sits ready with a checkout.
Every other provider we surveyed gets paid BEFORE you have an identity;
1GLOBAL inverts it: the identity is free, only the data costs.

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

**Pricing verdict: not competitive** ($2.99 vs nadanada's $0.99/1GB — 3x).
The only reasons to buy here: zero install work, unmeasured speed, the
voucher path being machine-redeemable. See the try-later issue (#905).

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

**Implications for the provisioning chain:**

- **The full purchase flow works over the zero-data 5G bearer**: portal +
  its API + all three payment processors are on the allowlist. The
  device can buy its own data — "topping up even when out of data" is
  engineered, not marketing. This closes the chicken-and-egg loop:
  free profile → registration → SMS link → checkout → data, with no
  external internet at any step after install.
- **The DNS leak surface (analysis only — never to be actioned):**
  arbitrary names and TXT records resolve through their resolver, so the
  textbook DNS-tunnel primitive exists. It is a bad idea in practice:
  the only reachable resolver is the carrier's own (monitored,
  rate-limited, high-entropy labels trivially detected), it violates
  the terms, and the ceiling is a few KB/s. No other leak channel: no
  ICMP, no UDP/53 to third parties, and the 443 holes are exactly the
  payment/portal domains, not general egress.
- **SM-DP+ is blocked** in the zero state — profile *installation* needs
  real internet (install-time WiFi provides it); only the *purchase* is
  self-contained.

## Related

- The try-later purchase test: conwrt #905 (the $2.99 walk-through is
  above; the portal QR re-install runs through the pinned r484 chain).
- The order-safety procedure: `docs/nr7101/ESIM-ORDER-SAFETY-AND-REPLAY.md`.
- The pinned stack: `docs/nr7101/PINNED-STACK.md`.
- Market research and the bid-to-pay concept: moved out (see header).
