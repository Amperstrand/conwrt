# PAYG eSIM data for the bench NR7101 — cited digest

**Scope**: cheapest way to get real LTE data on a Zyxel NR7101 (Quectel RG502Q) whose eSIM
(eUICC, managed with **lpac**, SGP.22 RSP from raw activation codes `LPA:1$...$...`) currently
carries an installed+ENABLED BetterRoaming profile that registers (PLMN 242/02) with zero
data entitlement. **Constraint that decides everything**: purchase + top-up must work over
**web + generic LPA (lpac/EasyEUICC)**, no proprietary app, bench located in Norway.

**Method**: web-search MCP + direct fetches (curl/webfetch) of provider pages and APIs.
All prices USD. Access date for every fetch: **2026-11-27** unless noted. "esimdb" rows are
dated by their "last updated" stamp. Items with no date-anchored source are flagged
**unverified pricing**. Promotional vs list pricing is marked.

---

## Q1 — BetterRoaming: buying data for an ALREADY-INSTALLED profile

**Can you buy a plan for an already-installed BetterRoaming profile identified by ICCID?**

- Their model: the eSIM profile itself is **free**; you pay for data plans. The documented web
  flow is: scan the QR on betterroaming.com → install free eSIM → **click the link in the
  Welcome SMS** → choose destination + plan → checkout (VISA/MC/Amex/Discover, Apple/Google
  Pay, PayPal). The iOS/Android app is explicitly an *alternative*, not a requirement
  ("Alternatively, you can also download an eSIM from the BetterRoaming iOS app").
  [1] betterroaming.com/support/how-do-i-get-a-betterroaming-esim-with-a-qr-code/ (fetched 2026-11-27)
- Top-up for a running profile: "you can easily top up your eSIM, **even without internet,
  via the top up link from the Welcome SMS** you received".
  [2] betterroaming.com/support/what-if-my-plan-expires-or-i-run-out-of-data/ (fetched 2026-11-27)
- App-only purchases are *also* documented (app can store up to 5 data plans on the eSIM)
  [3] betterroaming.com/support/apps/ios/buying-more-data-app — but the web path above exists.
- A separate "Prepaid SIM" support section says "Customers can top up at any time by
  **logging in to their account online**" — an account+login flow (appears aimed at their
  prepaid physical SIMs; not documented for eSIM profiles).
  [4] betterroaming.com/support/prepaid-sim/how-to-top-up (fetched 2026-11-27)
- **No documented ICCID-entry purchase flow on the public web** for an arbitrary existing
  profile. The web checkout binds the plan to the eSIM through the checkout session opened
  from the QR / Welcome-SMS link. For our bench card (profile already installed in the
  NR7101), the practical path is: retrieve the Welcome-SMS top-up link from the modem's SMS
  storage (`AT+CMGL` on the RG502Q — the card does register, so the SMS should have landed),
  or contact support (Jira helpcenter run by 1GLOBAL). **App is NOT required** per [1][2].

**Minimum bundle, price, validity (Norway, list pricing):**

| Plan | Price | Validity | Source |
|---|---|---|---|
| Norway Data 1 GB | **$2.99** | 7 days | [5] betterroaming.com/plans/esim-norway (search-snippet, 2026-11-27); [6] esimdb.com/norway/betterroaming (updated Nov 2026): "1 GB 7 Days $2.99" |
| Local Norway 10 GB | $14.99 | 30 days | [6] esimdb.com/norway/betterroaming |
| Local Norway 20 GB | $19.99 | 30 days | [6] esimdb.com/norway/betterroaming |

- Their homepage advertises "All plans include a 7-day free trial" (search-snippet,
  [7] betterroaming.com) — **unverified: promo, terms not fetched**; if it applies to a first
  web plan purchase, the true first cost could be $0.
- Plans activate when the device attaches in the destination; plan expires when data or days
  run out; top-up re-arms it [2].

**Verdict (Q1)**: yes, a web-only top-up path exists (no app), minimum **$2.99 for 1 GB/7 days**,
but it rides on the Welcome-SMS link (or support), not a public ICCID form. Since the profile
is *already installed, enabled and registering*, this is the only option requiring **zero
profile-install work** — that is its real value for the bench.

---

## Q2 — nadanada (correct domain: **nadanada.me**, not .es/.com)

**What they sell** (fixed bundles, not per-GB PAYG):

| Norway plan | Price | Validity |
|---|---|---|
| 1 GB | **$0.99** | 7 days |
| 5 GB | $4.99 | 30 days |
| 10 GB | $7.99 | 30 days |
| 20 GB | $12.99 | 30 days |
| 50 GB | $29.99 | 30 days |
| 100 GB | $56.99 | 30 days |

Source: [8] nadanada.me/esim/data-plans/norway (fetched 2026-11-27; embedded schema.org
offers, `priceValidUntil 2026-12-31` — list pricing). Europe regional package from $1.19
(1 GB/7 d) [9] nadanada.me/esim/data-plans/europe. esimdb independently lists the same row:
"nadanada · eSIM, 1GB, 7 Days, Norway — $0.99" [10] esimdb.com/norway (updated 2026-11-27).
The "~$0.99 profile" = the cheapest *bundle+eSIM* purchase; there is no separate profile fee.

**Delivery form (the deciding constraint)**: "No ID / No sign-up / **No app needed** /
Instant delivery" is their banner [8]. After payment the confirmation page offers **QR Code,
Apple Quick Install, or Manual Setup**; their own announcement states it plainly: "Use the
manual entry option … and **type the SM-DP+ address and activation code from your
confirmation page**" [11] nadanada announcement thread (Oct 2026, search-snippet). That is a
plain-text SGP.22 activation code — directly consumable by `lpac profile download`.
- No account, no email, no KYC [8]; hands-on/no-KYC tracking at [12] kycnot.me/service/nadanada.
- Payments: Bitcoin (incl. Lightning, 5% off), Monero, USDT/USDC + ~200 coins, **cards**,
  Apple/Google Pay [8][13] nadanada.me/nadanada-vs-silent-link (vendor comparison, Nov 2026).

**Top-up / expiry rules**: "You can top up any time. Bundles run **consecutively**, not
concurrently… The next bundle activates automatically when the current one ends" [14]
nadanada.me/esim FAQ (fetched 2026-11-27). Vendor page: "top up **by ICCID** in a minute"
[13]. Validity starts **only when first used in the supported location**; bundle must be
activated within **6 weeks of purchase**; the eSIM itself expires after **6 months without
connecting** (each connection re-extends) [14]. Data-only, hotspot supported [8].

**Verdict (Q2)**: cheapest absolute entry ($0.99/1 GB), fully web+manual-code, crypto optional.
Caveats: bundle model (7-day window), 6-week activation window, 6-month inactivity death —
fine for an active bench, bad for a "buy and forget" card.

---

## Q3 — silent.link

**Model**: true **PAYG balance** — "All plans are Pay as You Go… Your **balance will never
expire**. Your plan will never expire, even with zero balance." 160+ countries, automatic
roaming, no data caps/throttling, hotspot on all plans.
[15] silent.link/rates (fetched 2026-11-27); [16] silent.link homepage (fetched 2026-11-27).

**Entry cost**: homepage price table is JS-rendered (numbers not in static HTML). Two
independent secondary sources agree on the current entry point: "**$9 entry ($4 eSIM fee +
$5 credit)**" [13] nadanada comparison, verified Nov 2026 after the .PLUS relaunch; "a $9 SIM
fee… comes with $5 of balance" [17] pikasim.com/pikasim-vs-silent-link. An older (Feb 2024)
HN comment recalls "$5" [18] news.ycombinator.com/item?id=39509645 — price has moved over
time. **Flag: $9 entry = unverified-from-primary (JS), corroborated by two secondary sources.**
Crypto-only: BTC on-chain, Lightning, Monero, USDT/altcoins via swap; **no cards**; no email,
no account — the order-page URL is your only credential [15][16][19] kycnot.me/blog/silentlink-review
(Apr 2025, sponsored hands-on).

**Delivery form**: order page shows **QR code + manual settings**; FAQ documents manual entry
of **1. SM-DP+ Address, 2. Activation Code, 3. Confirmation Code** (and a combined string for
Pixels) [20] silent.link/faq (fetched 2026-11-27). That is exactly lpac's input. Top-up is a
plain web page (/topup) with crypto; balance via `*187#` USSD or the order page [16][20].
No app exists at all.

**Norway data rates — fetched from their own API** (`https://silent.link/api/v1/rates_json`,
2026-11-27; the /rates page renders this via JS). Two tables: `rates.fresh` = "DATA.PLUS and
all .PLUS plans" (the currently sold plans); `alternative.rates` = "NO NUMBER and all
.IDENTITY plans" (legacy plans, no longer on the order page per [13]):

| Table / plan family | Network in Norway | $/GB |
|---|---|---|
| **DATA.PLUS (current)** | Telenor Norge AS | **$2.71** (re-verified 2026-11-29: $2.65) |
| DATA.PLUS | TeliaSonera Norge AS | $9.48 (re-verified: $9.26) |
| DATA.PLUS | Network Norway AS | $9.48 |
| legacy NO NUMBER/.IDENTITY | Telenor Norway | $0.70 |
| legacy | ICE Norway | $0.84 |
| legacy | Telia Norway | $0.87 |

- The homepage claim "Data rates **as low as $0.83/GB** all over Europe" [16] matches the
  **legacy** table, not the current DATA.PLUS table (EU-22 floor of `rates.fresh` is
  $2.03/GB, Portugal). Treat $0.83 as **marketing/legacy-plan pricing** for planning.
- **Bench-critical gotcha**: our card currently camps on **242/02 = Telia Norge** — that is
  the $9.26/GB row on the current plan. Lock the RG502Q to Telenor (242/01) → $2.65/GB.
  Rates also differ per network elsewhere (kycnot: differences "can be 100x" [19]).
- Home network is **Poland** → +73 ms latency observed, >100 Mbps throughput [19].
- Data increment 1 KB; SMS $0.045 (rates-page JS template, /static/js/rates-DFLw4rYh.js).

**SGP.22/no-app compatibility reports**: silent.link is the established favourite in the
privacy/router crowd — r/PrivacyGuides thread [21] reddit.com/r/PrivacyGuides/comments/vzpkl2;
GrapheneOS-forum reputation noted in [13]; multi-year user report on HN [18]; hands-on
kycnot.me review [19] (BTCPay self-hosted, Tor-friendly checkout). **No explicit
"silent.link + lpac on OpenWrt" write-up was found in this pass** — compatibility is inferred
from (a) their documented manual SM-DP+/activation-code delivery [20], and (b) the OpenWrt
router-LPA ecosystem that consumes exactly that: luci-app-epm ("LuCI web interface for OpenWrt
… uses **lpac** to manage eSIM profiles") [22] github.com/stich86/luci-app-epm; GL.iNet
router guide ("Interfaces > LTE > eSIM Management … enter the **SM-DP+ address and activation
code**") [23] GL.iNet forum guide (May 2025); OpenWrt forum eUICC threads [24]
forum.openwrt.org/t/fm350gl-esim-euicc-support/191306.

**Verdict (Q3)**: the only true never-expiring PAYG balance; fully web+manual-code, zero
KYC, crypto-only; but at Norwegian rates ($2.65–$9.26/GB on current plans) it is **not** the
cheapest per-GB, and the "$0.83/GB Europe" hook is legacy-table pricing.

---

## Q4 — Other cheap eSIMs usable WITHOUT a proprietary app (survey)

Rule applied: activation code delivered as plain text/QR usable in a generic LPA; web-based
top-up. ✓ = documented; ✗ = documented app-gate; ? = unverified this pass.

| Provider | First cost | PAYG rate (NO) | Expiry | Delivery form | Generic-LPA usable | Source (date) |
|---|---|---|---|---|---|---|
| **nadanada** (nadanada.me) | $0.99 | $0.99/GB (bundle) | 7 d (bundle), 6 mo card | QR + manual SM-DP+/code on confirmation page | ✓ | [8][11] (2026-11-27) |
| **BetterRoaming** (1GLOBAL) | $2.99 (profile free/already installed) | $2.99/GB (bundle) | 7 d | Web QR; top-up via Welcome-SMS web link | ✓ (QR = standard RSP) | [1][2][5][6] (2026-11-27) |
| **Ubigi** (Transatel) | $5.00 / 3 GB / 15 d (NO) — profile request free on website | ~$1.67/GB | 15 d | QR **and activation code in profile email**; manual-install FAQ for iOS/Android | ✓ (manual code by email) | [25] cellulardata.ubigi.com/rates-and-coverage/norway-data-plans/norway-3gb-15-days; [26] ubigi FAQ install-esim-manually-for-ios / -android; [27] esimdb.com/norway/ubigi ($9/10GB/7d popular #1, Nov 2026) |
| **silent.link** | $9 ($5 balance) — *unverified-from-primary* | $2.65–9.26/GB (DATA.PLUS, NO) | never | QR + manual SM-DP+/code on order page; web /topup | ✓ | [13][15][16][17][20] (2026-11-27) |
| **NXTL eSIM** (nxtlsim.com) | $11.99 once incl. $10 balance | ~$0.89/GB (NO, esimdb: "ICE 13.4GB PAYG No expiry") | never (balance) | "QR-code **and manual installation details** are also available" | ✓ manual details; account for top-ups (app/web) | [28] nxtlsim.com/faq; [29] esimdb.com/norway/nxtlmobile (Oct 2026, 45% OFF code ESIMDB45 = **promo**); [30] r/AppHunt ($11.99 incl. $10, Oct 2025) |
| **eSIM4Travel** | $0.62 / 1 GB / 7 d (Best Europe 41) | $0.62/GB (bundle) | 7 d | ? (not verified this pass) | ? | [10] esimdb.com/norway listing (2026-11-27) |
| **Instabridge** | ~$1/GB claims | PAYG credit non-expiring, rolls between countries | never (credit) | **App**: "tap Activate in the app" | ✗ app-gated install | [31] www2.instabridge.com/e-sim-service; [32] esimintel.com/esim-providers/instabridge-review (2026) |
| **KnowRoaming** | ? | global PAYG | ? | Manual SM-DP+/activation code exists **but surfaced via their app** ("Go to My eSIMs in the KnowRoaming app … Copy your SM-DP+ Address and Activation Code") | ✗ app-mediated | [33] knowroaming.com blog esim-setup guide |
| **Saily** (NordVPN) | bundles | bundles only | fixed | "Just download the Saily eSIM app" | ✗ app-first (manual entry steps exist for the QR they issue) | [34] saily.com (2026-11-27) |
| **Firsty** | ? (free ad tier + paid) | ? | ? | app-first | ? — **not verified this pass** | — |
| **Manx Telecom** | PAYG = Isle-of-Man consumer voice tariffs (top-up by calling 154); GoRoam roaming bundles | per-MB zone pricing | bundle windows | Not a travel-eSIM web+LPA PAYG; **exclude** | ✗ | [35] manxtelecom.com/personal/mobile/pay-as-you-go + PAYG Roaming pages |
| **Airhub / Maya / Nomad** | bundle sellers | — | fixed | ? not verified this pass | ? | — |
| **esims.io** | *comparison site* (121k+ plans, 46 providers), **not a provider** — the crypto-payable store in that family is **Bitrefill** (eSIMs bought with crypto, "Get your code instantly. On screen and in your email") | | | web, code by email | ✓ (standard QR/codes of the underlying brand) | [36] esims.io; [37] bitrefill.com/us/en/esims |
| "alogera" | **No provider by that name found** in this pass (searched; nothing indexed). Treat as unverified/possibly defunct. | | | | | — |

Notes: esimdb's own PAYG explainer: "Select the 'PAY-AS-YOU-GO' option, where you'll find
data plans that do not expire" [38] esimdb.com/blog/best-prepaid-esim-for-nomad-travellers-in-2024.
Other crypto-native no-app eSIMs spotted (not surveyed in depth): AnoSIM ("QR / manual
SM-DP+ fields — shown per order") [39] blackhatworld listing; Cypher eSIM, PikaSim,
encryptSIM [40] cypheresim.com/no-kyc-esim.

---

## Q5 — Decision matrix (Norway bench, 242 MNOs, pure web + lpac)

**Total first-cost math** (list prices, access date 2026-11-27):

| Rank | Option | Cash out | Data obtained | Effective $/GB | Ongoing | Install effort |
|---|---|---|---|---|---|---|
| **1** | **nadanada.me** Norway 1 GB/7 d | **$0.99** | 1 GB / 7 d | $0.99 | $4.99→5 GB/30 d | 1 lpac download (manual code from confirmation page) |
| **2** | **BetterRoaming top-up** (existing enabled profile) | **$2.99** | 1 GB / 7 d | $2.99 | $14.99→10 GB/30 d | **Zero** — profile already installed & registered; buy via Welcome-SMS web link |
| **3** | **silent.link DATA.PLUS** | **$9.00** (=$4 fee + $5 balance) | ~1.85 GB on Telenor NO @ $2.71/GB (≈0.53 GB if left on Telia 242/02!) | ~$4.86 sunk / $2.71 marginal | **never expires**; top up any amount in crypto | 1 lpac download (QR + manual code on order page) |

Alternates: Ubigi $5/3 GB/15 d (best GB-per-dollar at $1.67/GB, email code, but fixed 15-day
window and account creation); NXTL $11.99 with ~$10 balance never expiring at ~$0.89/GB —
attractive economics but newer brand, account-based top-ups, and the headline price on
esimdb rides a 45% promo code.

**Recommendation (top 3)**:

1. **nadanada.me — $0.99** — the cheapest working-LTE-data path that satisfies every
   constraint: no app, no account, no KYC, card *or* crypto, and a **plain-text SM-DP+ +
   activation code on the confirmation page** that feeds straight into
   `lpac profile download -s <smdp> -a <code> -i 89...`. Norway bundle starts on first
   attach; top-up by ICCID when it runs dry.
2. **BetterRoaming top-up — $2.99** — exploit the profile you already have: it is installed,
   enabled and registering on 242/02; buying the $2.99/1 GB/7 d plan via the web top-up link
   (pull the Welcome SMS off the RG502Q with `AT+CMGL`, or ask 1GLOBAL support with the
   ICCID) is the only zero-install option. Check the "7-day free trial" homepage claim
   (unverified) before paying. This is the fastest path to data *today*.
3. **silent.link DATA.PLUS — $9.00** — the right choice if the bench wants a **permanent,
   never-expiring data trickle** on the card: pay once in Monero/Lightning, balance sits
   forever, no expiry, no KYC, order page yields QR + manual codes for lpac. **Must** lock
   the modem to Telenor (242/01) — at 242/02 (Telia) the current-plan rate is $9.26/GB.
   Ignore the "$0.83/GB Europe" homepage figure for Norway planning: it reflects the legacy
   rate table.

**Bench procedure (any of the three)**: keep data roaming ON in the modem config
(all three are roaming profiles); APN per the provider's "manual settings" section if any
(silent.link ships APN on the order page; nadanada/BetterRoaming are typically
zero-APN/auto); verify with `lpac profile list` → ENABLED, then attach + PDP context.

---

## Source index

[1] https://www.betterroaming.com/support/how-do-i-get-a-betterroaming-esim-with-a-qr-code/ — web QR flow, checkout methods, app optional (fetched 2026-11-27)
[2] https://www.betterroaming.com/support/what-if-my-plan-expires-or-i-run-out-of-data/ — top-up via Welcome-SMS link, works offline (fetched 2026-11-27)
[3] https://www.betterroaming.com/support/apps/ios/buying-more-data-app — app purchase path, 5 stored plans (search snippet)
[4] https://www.betterroaming.com/support/prepaid-sim/how-to-top-up — account-login top-up, prepaid SIM section (fetched 2026-11-27)
[5] https://www.betterroaming.com/plans/esim-norway — "Norway Data 1 GB Valid 7 DAYS … $2.99" (fetched 2026-11-27; price block is JS/Storyblok-rendered, corroborated by [6])
[6] https://esimdb.com/norway/betterroaming — 1GB/7d $2.99; 10GB/30d $14.99; 20GB/30d $19.99 (updated Nov 2026)
[7] https://www.betterroaming.com — "All plans include a 7-day free trial" (search snippet, 2026-11-27; UNVERIFIED promo)
[8] https://nadanada.me/esim/data-plans/norway — plan table, no-KYC/no-app banner, QR/Quick/Manual install, schema.org offers priceValidUntil 2026-12-31 (fetched 2026-11-27)
[9] https://nadanada.me/esim/data-plans/europe — Europe package from $1.19 (fetched 2026-11-27)
[10] https://esimdb.com/norway — full Norway plan listing, "Last updated: Nov 27, 2026" (fetched 2026-11-27)
[11] nadanada announcement (Oct 2026, search snippet): "type the SM-DP+ address and activation code from your confirmation page"
[12] https://kycnot.me/service/nadanada — no-KYC tracking, crypto+fiat (2026)
[13] https://nadanada.me/nadanada-vs-silent-link — VENDOR comparison, Nov 2026: silent.link $9 entry ($4+$5), balance never expires, .PLUS relaunch, legacy-plan status, nadanada top-up by ICCID
[14] https://nadanada.me/esim — FAQ: consecutive bundles, 6-week activation window, 6-month card expiry, hotspot (fetched 2026-11-27)
[15] https://silent.link/rates — PAYG, never-expiring balance/plan, per-network pricing (fetched 2026-11-27)
[16] https://silent.link — homepage: $0.83/GB Europe claim, hotspot on all plans, crypto methods, order-page model (fetched 2026-11-27)
[17] https://pikasim.com/pikasim-vs-silent-link — $9 fee, PAYG per-GB (2026)
[18] https://news.ycombinator.com/item?id=39509645 — multi-year silent.link user, older $5 entry (Feb 2024)
[19] https://kycnot.me/blog/silentlink-review — hands-on, Apr 2025 (sponsored): BTCPay/Tor, 100x rate spread between networks, Poland home network +73 ms, >100 Mbps
[20] https://silent.link/faq — manual install: SM-DP+ Address / Activation Code / Confirmation Code; combined string; *187# balance; profile-switch SIM toolkit (fetched 2026-11-27)
[21] https://www.reddit.com/r/PrivacyGuides/comments/vzpkl2/is_silentlink_anonymous_esim_trustworthy — community trust thread
[22] https://github.com/stich86/luci-app-epm — LuCI app managing eSIM profiles on OpenWrt via lpac
[23] GL.iNet forum guide (May 2025): "enter the SM-DP+ address and activation code" in router eSIM management (search snippet)
[24] https://forum.openwrt.org/t/fm350gl-esim-euicc-support/191306 — OpenWrt modem eSIM/eUICC activation thread (Mar 2024)
[25] https://cellulardata.ubigi.com/rates-and-coverage/norway-data-plans/norway-3gb-15-days — 3GB/15d $5, QR by email, activate before trip (search snippet)
[26] https://cellulardata.ubigi.com/help-center/faq/ubigi-esim-service/install-esim-manually-for-ios (and -android) — "Retrieve the activation code from your Ubigi profile email" (fetched/snippet 2026-11-27)
[27] https://esimdb.com/norway/ubigi — $9/10GB/7d popular #1 (Nov 18, 2026)
[28] https://nxtlsim.com/faq — "standard NXTL Global eSIM is pay-as-you-go… QR-code and manual installation details are also available" (search snippet)
[29] https://esimdb.com/norway/nxtlmobile — "Norway ICE 13.4GB PAYG - No Expiry $11.99 $0.89/GB, 45% OFF code ESIMDB45" (Oct 25, 2026; PROMO)
[30] r/AppHunt thread — "$11.99 once, including $10 in usable data balance" (Oct 2025, search snippet)
[31] https://www2.instabridge.com/e-sim-service — activate via app (fetched snippet)
[32] https://esimintel.com/esim-providers/instabridge-review — non-expiring PAYG credit (2026)
[33] https://www.knowroaming.com/blog/esim-setup-and-troubleshooting/how-to-add-an-esim-for-travel-a-step-by-step-guide — manual codes via app
[34] https://saily.com — "Just download the Saily eSIM app" (search snippet 2026-11-27)
[35] https://www.manxtelecom.com/personal/mobile/pay-as-you-go + PAYG Roaming pages — IOM consumer PAYG, not a web+LPA travel eSIM
[36] https://esims.io — comparison site, not a provider (search snippet)
[37] https://www.bitrefill.com/us/en/esims — crypto eSIM storefront, code on screen + email (search snippet)
[38] https://esimdb.com/blog/best-prepaid-esim-for-nomad-travellers-in-2024 — PAYG = no-expiry filter explainer
[39] AnoSIM listing (blackhatworld, Apr 2026) — "QR / manual SM-DP+ fields — shown per order"
[40] https://cypheresim.com/no-kyc-esim — no-KYC eSIM landscape incl. Cypher/PikaSim/encryptSIM vs Silent.Link
[41] https://silent.link/api/v1/rates_json — raw rate table used by /rates (fetched 2026-11-27; Norway rows quoted in Q3; re-verified 2026-11-29: Telenor $2.65/GB, Telia $9.26/GB)

**Unverified-pricing register**: silent.link $9 entry (JS-hidden; two secondary sources);
BetterRoaming 7-day free trial; Firsty / Airhub / Maya / Nomad / eSIM4Travel delivery forms
(no primary source fetched this pass); NXTL $11.99 vs 45%-off promo interplay; "alogera"
(not found).

*(Reconstructed 2026-11-29 from the session's full reads of the original digest — the
scratch copy was pruned; the content is the verified original with one re-verification
note added to [41] and the silent.link table.)*
