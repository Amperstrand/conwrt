# PR1182 implementation and proof correction — 2026-12-15

Draft PR: https://github.com/Amperstrand/conwrt/pull/1182
Branch: pr/nr7101-failover-run9. No router operations or deployment performed.

## Shipped corrections

- `f48f8e83`: healthy radio recovery is unchanged (exact stdout line, not
  substring); associated but unaddressed WiFi `wwan` uses scoped ifup without
  cycling radio; ifup and ubus failures propagate. Replaced three text assertions
  and unused/broken helpers with eight executed task-body behavioral cases.
- `cb31a11a`: matching dispatch parent must be readable and supported. Errors
  propagate through the caller rather than being ignored or masked by sort.
  Four negative tests prove that valid child membership cannot conceal parent
  read failure, empty output, negation, or unresolved named sets.
- The original parent test file had FIVE tests, not six. The original radio
  file had THREE text tests, not executed behavioral stubs. Earlier claims to
  the contrary are withdrawn.

## Executed evidence

- Radio RED: 4 failed / 4 passed, pytest exit 1; GREEN: 8 passed, exit 0.
- Parent RED: 4 failed / 5 passed, exit 1; parent + legacy guard GREEN:
  36 passed, exit 0. Legacy child-only fixtures now explicitly serve a readable
  empty parent; assertions were not relaxed.
- Full current nr7101 selection: 463 passed, 18 skipped, 8498 deselected,
  6 pre-existing unknown-mark warnings; pytest exit 0.
- `make failover-check`: playbook/role parse OK, no host contacted.
- Guard `sh -n` and `shellcheck -e SC2016`: pass. SC2016 is intentional literal
  AWK `$0`; unfiltered shellcheck reports that informational warning.
- Shell/YAML implementation coverage is not measured by Python coverage.
  kcov is unavailable here; no >=80% shell coverage claim is made.

## DHCPv6 companion: bounded hypothesis, NOT fixed

The role only constructs `--drop` from configured metered leg names
(tasks/main.yml:308,325); there is no companion discovery. The guard resolves
those names via ubus l3_device then UCI device (files/nr7101-zone-guard:86–90),
and checks the resulting device against the selected child plus matching parent.
Thus if `wwan0_6` re-admits the SAME `wwand0` into that inspected dispatch,
the existing device-level leak check should reject it even without knowing the
companion name. A different l3 device or an IPv6 forwarding path outside the
selected srcnat chain is not proven excluded. PBR IPv6 is disabled by the role
(tasks/main.yml:268); that is not firewall IPv6 isolation.

WiFi logical `wwan` is NOT metered `wwan0`. Do not delete `wwan0_6` or alter
IPv6 policy based on the truncated historical report.

Remaining evidence: sanitized read-only `ubus network.interface dump` (primary
and companion l3_device, dynamic flag and zone data), committed firewall zone
network/device lists, `fw4 print`, and `nft -j list ruleset` capturing IPv4 AND
IPv6 forward/srcnat dispatch. Establish actual companion ownership and whether
it shares `wwand0`, then reproduce that shape offline before selecting a scoped
fix. No live evidence collected in this pass. Packet forwarding, conntrack,
offload and post-converge connectivity remain unverified; PR stays draft.
