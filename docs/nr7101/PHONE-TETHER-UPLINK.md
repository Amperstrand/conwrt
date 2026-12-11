# Phone uplink on the NR7101 (Wi-Fi client to a phone hotspot)

Status: **design + role, not hardware-tested.** Everything marked *measured* was
observed on the unit on 2026-12-11; everything marked *unproven* has not run.

## Why not Bluetooth

Bluetooth tethering (PAN/BNEP) is not available on this hardware. Measured:

- `/sys/class/bluetooth/` does not exist — there is no Bluetooth stack present.
- No `bluetooth` or `bnep` kernel modules ship in the image.
- The only USB device on the bus is the internal modem (`2c7c:0800 RG502Q-EA`)
  plus the two xHCI root hubs. There is no external USB socket to add a dongle.

The Bluetooth that NR7101 documentation mentions is an **aftermarket TTL serial
console** wired inside the enclosure. It is a debug console, not a network
interface, and it is not a reason to open a weatherproof case.

conwrt's existing Bluetooth code (`scripts/use_cases/fips_bluetooth_rfcomm.py`)
is FIPS mesh over RFCOMM. It is unrelated to phone tethering and cannot be
reused for it.

Conclusion: **BT tethering is out of scope.** The supported route is a Wi-Fi
client association to the phone's hotspot.

## The radio constraint that decides the topology

Measured with `iw phy phy0 info`:

```
valid interface combinations:
  * #{ IBSS } <= 1, #{ managed, AP, mesh point, P2P-client, P2P-GO } <= 4,
    total <= 4, #channels <= 1, STA/AP BI must match
```

`#channels <= 1` means the radio can present up to four client/AP interfaces
but **they must all be on the same channel**.

So the phone hotspot and StarGate can only run at the same time when the two
APs happen to land on the same 2.4 GHz channel — something neither side
guarantees. Treat concurrent phone + StarGate as unsupported.

**Therefore the phone uplink REPLACES the StarGate association.** It is not a
second simultaneous leg, and no failover design may assume it is one. This is
the single most important thing to tell an operator who expects "two uplinks".

## What already exists in conwrt

| Need | Status |
|---|---|
| Wi-Fi client (STA) provisioning | Exists — `scripts/profile/wifi.py`, `scripts/use_cases/net_roles.py` |
| Health-probed failover on NR7101 | Exists — `nr7101_failover` role, pbr + procd daemon |
| Phone-over-USB tethering | Exists for other hardware; **unusable here** (no external USB port) |
| Bluetooth PAN tethering | Does not exist (and cannot, see above) |
| Metering a *phone* uplink | **Missing** — see the warning below |

### The generic metered guard must not be used for this

`scripts/use_cases/net_roles.py` classifies uplinks by type: `sim` is metered,
**everything else is "free"** (`free_ifaces = [u["iface"] for u in uplinks if
u["type"] != "sim"]`). A phone hotspot is a non-SIM uplink, so the generic guard
would treat it as **unmetered** and lift its restrictions exactly when the phone
takes over.

Its arming rule is also inverted for this use case: it restricts traffic only
*while a free uplink is up* and logs `DISARMED: no free uplink — metered iface
back to normal routing` when the free link disappears. For a phone on a metered
mobile plan that is precisely backwards.

The NR7101 `nr7101_failover` role is better (per-leg `metered: true`, excluded
from the LAN policy by default) but it is still **role-time eligibility, not a
byte budget**. It has no authorization grant and no expiry.

## Design of this role

`ansible/roles/nr7101_phone_uplink` converges one opt-in phone uplink:

1. **Identity gate.** Refuses to touch a unit that is not `zyxel,nr7101`.
2. **Invariant assertions, before any change.** LAN DHCPv4/RA/DHCPv6/NDP must
   match the declared expectation, and wired management must be reachable. The
   role reads these and fails rather than silently "fixing" them.
3. **Separate interface and zone.** The phone gets its own UCI interface
   (`phonewan` by default) and its own firewall zone. It is *not* added to the
   ordinary `wan` zone, so it cannot inherit LAN forwarding that already exists.
4. **Deny-by-default forwarding.** The zone is created with `option forward
   'REJECT'`, and masquerading is only enabled when explicitly requested. Being
   associated must not, by itself, forward a single byte.
5. **Explicit metered marking.** The interface carries `metric 30` and is
   declared metered in the role's own variables, so a later failover converge
   does not mistake it for a free leg.
6. **No credential in the repo.** SSID and PSK are variables; the PSK is
   `no_log` and must be supplied from vault or `-e`.

### What this role deliberately does NOT do

- It does not authorize guest or client use of the phone uplink.
- It does not implement a byte budget, expiry, or accounting.
- It does not claim that a REJECT zone stops **router-originated** traffic
  (package updates, DNS, background jobs). That traffic follows the main table.
- It does not prove IPv6 is blocked.

Those are the remaining gates, listed below.

## Operator procedure (Android)

1. On the phone: enable the hotspot, set a password, and **force 2.4 GHz** where
   the OS offers a band choice. The NR7101 radio is 2.4 GHz only (MT7603E).
2. Expect the NR7101's existing Wi-Fi uplink to be **replaced**, not added to.
3. Converge the role with the SSID and PSK supplied out of band.
4. Verify, in this order, with the phone nearby and the unit still wired:
   - association (`iw dev phone-sta0 link`)
   - DHCP address on the phone interface
   - a bounded single request (`ping -c 2`) — no speed test, no package update
5. Confirm that the LAN still cannot reach the phone: with forwarding REJECT and
   no masquerade, a LAN client must fail to get out via `phonewan`.
6. Roll back by deleting the interface/zone and re-converging `nr7101_failover`
   to restore the StarGate leg.

## Gates that remain open

| Gate | Why it is open |
|---|---|
| Byte budget and expiry | Not implemented; a phone plan can be spent silently by any authorized flow |
| Router-originated traffic | Follows the main table; a REJECT zone does not bound it |
| IPv6 accounting | Not implemented; recommend leaving IPv6 off on the phone interface |
| Guest resale | Requires authenticated paid sessions plus accounting; mobile-plan terms apply |
| Live acceptance | Nothing here has been run against a real phone hotspot |

## Related

- `docs/nr7101/NR7101-WWAND-ADOPTION.md` — the cellular leg
- `ansible/roles/nr7101_failover/` — health-probed uplink selection
- conwrt#1117 — the StarGate association failure that motivated this lane
