# ADR 0019: Per-device keys instead of the fleet salt

Status: **Proposed — decisions open, for the owner.** Nothing here is
implemented beyond what it cites as merged (conwrt #1453, #1454 and #1457;
Amperstrand/BIP85KMS `main`). The decisions table in §8 is the artifact to
rule on; §§5–7 are a proposal and move with those rulings. Reversible: yes,
for every row of §8 marked *reversible* — each row names what would reopen it.
Date: 2026-12-27
Read at: conwrt `master` `495b8e12` and Amperstrand/BIP85KMS `main` `2538f48`.
Every statement about what conwrt does today names the file or function it
was read in.
Neighbours: [ADR-0018](ADR-0018-router-states-and-safe-base.md) (the safe
base; two of its open questions are the ones this answers),
[ADR-0013](ADR-0013-trust-on-first-boot.md) (first contact),
[ADR-0006](ADR-0006-desired-state-profiles.md) (profiles and secret
references), [ADR-0000](ADR-0000-adr-conventions.md) (conventions).
Plan of work: [state-fabric-roadmap.md](../roadmap/state-fabric-roadmap.md)
(S1 waits on this) and §12 below.

Layout, by the sections ADR-0000 asks for: Status is §1; Context is §2–§4;
Decision is §5–§7 (proposed) and §8 (the owner's); Consequences are §9, §10
and §12; Alternatives considered are the last column of §8; Open questions
are §8 and §11.

## 1. Status and purpose

**What this is.** The design proposal for replacing conwrt's fleet-wide salt
with per-device keys derived off the device. It is the document the owner
decides on. It is written for two readers: someone who knows this repository,
and someone who does not. For the second:

- **A unit** is one router. **The operator's host** is the computer that runs
  conwrt against units.
- **uci** is OpenWrt's configuration system; a unit keeps its configuration
  in uci files and in `/etc`.
- **dropbear** is the SSH server on an OpenWrt unit.
- **ASU** is OpenWrt's image builder as a service; `sysupgrade.openwrt.org`
  is the public instance and is conwrt's default
  (`DEFAULT_ASU_BASE`, `scripts/firmware-manager.py`). An **image request**
  sends a first-boot script (the `defaults`) to the builder, which bakes it
  into the image.
- **The fleet salt** is the `salt` parameter of the `fleet_identity` preset:
  one secret value that every unit's root password and management Wi-Fi key
  are derived from.
- **The key service** is [Amperstrand/BIP85KMS](https://github.com/Amperstrand/BIP85KMS)
  in its `fleet serve` form: a stateless derivation service, reached over ssh
  as a forced command, that computes `purpose + identifier → key` from one
  BIP-39 mnemonic and stores nothing. Its contract is
  [`docs/SCHEME.md`](https://github.com/Amperstrand/BIP85KMS/blob/main/docs/SCHEME.md),
  scheme `conwrt-bip85-v1`.
- **Adoption** is the sequence that turns a freshly flashed unit into a
  managed one: `conwrt adopt`, `conwrt configure`, and the chain that follows
  a flash.
- **The registry** is the private record of units (which unit exists, where,
  and in what state). It is not in this repository.
- **v1 and v2** are today's two derivations from the salt; **v3** is the
  derivation this document proposes (the service's scheme).

**What exists already.** The key service is built and deployed. conwrt has
its client (#1457, merged): `conwrt fleet-derive` on the command line and the
plan reference `secret://kms/<id>/<purpose>`, resolved by the Python applier
behind `conwrt configure` before anything is sent to a unit. What does not
exist is the switch itself: `fleet_identity` still derives on the unit from
the salt, and the root password cannot yet come from the service
(`scripts/profile/builder.py`, `build_plan`: "fleet identity v3, not built").

**How to read it.** §8 first. §2 is the case for acting. §9 is the proof the
whole change is gated on.

**What this is not.** Not an implementation plan with dates: §12 orders the
work and gives no estimates. Not a decision: every open question is in §8
with a recommended default and the cost of each way.

## 2. Why now, from the facts

Each item was read on 2026-12-27 at the head named above.

**One value, every unit.** The `fleet_identity` preset interpolates the fleet
salt into the shell it runs on the unit. That shell reads the unit's `eth0`
address, and derives, in one BusyBox invocation (`_build_ops`,
`scripts/use_cases/fleet_identity.py`; the Rust twin is
`crates/conwrt-core/src/plan/planners.rs`, around the `plan_fleet_identity`
script):

- the **root password**: the first N hex characters of
  `sha256("conwrt-fleet-v1:root:<salt>:<mac12>")`, N = 20 by default (80
  bits), set with `passwd root`;
- the **management Wi-Fi key**: the same with the domain
  `wifi:<network>` (network `fleet` by default), written to
  `wireless.default_radio0.key` as the key of an access point named
  `<prefix>_<mac12>`.

The host-side twins compute the same values from the salt and the MAC:
`scripts/fleet_secrets.py` (`derive`, deprecated) and
`crates/conwrt-core/src/identity.rs` (`derive_v1`, "FROZEN wire format";
`derive_v2`, an HKDF construction that only the host uses, through the Rust
`conwrt fleet-derive --mac --salt`).

**The MAC is public.** It is on the unit's label, and the preset puts it in
the unit's hostname and in the management SSID it beacons
(`<prefix>-<mac12>`, `<prefix>_<mac12>`). So whoever holds the salt holds
every unit's root password and management key, for every unit whose MAC they
can see — which is every unit in radio range or on the segment. Nothing else
is needed.

**The salt reached a public image builder.** Until #1453 merged
(2026-12-26), an image request with the preset enabled carried the salt in
the `defaults` it sent to the builder — the public instance by default — and
kept the whole script in clear in the cached build's `build.metadata.json`
(`scripts/firmware-manager.py`, `cmd_request`: `build_request["defaults"]`,
written before the cache lookup; the preset's `configure_via` defaults to
`"both"`, `scripts/use_cases/__init__.py`, so its script was in every such
request). The ruling on record is that the salt in use before the gate **is
exposed** and stays exposed until every credential derived from it has been
replaced (README, "Fleet-wide secrets never go to a public image builder").

**What closing the path did, and did not do.** #1453 and #1454 refuse an
image request whose `defaults` carry fleet-wide material unless the builder
is one the operator declared their own (`check_fleet_secrets`,
`scripts/firmware-manager.py`; the Rust gate on `conwrt image --defaults`,
keyed on the marker line `# conwrt-fleet-secret: yes`), before the version is
resolved, before the cache is read, before a dry run prints and before the
POST; the cache now holds the script's digest (`defaults_sha256`), and
entries written earlier are warned about and can be scrubbed. That stops the
next leak. It cannot recall the last one, and it changes nothing on a unit:
an image built with the preset still carries the salt on every unit it is
flashed to, because the unit computes its password from it (README, same
section).

**Which credentials that is.** From the code above:

| Credential | Derived on | From | Where it lives on the unit |
|---|---|---|---|
| root password | the unit (v1) | salt + the unit's `eth0` MAC | `/etc/shadow` (a hash) |
| management Wi-Fi key | the unit (v1) | salt + MAC, domain `wifi:<network>` | `/etc/config/wireless`, in clear |
| host-side lookups of both | the operator's host (v1 and v2) | the same | `conwrt fleet-derive`, `scripts/fleet_secrets.py` |

`provision.v1` derives its per-device envelope key from a fleet salt by the
same HKDF shape (`docs/PROVISION-V1.md`, "Keys";
`crates/conwrt-provision/src/keys.rs`, `device_key`) and says of that salt:
"compromised → all envelopes decryptable". Whether it is the same value as
the preset's is the operator's record to know; this document does not assume
it either way.

**So the salt has to be replaced, not just fenced.** The replacement already
exists: the key service derives each unit's keys from a mnemonic no agent
holds and the unit never sees. What is missing is the design for switching
conwrt to it — this document — and the owner's rulings in §8.

## 3. Goals and non-goals

**Goals.**

1. **No fleet-wide secret on a unit or at a builder.** A unit holds its own
   keys and nothing from which another unit's keys can be computed. An image
   request carries no secret at all (§5.1).
2. **A leak costs one unit.** An image file, a builder's request log, a unit
   in hand, a leaked value: each exposes that unit's credentials, which can
   then be moved (§6).
3. **Computable off the device, with no database.** The operator's host asks
   for a key when it places it; nothing derived is stored; the one secret is
   the mnemonic, in one place, plus the owner's offline backup.
4. **One setter, behind the proofs that exist.** Every credential conwrt
   places on a unit goes through the adoption path, after the specimen gate
   and the key proof (`ensure_root_password`,
   `scripts/conwrt/device_credentials.py`).
5. **No big bang.** Units on v1 and v2 keep their credentials until they are
   re-adopted; v1 and v2 change nothing (§10).

**Non-goals — what this design does not claim.**

- **A unit in hand always reveals its own keys.** Its Wi-Fi key and WireGuard
  key are in uci files in clear, its host key and root hash under `/etc`.
  Anyone with the unit's storage reads them. Per-device means the damage stops
  at that unit; it does not make a unit's own keys secret from someone
  holding the unit.
- **A stateless service has no revocation.** It cannot forget a key. What
  takes a key out of service is a change of identifier (§6) plus removing the
  public half wherever it was trusted — on the peers, not at the service.
- **No derivation on the unit.** The scheme is BIP-32 child-key derivation on
  the mnemonic; BusyBox `ash` has neither, and the unit must never hold the
  mnemonic. Units receive finished values only.
- **Not everything a router holds is derivable.** Certificate-authority and
  provider-issued TLS keys, eSIM secrets and VPN-provider credentials are
  issued by someone else; they keep arriving the way they do today.
- **Not the fleet signing key.** The Ed25519 key `provision.v1` verifies
  envelopes with is not in scope.
- **No trusted boot, no TPM, no hardware signer.** The service's key source
  is a file; a signer-backed source is the service's own extension point and
  is not designed here.
