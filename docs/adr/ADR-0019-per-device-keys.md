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

## 4. Threat model

Six attackers the brief of this work named, and one this design adds. "Today"
is v1/v2. "Under this design" means after the unit in question was adopted on
v3; a unit still on v1 or v2 answers as it does today.

| Attacker holds | Today | Under this design |
|---|---|---|
| **(a) the old salt** | Every unit's root password and management Wi-Fi key — the MACs are public (§2) — and the same values from the host twins. If `provision.v1`'s salt is the same value, every envelope too. | **Nothing new.** v3 keys derive from the mnemonic, not from the salt. A unit still on v1/v2 stays open exactly as today, so this row's relief arrives unit by unit, with re-adoption (§10). |
| **(b) a unit** | Its own keys: the Wi-Fi key and any WireGuard key in uci files in clear, the root hash, the host key under `/etc`. And on a unit flashed from an image built with the preset, **the salt itself** — the image's first-boot script carries it — so the whole fleet. | Its own keys, and no more (non-goal 1). Nothing fleet-wide is on the unit: no salt (§5.2), no secret in the image (§5.1). |
| **(c) an image file** | With the preset: the salt, so the fleet. Otherwise: the root password baked for that image (a random one per request, or a literal), the shared account or PSK parameters of other use cases, and the operator's public key. | The operator's public key and no secret (§5.1; decisions 2–4). If the bake keeps a per-device random password, that one password: one unit's door, never the fleet's. |
| **(d) a copy of an image builder's request log** | Before the #1453/#1454 gate: the salt, so the fleet. After it: a per-device random root password (one unit's door); a literal password, if one was given (every unit built from that configuration); the shared parameters. | No secret (decisions 2–4). |
| **(e) the key-service client key** | Nothing: no unit asks the service yet. | **Every key of every identifier**, for any purpose, on demand, for as long as the line exists. This is the one place the design concentrates power. What bounds it: the line can carry a source restriction (`from=`), there is one line per operator's host, deleting a line is its revocation, and the service writes an audit line before it answers (§7). |
| **(f) the fleet mnemonic** (never held by an agent) | — | Every key of every device, permanently: a new mnemonic is a new fleet. The same class as the salt today — in one file and the owner's offline backup, instead of on every unit, in every image and in every request log. |
| **(g) a seat on the segment between the operator's host and the unit, during adoption** *(added here)* | The applier's transport does not check the unit's host key (`ssh_utils.ssh_cmd`: `StrictHostKeyChecking=no`, `UserKnownHostsFile=/dev/null`), and the preset's script travels with the salt in it: an impostor at the unit's address is handed the fleet. | The keys of that one unit. With the host key derived and installed (§5.7) every later session can be pinned against a key the operator's host knew before it dialled; the first session stays trust-on-first-use unless the species has a serial console or TOFB (ADR-0013). |

Two things the table says plainly. First, the design does nothing for (a)
until a unit is re-adopted: that is why §10 is an order of re-adoption, and
why the bench goes first. Second, (e) is real: a client key is worth the
whole fleet's v3 keys. It is strictly better than today's equivalent — the
salt, which is worth the whole fleet and also sits on every unit — only if
the key stays on the operator's host, one line per host, and the trail can
say who asked (§7, the attribution decision).

## 5. The design

Everything in this section is proposed. Where it rests on something built,
the text says so.

### 5.1 What an image carries

**No secret.** An image request carries what is not secret and what a first
boot needs: the operator's SSH **public** key (`_ssh_key_firstboot`,
`scripts/profile/builder.py` — it proves the key landed before it turns
password login off), the rogue-DHCP triple (`StepKind.DHCP_DISABLE`), the
hostname pattern, the LAN-address mode, packages, and the non-secret parts
of use cases. Under this design a request can go to any builder, the public
one included, because there is nothing in it to leak.

**What stops travelling.** The fleet salt: v3 has none. The root password:
it is set at adoption (decision 2), not baked.

**What travels today and needs a ruling.** Three things still go to whatever
builder `CONWRT_ASU_BASE` names, and the #1453 gate does not refuse them
because each is classed as one image's business:

- a **per-device random root password** — the default
  (`[password] mode = "random"`, `config.example.toml`; drawn per request by
  `resolve_request_auth`, `scripts/conwrt/firmware.py`; baked by
  `_password_firstboot`, `scripts/profile/builder.py`);
- a **literal password** (`[password] mode = "<literal>"`, `flash
  --password`): the same on every unit built from that configuration;
- the **shared account and PSK parameters of other use cases** — the #1453
  review record names ddns, iot, mesh11sd, the VPN providers,
  wireguard-client and cashu-vpn-client. Exactly one parameter in the tree is
  declared fleet-wide today: `fleet_identity.salt`.

Decisions 2, 3 and 4 rule on these. The recommended defaults leave an image
with no secret at all.

**Two ways to deliver a unit's keys.**

- **Mode A — a generic image, then adoption** (recommended). One image
  serves every unit of a species; the unit's keys arrive at adoption over the
  key-authenticated path (§5.5). It works with a public builder. Its cost is
  the interval between first boot and adoption, in which the unit has no root
  password and no management key yet (§5.6).
- **Mode B — a per-unit image, from a builder the operator declared their
  own.** The operator's host knows the unit's identifier from the registry,
  derives that unit's keys, and bakes them into that one image. No interval.
  Its costs: a self-hosted builder, one image per unit, and an image file
  that *is* that unit's credentials.

### 5.2 The identifier

**Which address.** The service's identifier is `mac:` followed by twelve
lower-case hex digits, with an optional collision suffix (`#n`, §6): the
unit's **permanent base address** — the vendor-assigned address that a reboot
or a reflash does not change. It is not simply "`eth0`". On a DSA board (most
current OpenWrt hardware) `eth0` is the CPU-facing conduit and carries a
locally administered address that changes; the factory address is on the
bridge (`scripts/profile/builder.py`, the `LAN_IP_MAC_HASH` step's comment;
`scripts/conwrt/device_credentials.py`, `mac_probe`'s docstring). v1 reads
`eth0` (`scripts/use_cases/fleet_identity.py`, `_mac=$(cat
/sys/class/net/eth0/address)`), so on such a board the on-unit derivation and
a host twin that key off another address need not agree; this document
records that as a reason to fix the identifier, not as a reproduced finding.

**One decision place, already written.** conwrt already answers "which
address identifies this unit" in one function: `mac_probe()` in
`scripts/conwrt/device_credentials.py`. It chooses by stability, not by name
order — the port the device tree labels `lan`, then a bridge or VLAN that is
up, then `eth0`, then any ethernet device — and a locally administered
address never outranks a vendor one; when the unit has nothing else, the
probe still returns it, marked `random`, with a warning that it must not key
a credential record. v3 takes the identifier from exactly this probe.

**Read from the unit, never from the profile.** The identifier is read over
the unit's key-authenticated path during adoption and compared with what the
registry says (§5.5). A profile carries `self` (§5.3), not twelve hex digits
for the unit it configures. A unit whose probe answers `random` has no stable
identifier and is refused: there is nothing to derive from that would still
name it after a reboot.

**A model with no stable address.** A virtual machine has whatever address
its definition gives it. The identifier is then the address the definition
pins — stable by configuration, not by hardware — and the definition is part
of what the registry records. The service's grammar accepts `mac:` only;
serial and UUID identifiers are reserved for a later version of the scheme
(SCHEME.md §2). Decision 11 rules on a unit that has neither.

**The bump.** `mac:<mac12>#n` is a different identifier, and derives
different keys (§6). The unit cannot know its own bump; the registry records
it (`idx_bump`) and the operator's host applies it when it resolves `self`.
Without a registry record the bump is zero.

### 5.3 The reference in a profile

Today a secret-valued field can be a reference, `secret://kms/<id>/<purpose>`,
with a literal identifier that is **used as given and not compared with the
unit being configured** — "a profile written for one unit configures
whichever unit it is pointed at" (README, "Per-device keys from the key
service"). Under this design the reference is a template:

- `secret://kms/self/<purpose>` names **the unit being configured**. The
  applier replaces `self` with the identifier it read from the unit (§5.2),
  with its bump, before any request is built; the service only ever sees a
  literal identifier. One profile then serves every unit of a role, and each
  unit receives its own keys.
- `secret://kms/<id>/<purpose>` with another unit's identifier names **a
  peer**. Unit A's WireGuard interface needs unit B's *public* key; A's
  profile names B's `wg`, and the client asks the service with
  `public_only: true`. The service then omits every `value` from the response
  (SCHEME.md §6), so the only thing that can be written into A's
  configuration is B's public half: A cannot obtain B's private key this way,
  not even by mistake. The same holds for a host key, a Nostr key or an age
  recipient.

```toml
[use_cases]
enabled = ["fleet_identity", "wireguard-client"]

[use_cases.fleet_identity]      # v3: no salt parameter
hostname_prefix = "ap"
wifi_network = "mgmt"           # the management key is wifi:mgmt, derived per unit

[use_cases.wireguard-client]
private_key = "secret://kms/self/wg"                    # this unit's interface key
peer_public_key = "secret://kms/mac:020000000001/wg"    # the peer's public half
endpoint_host = "vpn.example.org"
```

(The peer's identifier above is the service's published test one; it is on
no unit.)

A **private** value of another unit — a WireGuard preshared key, which both
ends must hold (§5.7) — is the one case where one host legitimately places
another unit's secret. That is what the override of §5.4 is for.

### 5.4 The binding rule

**Recommended default (decision 1): the client refuses a private reference
that names another unit.** When a run is about to ask the service for a value
of an identifier that is not the unit it read in §5.2, it stops before
anything is sent and names the two identifiers. Public-only asks for a peer
are always allowed (§5.3). A private ask for another unit needs an explicit
override on the command — given by the operator's host for a peer's
preshared key, for a provisioning server sealing to a unit (§5.7) — and the
run says so in its log: the identifier and the purpose, never a value.

What the rule protects against is an accident, not the operator: a profile
written for A, pointed at B, would otherwise put A's keys on B — two units
with one WireGuard key, one host key, one root password — silently, and
would do so today. The operator's host that holds the client key can ask the
service for anything regardless; the rule makes the deliberate case say its
name, in the run's log and in the service's audit line.

### 5.5 The adoption flow, step by step

On top of what #1457 built. "Built" marks a step that exists; the rest is
proposed.

0. **Before anything is dialled.** The unit has a registry record with its
   identity block — identifier, derivation `bip85-v1`, bump (§7) — and a
   `fleet check` over the complete registry, every Wi-Fi network named,
   exited 0. The key service's endpoint is configured on the operator's host
   (`CONWRT_KMS_SSH_TARGET`, `CONWRT_KMS_IDENTITY`, or `[kms]` in
   `config.toml`).
1. **Identity gate.** Reach the unit and prove the specimen: read its
   hardware addresses over the path (`hardware_addresses_cmd`,
   `scripts/conwrt/device_credentials.py`) and refuse the whole run unless
   the registry's identifier is among them — the gate `ensure_root_password`
   already applies (`expect_mac`, `CONWRT_EXPECT_MAC`; `conwrt adopt --mac`).
   Then read the identifier itself with `mac_probe()` and require that it is
   the registry's. Built, as the specimen gate; the identifier read is the
   new part.
2. **Key proof.** Prove that a key of this host is on the unit as a bare
   line of `authorized_keys` — from the file, never from a login that worked,
   because on a blank unit every login works (`_key_proof`,
   `scripts/conwrt/device_credentials.py`). Built. It precedes any password
   change, exactly as today.
3. **Validate the endpoint.** `ReferenceResolver.check()` reads the endpoint
   from configuration and dials nothing (built, `scripts/conwrt/kms.py`). A
   dry run stops here and prints the plan with its references in place.
4. **Resolve every reference — before anything is sent.** Once per distinct
   reference (built: `_resolve_references`, `scripts/profile/apply.py`);
   `self` becomes the identifier of step 1; a peer's reference is asked
   `public_only`; a private foreign ask needs the override of §5.4 and is
   refused without it. A run that cannot resolve one reference sends
   nothing: the unit is left as it was. Built, except for `self`, the
   public-only ask and the override.
5. **Apply.** The plan's steps, with each value on the unit-bound script's
   stdin, never in a command line (built: `_run_ssh`). The root password goes
   through the one setter — `ensure_root_password(provided=<root_pw>,
   replace=True)` — which records first, sets `passwd root` from stdin and
   re-probes; the replacement is allowed only behind the proof of step 2.
   Built as the setter; taking its value from a reference is the new part.
6. **Read back, without printing a value.** A uci value is compared and only
   the verdict is logged. Where a key has a public half, the unit proves it
   holds the right private one: `wg show <interface> public-key` and the
   `dropbearkey -y` public line are compared with the `public` the service
   returned, and only the match is logged. The shadow field is read as a
   length, never printed. New.
7. **Record.** The registry (§7): derivation, identifier, bump, the public
   halves, the time. The local recovery record
   (`data/device-credentials.jsonl`) stores the identifier and the
   derivation — not the value, which the service can produce again
   (decision 17). The service's audit line is the record of what was asked.

The run is convergent by construction where the steps are: a second run
finds the password set (`ensure_root_password` leaves an existing password
alone unless `replace` is asked) and the uci values equal.

### 5.6 First boot without an on-unit password

In mode A a freshly flashed unit comes up with no root password. What it
has is what the image baked: the operator's public key, verified by the
first-boot script before it turns password login off; the IPv6 link-local
address, which answers from boot whatever the IPv4 configuration is; and
the rogue-DHCP triple, so it is not a rogue server while it waits. The
management SSID comes up encrypted when adoption applies its `wifi:<net>`
key — or at first boot, in a per-unit image (mode B).

Adoption runs in the order today's adopt ladder runs (`scripts/conwrt/adopt.py`:
alive, shell, rogue, management IP, key, v4, password), and the root
password is **the last rung**, for the reason that ladder gives: every
earlier rung needs the door it closes. It is set behind the key proof, so a
wrong password cannot lock the operator out — the public key stays valid
throughout, and so does the management SSID once it is up, because nothing
in the password step touches either.

The interval is the cost of mode A, and it is bounded by the rule ADR-0018
already states: an unprovisioned router is never a fresh OpenWrt with a
blank root password and DHCP on (D3). The chain that flashes a unit ends
with the password audit, as it does today (README, "Root password after a
flash"); a unit is not left in the interval on purpose. Two details keep
the interval short and safe: the image bakes the rogue-DHCP triple when the
configuration asks for it (`disable_dhcp`, `build_plan`), and a v3 image
does not ship a web configuration interface unless asked for one — on a
unit with a blank root password such an interface is a remote root login
(`scripts/conwrt/device_credentials.py`, module docstring). In mode B there
is no interval.

### 5.7 The key types

What each purpose is for, what it replaces, and who else needs the public
half. The purposes and their encodings are the service's (SCHEME.md §3);
conwrt's grammar lists the same ones (`KMS_PURPOSE_PATTERN`,
`scripts/profile/plan.py`).

| Purpose | What it is for | Today | Under this design | Who else needs the public half |
|---|---|---|---|---|
| `root_pw` | The root password: the login of last resort on the unit | v1 on the unit from the salt; or a random or literal password baked into the image | Derived per unit; set at adoption through the one setter (§5.5) | Nobody |
| `wifi:<net>` | A WPA pre-shared key — the management SSID, or an SSID the unit serves or joins | v1 for the management SSID; an operator's value or a reference for the others (README) | `wifi:mgmt` per unit for the management SSID; a shared SSID is decision 5 | The stations that join it: they are told this unit's key, as today |
| `ssh_hostkey` | The unit's SSH host key (Ed25519, an OpenSSH private key file) | Generated on the unit, as OpenWrt's first boot does and `scripts/tofb-device.sh` does for enrollment; never pinned by the Python applier (`ssh_utils.ssh_cmd`); pinned on the Rust apply path (`--trust-host-key`, `docs/PROFILE-V1.md`) | Derived per unit and installed at adoption; from then on the operator's host dials with a key it knew beforehand — the (g) row of §4. The value is a file of several lines, which the applier today refuses for inline use (`value_of`, `scripts/conwrt/kms.py`: "it needs a consumer that writes a file") | The operator's `known_hosts` and the registry; no peer |
| `wg` | The unit's WireGuard interface key (X25519) | `wg genkey` on the unit at apply (`private_key` defaults to `generate`, `scripts/use_cases/wireguard_client.py`) or a provider's key; the public half is read back and registered with the server afterwards (`_register_wireguard_post_flash`, `scripts/conwrt/postflash.py`) | Derived; the public half is known before the unit exists, so a peer or a server is configured first and nothing is read back | Every peer, in its own configuration (§5.3) |
| `wg_psk` | A WireGuard preshared key: 32 bytes, symmetric | Generated or operator-supplied | Derived under one unit's identifier. The other end must hold the same value, so one of the two hosts asks for the other's `wg_psk` under the override (§5.4): a preshared key is shared material by definition | The other end — its private value |
| `provision_key` | The per-device key `provision.v1` seals an envelope with (`/etc/conwrt/device.key`) | HKDF from a fleet salt, host-side, injected (`docs/PROVISION-V1.md`, "Keys") | From the service instead — a new domain by construction ("rotation is a new `provision.v1` domain"); whether that is in the first cut is decision 16 | The provisioning server, to seal to the unit |
| `nostr` | A Nostr identity (`nsec`, as NIP-19 bech32) for the role presets that place one | Operator-supplied (`npub` and `nsec` in `ap-nostr-id`, `nsec` in `vpn-node` — both presets untested) or generated at random (`scripts/generate_nostr_keypair.py`) | Derived, if a router carries a Nostr key at all: ADR-0018 D6 says "No Nostr keys on routers" and leaves whether those presets stay on the role list open. The scheme — NIP-06, or the BIP-85 application `128002'` — is decision 8 | Peers that address the unit: the `npub` |
| `age` | An age identity (X25519): the unit as a recipient of encrypted material | Not placed by conwrt; the purpose exists in the service and in conwrt's grammar | A recipient for material encrypted to the unit — its configuration, or a backup in transit | Whoever encrypts to it: the `age1…` recipient |

### 5.8 What leaves the unit, and what is logged

**Nothing private leaves the unit.** The unit never holds the mnemonic and
computes nothing from it; it holds its own values, and gives up only their
public halves (§5.5, step 6).

**On the operator's host** a value lives in the resolver for the length of
one run and is dropped when the run ends, however it ends
(`ReferenceResolver.forget`, called in `apply_plan`'s `finally`). It goes to
the unit on stdin, in no command line, and in no log line (built). The one
line that could carry a value — the unit's stderr on a failed step — is
scrubbed by exact match today (`_without_secrets`, `scripts/profile/apply.py`),
which misses a tool that echoes part of a value: decision 13.

**The audit is on the service.** One line per request, written before the
response is released and required for it: the key that authenticated (where
the host's sshd reports it), the client address, the seed's master
fingerprint, the identifier, the purposes and whether the ask was
public-only — never a value (SCHEME.md §7). A request that is refused is
audited too. The trail is the operator's to read on the service's host; the
client keeps nothing of it (`_reason_of`, `scripts/conwrt/kms.py`).

**What the unit can tell a local reader** is unchanged: the Wi-Fi key in
`/etc/config/wireless`, a WireGuard key in `/etc/config/network`, the host
key under `/etc/dropbear` (non-goal 1). Per-device derivation narrows what a
stolen unit is worth; it does not hide a unit's own keys from someone holding
it.
