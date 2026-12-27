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
   request carries no secret at all (§5.1) — the target of decision 2; its
   default until that work lands keeps one per-device value in the bake.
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

Six attackers, and one this design adds. "Today" is v1/v2. "Under this
design" means after the unit in question was adopted on v3; a unit still on
v1 or v2 answers as it does today.

| Attacker holds | Today | Under this design |
|---|---|---|
| **(a) the old salt** | Every unit's root password and management Wi-Fi key — the MACs are public (§2) — and the same values from the host twins. If `provision.v1`'s salt is the same value, every envelope too. | **Nothing new.** v3 keys derive from the mnemonic, not from the salt. A unit still on v1/v2 stays open exactly as today, so this row's relief arrives unit by unit, with re-adoption (§10). |
| **(b) a unit** | Its own keys: the Wi-Fi key and any WireGuard key in uci files in clear, the root hash, the host key under `/etc`. And on a unit flashed from an image built with the preset, **the salt itself** — the image's first-boot script carries it — so the whole fleet. | Its own keys, and no more (non-goal 1). Nothing fleet-wide is on the unit: no salt (§5.1), no secret in the image (§5.1). |
| **(c) an image file** | With the preset: the salt, so the fleet. Otherwise: the root password baked for that image (a random one per request, or a literal), the shared account or PSK parameters of other use cases, and the operator's public key. | Under decision 2's default until its work lands, the per-device random password — one unit's door, never the fleet's; under its target, with decisions 3 and 4, the operator's public key and no secret (§5.1). |
| **(d) a copy of an image builder's request log** | Before the #1453/#1454 gate: the salt, so the fleet. After it: a per-device random root password (one unit's door); a literal password, if one was given (every unit built from that configuration); the shared parameters. | Under decision 2's default until its work lands, that one unit's random password; under its target, with decisions 3 and 4, no secret (§5.1). |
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
boot needs, each when the configuration asks for it: the operator's SSH
**public** key (`_ssh_key_firstboot`, `scripts/profile/builder.py` — it
proves the key landed before it turns password login off), the rogue-DHCP
triple (`StepKind.DHCP_DISABLE`), the hostname pattern, the LAN-address mode,
packages, and the non-secret parts of use cases. Under this design a request
can go to any builder, the public one included, because there is nothing in
it to leak.

**What stops travelling.** The fleet salt: v3 has none. The root password:
under decision 2's target it is set at adoption, not baked. Until that work
lands, decision 2's default keeps today's per-device random password in the
bake — a per-device value, one unit's door, never the fleet's — and the
adoption rotates it.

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

Decisions 2, 3 and 4 rule on these. Decision 2's target, with the defaults of
3 and 4, leaves an image with no secret at all; decision 2's default until
that work lands keeps the first of the three.

**Two ways to deliver a unit's keys.**

- **Mode A — a generic image, then adoption** (recommended). One image
  serves every unit of a species; the unit's keys arrive at adoption over the
  key-authenticated path (§5.5) — under decision 2's target as the last step
  of the chain that flashed the unit, and until then as a rotation of the
  baked random password, over the key door. It works with a public builder.
  Under the target its cost is the interval between first boot and that
  step, in which the unit has no root password and no management key yet:
  outside the safe base, for as long as the interval lasts (§5.6); under the
  default, one per-device secret in each image request.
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
order — the port the device tree labels (`lan`, `lan1…`, `ethernet`), then a
bridge or VLAN that is up, then `eth0`, then any other ethernet device — and
a locally administered address never outranks a vendor one; when the unit has
nothing else, the probe still returns it, marked `random`, with a warning
that it must not key a credential record. v3 takes the identifier from
exactly this probe.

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

A **private** value of another unit — one that has no public half to ask
for instead — is the case where one host legitimately places another unit's
secret. There are three: a WireGuard preshared key, which both ends must
hold (§5.7); a provisioning server sealing an envelope to a unit with that
unit's `provision_key` (§5.7); and a station that must join another unit's
access point, since a `wifi:<net>` key is symmetric and has no public half —
the station's profile asks for the access point's `wifi:<net>` under the
override. That is what the override of §5.4 is for.

### 5.4 The binding rule

**Recommended default (decision 1): the client refuses a private reference
that names another unit.** When a run is about to ask the service for a value
of an identifier that is not the unit it read in §5.2, it stops before
anything is sent and names the two identifiers. Public-only asks for a peer
are always allowed (§5.3). A private ask for another unit needs an explicit
override on the command — given by the operator's host for a peer's
preshared key, for a provisioning server sealing to a unit, or for a station
joining another unit's access point (§5.3, §5.7) — and the run says so in
its log: the identifier and the purpose, never a value.

What the rule protects against is an accident, not the operator: a profile
written for A, pointed at B, would otherwise put A's keys on B — two units
with one WireGuard key, one host key, one root password — silently, and
would do so today. The operator's host that holds the client key can ask the
service for anything regardless; the rule makes the deliberate case say its
name, in the run's log and in the service's audit line.

### 5.5 The adoption flow, step by step

On top of what #1457 built. "Built" marks a step that exists; the rest is
proposed.

**Entry.** Through the key door — `conwrt configure`, or the configuration
the flash chain runs after the flash — for every unit that already has a
password, which is every unit on v1 or v2 and every re-run. `conwrt adopt`,
which dials the blank-password door, keeps its place only for a unit that is
blank and still takes password login (§5.6).

0. **Before anything is dialled.** The unit has a registry record with its
   identity block — identifier, its current derivation, bump (§7) — and a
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
   dry run does not come this far: it prints the plan with its references in
   place and asks nothing (built, `apply_plan`).
4. **Resolve every reference — before any plan step is sent.** Once per
   distinct reference (built: `_resolve_references`, `scripts/profile/apply.py`);
   `self` becomes the identifier of step 1; a peer's reference is asked
   `public_only`; a private foreign ask needs the override of §5.4 and is
   refused without it. A run that cannot resolve one reference applies no
   plan step and leaves the unit as it was. "Nothing is sent" is true of
   the plan's steps, no further: before `apply_plan`, `conwrt configure` has
   already read the unit's LAN address and installed the operator's key
   idempotently (`cmd_configure`, `scripts/conwrt/commands_configure.py`) —
   the #1457 review record notes the same. Built, except for `self`, the
   public-only ask and the override.
5. **Apply.** The plan's steps, with each value on the unit-bound script's
   stdin, never in a command line (built: `_run_ssh`). The root password goes
   through the one setter — `ensure_root_password(provided=<root_pw>)` —
   which records first, sets `passwd root` from stdin and re-probes. The
   run that moves the unit off v1/v2 passes `replace=True`, because a
   password exists and is the v1 one; that replacement is allowed only
   behind the proof of step 2. A rerun on a unit already on v3 passes
   nothing of the kind and leaves the password alone. Built as the setter;
   taking its value from a reference is the new part. The flash chain calls
   the same setter at its end (`_harden_root_password_post_flash`,
   `scripts/conwrt/flash_dispatcher.py`: "the LAST step of the chain"), which
   under decision 2's target (§12, step 4) is where a flashed unit leaves
   the interval of §5.6 — and which today is skipped under key-only.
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

### 5.6 First boot without an on-unit password: the flash-to-adoption interval

**What a unit is in the interval.** In mode A a freshly flashed unit comes
up with no root password of its own. What it has is what the image baked:
the operator's public key — and the first-boot script turns password login
off once it has verified that key (`_ssh_key_firstboot`,
`scripts/profile/builder.py`); the rogue-DHCP triple, which the
configuration asks for by default (`disable_lan_dhcp`,
`scripts/config.py`); the deterministic LAN address; and the IPv6 link-local
address, which answers from boot whatever the IPv4 configuration is.

A unit without a root password is **outside the safe base** of ADR-0018: D3
asks for "a derived root password — not blank", and that ADR's open
questions say a path that produces a unit without its credentials "reopens
D3". The missing management key (below) is a second invariant unmet. This
design produces such a unit for the length of the interval; three ways to
handle that are decision 2's subject:

- **(a) No password in the bake; adoption as a separate command.** The
  interval lasts until an operator runs the adoption. Its closing is a rule
  to remember — the same session as the flash, never a unit left unattended
  — and a chain that breaks after the flash leaves a keyed, blank unit until
  someone returns.
- **(b) Today's per-device random password in the bake**
  (`[password] mode = "random"`, the default; drawn per request by
  `resolve_request_auth`, `scripts/conwrt/firmware.py`; recorded in
  `data/device-credentials.jsonl`). The unit is never blank; adoption
  **rotates** that password to the derived one through the setter, with
  `replace=True` behind the key proof. The price is one per-device secret in
  every image request and every image file — one unit's door, for as long as
  that password is the unit's — and a value in the recovery record until the
  rotation.
- **(c) No password in the bake, and the chain that flashes ends with the
  adoption** — the **target**, and a work item (§12, step 4): not what the
  code does today. The chain's last step is the root-password audit
  (`_harden_root_password_post_flash`, `scripts/conwrt/flash_dispatcher.py`:
  "the LAST step of the chain") — but it is **skipped by design** under the
  one "no password in the bake" that exists today, key-only (`--no-password`,
  `[password] mode = "key-only"`; `resolve_request_auth`,
  `scripts/conwrt/firmware.py`): "key-only requested — left as it is (blank
  if the image carries none, and dropbear accepts it)"
  (`scripts/conwrt/flash_dispatcher.py`). And the step's result is ignored: a
  flash whose last step could not set a password exits 0 with a log line.
  So today a key-only flash leaves the unit keyed and blank, with nothing to
  close the interval; and a flash that bakes a password — the default,
  `mode = "random"` — is (b). (c) becomes true when the rung runs whenever
  the profile carries a `self/root_pw` reference, in place of the key-only
  skip, and the chain fails — or records the unit as pending adoption in
  its exit status and its output — when that step cannot complete. Under it
  the audit's password is the derived `root_pw`, the interval is the one
  between the unit's first boot and the chain's last step — minutes, inside
  one tool run — and it closes with no rule to remember.

**What the code does today, in one line.** With a key in the bake and the
default password mode, a flash is (b): the chain sets or confirms a
per-device random password and records it. With `--no-password` or
`mode = "key-only"` the chain skips its last step and exits 0, and the unit
stays keyed and blank until something else adopts it.

**Why (c) is the target.** Three reasons, each from the code. First, with a
key in the plan the first-boot script turns password login off once the key
has landed, so under (b) the baked password is not a second SSH door during
the interval either: (b) buys the letter of D3 and a recorded value, not a
way in. Second, (c) keeps every image and every image request free of
secrets — the builder's log and the image file are then worth no unit at
all — where (b) puts one unit's door in each. Third, (c) closes the interval
with the chain's own last step, made to run in this case, rather than with a
rule to remember, which is (a)'s weakness. And it makes the interval what
ADR-0018's roadmap asks of key-only: an explicit, recorded deviation (S1:
"either removes the mode or makes it an explicit, recorded deviation"), not
a silent one. (b) is the default until that work lands because it is what
the code does, and because a keyed, blank unit with nothing to close the
interval is the worst of the three.

**What (c) costs, once it exists.** The interval exists, and for its length
the unit has one door, the key, on a species without a console — a species
with a serial console has a second door throughout — and D3 of ADR-0018 is
reopened for that length. A chain that breaks after the flash leaves the
unit keyed and blank until the key path answers again — and under (c) the
chain says so in its exit status, not only in a log line. (c) presumes the
public key in the bake (safe-base invariant 2) and the chain's audit, which
sets no password on a unit where no key of the host is proven
(`ensure_root_password`): a profile that bakes no key cannot use (c) and
keeps (b). And an image that ships a system-auth service must not use (c)
without removing it, because on a unit with a blank root password such a
service is a remote root login (`scripts/conwrt/device_credentials.py`,
module docstring).

**The management access point in the interval.** Mode A cannot bake an
encrypted access point: its key arrives at adoption. What the image can
carry is the isolated management network with its access point disabled
(§5.7, `wifi:<net>`; §12), or no management access point at all; the
management access point is encrypted from adoption on. In mode B it is
encrypted at first boot, and there is no interval.

**How adoption is entered.** Two commands adopt today, and they dial
different doors. `conwrt adopt` reaches the unit through the blank-password
door for every rung but the last, and closes that door with the last; it is
deliberately not re-runnable on a unit that has a password
(`scripts/conwrt/adopt.py`: "adopt is not re-runnable on a unit it has
completed — the door it dials is shut. That is the point; use the key
(configure) or re-flash"). `conwrt configure` dials
the key door: it installs the operator's key idempotently, applies the plan,
and ends with the password audit (`cmd_configure`,
`scripts/conwrt/commands_configure.py`). Under this design the flow of §5.5
is entered through the key door for every unit that already has a password —
every unit on v1 or v2, and every re-run. `conwrt adopt` keeps its place for
a unit that is blank and still takes password login: a never-adopted unit on
a stock image, or one flashed without a key. A unit left in the interval
under (c) is not among them — the baked key turned password login off, so
adopt's blank door is shut for it — and is re-entered by `conwrt configure`,
by the key. Both commands end with the root password as the last step, for
the reason the adopt ladder gives: an earlier step may need the door it
closes.

### 5.7 The key types

What each purpose is for, what it replaces, and who else needs the public
half. The purposes and their encodings are the service's (SCHEME.md §3);
conwrt's grammar lists the same ones (`KMS_PURPOSE_PATTERN`,
`scripts/profile/plan.py`).

| Purpose | What it is for | Today | Under this design | Who else needs the public half |
|---|---|---|---|---|
| `root_pw` | The root password: the login of last resort on the unit | v1 on the unit from the salt; or a random or literal password baked into the image | Derived per unit; set at adoption through the one setter (§5.5) | Nobody |
| `wifi:<net>` | A WPA pre-shared key — for an access point the unit serves (its management access point, or a shared one), or for one it joins as a station | v1 for the `fleet-identity` access point (`wifi:<network>`, `scripts/use_cases/fleet_identity.py`); an operator's value or a reference for the others (README) | A per-device key for every access point the unit offers for its own management — the `fleet-identity` access point's `wifi:<network>` and the isolated management network's `wifi:mgmt`. Which access point that is, and how isolated, is decision 5's subject (below) | The stations that join it. They are told this unit's key by hand (`conwrt fleet-derive`), or a station's profile asks for the access point's `wifi:<net>` under the override of §5.4: the key is symmetric and has no public half |
| `ssh_hostkey` | The unit's SSH host key (Ed25519, an OpenSSH private key file) | Generated on the unit, as OpenWrt's first boot does and `scripts/tofb-device.sh` does for enrollment; never pinned by the Python applier (`ssh_utils.ssh_cmd`); pinned on the Rust apply path (`--trust-host-key`, `docs/PROFILE-V1.md`) | Derived per unit and installed at adoption; from then on the operator's host dials with a key it knew beforehand — the (g) row of §4. The value is a file of several lines, which the applier today refuses for inline use (`value_of`, `scripts/conwrt/kms.py`: "it needs a consumer that writes a file") | The operator's `known_hosts` and the registry; no peer |
| `wg` | The unit's WireGuard interface key (X25519) | `wg genkey` on the unit at apply (`private_key` defaults to `generate`, `scripts/use_cases/wireguard_client.py`) or a provider's key; the public half is read back and registered with the server afterwards (`_register_wireguard_post_flash`, `scripts/conwrt/postflash.py`) | Derived; the public half is known before the unit exists, so a peer or a server is configured first and nothing is read back | Every peer, in its own configuration (§5.3) |
| `wg_psk` | A WireGuard preshared key: 32 bytes, symmetric | Generated or operator-supplied | Derived under one unit's identifier. The other end must hold the same value, so one of the two hosts asks for the other's `wg_psk` under the override (§5.4): a preshared key is shared material by definition | The other end — its private value |
| `provision_key` | The per-device key `provision.v1` seals an envelope with (`/etc/conwrt/device.key`) | HKDF from a fleet salt, host-side, injected (`docs/PROVISION-V1.md`, "Keys") | From the service instead — a new domain by construction ("rotation is a new `provision.v2` domain"); whether that is in the first cut is decision 16 | The provisioning server, to seal to the unit |
| `nostr` | A Nostr identity (`nsec`, as NIP-19 bech32) for the role presets that place one | Operator-supplied (`npub` and `nsec` in `ap-nostr-id`, `nsec` in `vpn-node` — both presets untested) or generated at random (`scripts/generate_nostr_keypair.py`) | Derived, if a router carries a Nostr key at all: ADR-0018 D6 says "No Nostr keys on routers" and leaves whether those presets stay on the role list open. The scheme — NIP-06, or the BIP-85 application `128002'` — is decision 8 | Peers that address the unit: the `npub` |
| `age` | An age identity (X25519): the unit as a recipient of encrypted material | Not placed by conwrt; the purpose exists in the service and in conwrt's grammar | A recipient for material encrypted to the unit — its configuration, or a backup in transit | Whoever encrypts to it: the `age1…` recipient |

**"The management SSID", named.** Two access points answer to that name
today, and neither is the safe base's (ADR-0018 D3.1: always on, isolated,
encrypted with a key derived for the unit):

- the **`fleet-identity` access point** — `<prefix>_<mac12>`, WPA2 with the
  v1 key, attached to `lan` (`_build_ops`,
  `scripts/use_cases/fleet_identity.py`): per unit and encrypted, but
  bridged into the LAN, so not isolated;
- the **image builder's opt-in `mgmt_wifi` access point** — `MGMT-<MAC>` on
  its own bridge with a subnet and a DHCP server, hidden
  (`build_mgmt_wifi_script`, `scripts/profile/wifi.py`): isolated, but open
  (`encryption='none'`).

ADR-0018's roadmap makes one access point of the two — "isolated, as the
`mgmt_wifi` step's is, and encrypted with a derived key, as
`fleet-identity`'s is" (S1). This design supplies that access point's key,
`wifi:mgmt` per unit, and leaves building the access point to S1: the
isolated network exists in `build_mgmt_wifi_script`; what does not exist yet
is a step that takes the key by reference and bakes the network without the
key, so that mode A can carry the network and adoption can bring the access
point up encrypted at adoption (§12). Until that step lands, a per-device key
reaches only the `fleet-identity` access point — the encrypted one; the
`mgmt_wifi` access point stays what it is, open and isolated, and no key
applies to it.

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

## 6. Rotation, loss and collision

**There is no revocation.** The service stores nothing, so it cannot forget
a key. A derived key is valid for as long as the mnemonic and the identifier
string are unchanged. Taking a unit's keys out of service therefore means
two things, and the second is not the service's to do: change the identifier
(the bump) and re-adopt the unit; and remove its old public halves wherever
they were trusted — on each peer, at each server that accepted them.

**The bump.** `mac:<mac12>#n` (n ≥ 1, no leading zero) is a different
identifier. The index is a hash over the purpose and the whole identifier
string, so **every purpose of the unit moves at once**: there is no rotating
one key of a unit alone. A bump costs:

- the unit is re-adopted with every key new (§5.5);
- every holder of one of its public halves is updated — each WireGuard peer,
  the server's peer list, the operator's `known_hosts`;
- the registry records the new bump and the reason; the old index is never
  re-used, and still derives the old keys.

**A unit is lost, sold, or its storage is read.** Assume its keys are in
someone's hands. If it is still yours: bump it and re-adopt it. If it is
gone: bump it in the registry, so that identifier is never registered again,
and remove what it could reach *as a peer* — its public key at every server
and on every peer that trusted it. The key service cannot do that; the
systems that accept a key are where it stops being accepted.

**One value leaks.** A bump. All of the unit's keys move, the leaked one
included.

**The client key leaks.** Delete the line: that is its revocation, and it is
immediate. Then read the trail. The handling this document recommends: bump
every identifier that was asked for while the key was out of your hands; if
the trail does not cover the window, treat it as the mnemonic leaked — a new
mnemonic and a full re-adoption — because a holder of the client key can ask
for anything.

**The mnemonic leaks, or is lost.** Every key of every device. A leak means
a new mnemonic and a full re-adoption. A loss means the same, unless the
offline backup exists: that backup is the owner's hands, it is on record as
owed, and it is not this document's to arrange.

**What `fleet check` guards.** The index rule is unkeyed — anyone can compute
the index of a purpose and an identifier — so two kinds of collision exist
(SCHEME.md §4):

- *Accidental.* The index is uniform over 2^31 values; for n identifiers
  under one purpose the probability of any collision is about n(n−1)/2^32 —
  2.3 × 10⁻⁶ at n = 100, 2.3 × 10⁻⁴ at n = 1000. The purposes derived on one
  path shape (`wifi:<net>`, `provision_key`, `wg`, `wg_psk`, `ssh_hostkey`,
  `age`) share one index space, so n counts identifiers × those purposes;
  `root_pw` and `nostr` each have a path shape of their own. A collision
  means two entries derive the same bytes: one secret serving two roles.
- *Forced.* Someone who can get an identifier of their choosing into the
  registry — a device they control, a forged entry — can search, in seconds
  on one core, for an identifier that lands on a target's index under a
  chosen purpose, and would then be handed the target's secret.

`fleet check` reads a registry export (JSON Lines, one identifier and its
bump per line — identifiers only, no seed) and **fails closed** (exit 1) on a
collision, naming both identifiers, the purpose, the path and the first free
suffix for the newer one; on an empty registry, because an empty or failed
export checks nothing; and when a Wi-Fi network was not named, because then
every `wifi:<net>` purpose went unchecked (`ok: false`). A network named
twice is a usage error (exit 2), not a collision (BIP85KMS#25).

What it cannot do: know a unit that was never registered; stop a holder of
the client key, who needs no registry; tell a right seed from a wrong one —
that is `--expect-root`, which pins the seed by its master fingerprint on
the service's side; notice an identifier that is not a unit's stable address,
because the export is only as good as the registry; or check a purpose that
was not named.

**The gate.** An identifier is added to the registry — and a unit is
provisioned from it — only after a `fleet check` that **exits 0 over the
complete registry with every Wi-Fi network named**. A check that was not
run, that exited 1, or that ran without the networks is not a pass
(SCHEME.md §4).

## 7. The registry side

The registry is private and not in this repository. This section states what
the design needs from it; the plan of record calls that step K7, and it
follows this design.

**What a unit's record carries** — an identity block:

| Field | Meaning |
|---|---|
| `id` | The identifier as the service takes it: `mac:<mac12>`, the unit's permanent base address (§5.2) |
| `derivation` | Which scheme the unit's credentials come from **today**: `v1` or `v2` while it is still on the salt, `bip85-v1` after its adoption on v3. A row changes only when the unit is re-adopted; which rows are on v2 is for the registry work to read, and this document does not count them |
| `idx_bump` | The collision suffix of §6; `0` when there is none |
| `public` | The public halves the unit has — `wg`, `ssh_hostkey`, `nostr`, `age` — which are not secret. Kept so that a peer's profile can be checked against them and a host key pinned without asking the service |
| `adopted_at` | When the unit last changed derivation |
| `pending_adoption` | Set when a chain flashed a unit under decision 2's target and could not complete the adoption; the row's `derivation` stays what it was. It clears when an adoption succeeds over the key door. The registry's validator reports every row that carries it (§12, step 1) |

**Registration gates on `fleet check`.** The registry's validator runs
`fleet check` on an export of identifiers and bumps, every Wi-Fi network
named, and refuses a new identifier while it exits non-zero (§6). A unit is
provisioned from a record only through the same gate.

**Audit attribution.** The service's audit line has a `key=` field — the
fingerprint of the key that authenticated — only when the host's sshd sets
`ExposeAuthInfo yes`; without it the field is `-` (SCHEME.md §7;
`callerKeyFingerprint`, `src/fleet/node/serve.ts`). This document assumes
nothing about any deployment's sshd configuration. Where it is not set, the
trail says what was asked, and from which address, but not which client key
asked. With one client key that is one name short of nothing; with one key
per operator's host it is the difference between "someone asked for every key
of unit X" and "that workstation did". Three ways to close it, as options
(decision 12):

1. **One `authorized_keys` line and one audit file per client key.** Each
   client's line carries the same forced command with its own `--audit-file`;
   attribution is by file. No change to the service and none to the host's
   sshd configuration; deleting a line is the revocation it already is.
   Cost: one trail per client to read, each created under the service's mode
   rule (0600).
2. **`ExposeAuthInfo yes` on the service host's sshd.** One trail, with
   `key=` on every line. It is a change to the SSH configuration of a shared
   host, and an sshd reload: the owner's decision and hands.
3. **A client label passed by each line's forced command and written into
   the audit line.** A change to the service (a public repository), none to
   the host. It records what the line says, not what sshd proved — the same
   trust as option 1, in one file.

Recommended: option 1 now; option 2 when that host's sshd is next changed
deliberately.

**Where client keys live.** One per operator's host that adopts units, on
that host and nowhere else — never in a repository — with a source
restriction (`from=`) where the host's address is stable (README,
"Per-device keys from the key service"; SCHEME.md §7).

## 8. Decisions for the owner

One row per open decision: the ones left on the review records of #1453,
#1454, #1457 and BIP85KMS#25–#28 that bear on this design, and the ones this
design raises. (Those records' follow-ups that were not decisions were
landed in #1454; the items that lose their object under this design are in
§11.) "Default" is what this document recommends; ruling "default" on a row
accepts it. Every row says whether it is reversible and, if so, what would
reopen it (ADR-0000).

| # | Decision | Recommended default | What the default costs | What the alternative costs | Reversible |
|---|---|---|---|---|---|
| 1 | **Bind a reference's identifier to the unit** being configured (§5.4) | Yes. A private reference for another unit is refused before anything is sent; a peer is asked for its public half only; an explicit override serves the deliberate case — a peer's preshared key, a provisioning seal, a station joining another unit's access point | A run that places another unit's private value passes the override flag, and its name is in the run's log and the service's audit line | Not bound (today): a profile written for A and pointed at B puts A's keys on B silently — two units with one WireGuard key, one host key, one root password | Yes — a client rule. Reopens if a role needs foreign private asks routinely |
| 2 | **Root passwords: where a unit gets one between the flash and its adoption** (§5.6) | **Default until the work lands — (b):** today's per-device random password in the bake (`[password] mode = "random"`) — a per-device value, not fleet-wide material; adoption rotates it to the derived `root_pw` through the one setter behind the key proof. **Target, once §12 step 4 lands — (c):** no password in the bake, and the chain that flashes ends with the adoption — its last step, the root-password audit, runs whenever the profile carries `self/root_pw` and sets the derived `root_pw`; a chain that cannot complete it fails, or records the unit as pending adoption in its exit status and output. Not today's code: under the one "no password in the bake" that exists, key-only, the chain skips that step and exits 0 | **(b):** one per-device secret in every image request and image file — one unit's door until the rotation, and not a second SSH door, since the first-boot script turns password login off once the key lands — and a value in the recovery record. **(c):** the interval — for its length the unit is keyed and has no root password, outside the safe base of ADR-0018 (D3 reopened), one door on a species without a console; a broken chain leaves it so until the key path answers; it presumes the public key in the bake | (a) Adoption as a separate command with no password in the bake: the same interval, closed only by a rule to remember — which is what a key-only flash does today, with nothing closing it | Yes — reopens when a species' flash chain cannot end with the adoption, or on the first unit found waiting in the interval |
| 3 | **Is a literal root password fleet-wide material?** | Yes: declare it so, and the #1453 gate refuses it for a public builder | A configuration with a literal password and the public builder is refused — move to at-adoption or random, or declare the builder your own | Per-image (today): a literal password reaches any builder ungated, and one leaked request is every unit built from that configuration | Yes — reopens when an operator must use a literal password with a public builder and accepts the exposure knowingly |
| 4 | **Other use cases' shared account and PSK parameters** (ddns, iot, mesh11sd, the VPN providers, wireguard-client, cashu-vpn-client) | Declare them fleet-wide (`ParamDef.fleet_wide`), so the gate refuses them for a public builder; deliver them at adoption where a reference fits | A bake that carries one is refused for the public builder — the use case is left out of the image and applied afterwards, which the refusal already names as its way out | Today: they travel ungated, and one leaked request is every unit's account | Yes — reopens when one of them turns out to be per-image after all |
| 5 | **Per-device or per-fleet Wi-Fi PSK — and for which access point** (§5.7) | Per device, for every access point a unit offers for its own management: the `fleet-identity` access point (`<prefix>_<mac12>`, psk2, on `lan` today) keyed `wifi:<network>`, and the isolated management network keyed `wifi:mgmt` — the access point ADR-0018 D3.1 asks for, which its roadmap's S1 builds and this design keys (§12, step 7). Until that step lands the key reaches only the `fleet-identity` access point; the `mgmt_wifi` access point stays open and isolated. A shared SSID keeps an operator-chosen value, declared fleet-wide | A station joining a unit's access point needs that unit's key — as today, since the v1 key is per unit. The isolated access point does not exist as an encrypted one yet (§12) | Per device on a shared SSID: no roaming between units, each access point with its own key. Per fleet on a management access point: one PSK on every unit's management door — fleet-wide material again | Yes — a `wifi:<net>` value per unit. Reopens when S1's single access point replaces the two |
| 6 | **A key-service outage before or during a flash** | Require a reachable service before the first write, when the profile carries references: the endpoint check plus one public-only request for the unit's identifier. In the post-flash chain the applier already applies no plan step while a reference does not resolve (built) | A flash is refused while the service is down — the unit waits; one more audited request per flash | Accept the outage: a unit can be flashed and then sit without its keys until the service returns — reachable by its public key, without its role | Yes — reopens when a unit must be flashed while the service is down and wait for it |
| 7 | **Which `fleet-derive` to rename.** Two commands carry the name: the Python CLI's (`--id`, `--purpose`: the service) and the Rust binary's (`--mac`, `--salt`: v1/v2) | The Rust salt command takes a new name (`fleet-salt-derive`), with `fleet-derive` kept as a deprecated alias for one release; the service's command keeps the name | A deprecation cycle, and documentation in two CLIs | Rename the service's command instead: the forward-looking command carries a workaround name for good | Yes — reopens when the v1/v2 salt command is retired, and the alias goes with it |
| 8 | **The Nostr scheme** | NIP-06, as implemented: the fleet index is the account; `nsec` and `npub` | Nostr is the one purpose outside the BIP-85 applications, on the path NIP-06 specifies | The BIP-85 application `128002'`: one hardened-only scheme for every purpose, but every Nostr key moves, index 0 needs a rule (reserved there), and it is a new scheme name (BIP85KMS#25) | **No**, once a unit has been given a Nostr key: the `npub` is an identity others address, and another scheme changes every one. While ADR-0018 D6 keeps Nostr keys off routers no unit holds one, and the choice is free |
| 9 | **Retiring the exposed salt** | One date, by which every row must have moved; the order of re-adoption is the bench first — units in hand, the most exposed — then the rest at their next touch. Until the date the salt, the v1/v2 code paths and rollback stay as they are. On the date three things happen together: the preset refuses the salt, the salt is destroyed, and the v1/v2 code paths are retired. The registry's validator does not pass while a row reads `v1` or `v2` on or after the date. It depends on decision 16: if `provision.v1`'s salt is the same value as the preset's (§2 assumes neither way), 16 must be "now" and land before this date, because the envelope key cannot stay on a salt that no longer exists | Until a unit is re-adopted it is reachable with the old salt by anyone holding it — the cost of waiting. After the date there is no way back to v1: a unit that must leave v3 gets a random per-device password (decision 2, the default until the work lands) or a reflash | No date: the exposure has no end, and the salt's holders keep every unit not yet moved | Yes — the date and the order, until the salt is destroyed. Reopens if a unit cannot be re-adopted in time: then the date moves, not the unit |
| 10 | **The bump policy** | A bump is a registry edit with a recorded reason, made only for a lost unit, a leaked value, or a collision `fleet check` names; it moves all of the unit's purposes at once; the old index is never re-used | No narrow rotation: a leaked Wi-Fi key moves the root password, the host key and the WireGuard key too, and every peer's copy of a public half is updated | Per-purpose bumps: narrower rotations, at the price of a scheme change (a new scheme name) and more registry state | Yes — the edit: the old index still derives the old keys, so a unit can be moved back. What no edit undoes is the leak that caused the bump. Reopens when a rotation needs to move one purpose alone |
| 11 | **A unit with no vendor address** (a virtual machine) | The identifier is the address the machine's definition pins, recorded in the registry; a unit whose only address is locally administered and unpinned is refused | Such a unit cannot be keyed until its definition pins an address | Serial or UUID identifiers: a later version of the scheme (reserved in SCHEME.md §2) | Yes — reopens when a unit with no vendor address must be keyed, and the scheme gains an identifier form |
| 12 | **Audit attribution** (§7) | One `authorized_keys` line and one audit file per client key now; `ExposeAuthInfo yes` when the service host's sshd is next changed deliberately | One trail per client to read | Change the host's sshd now: one trail, at the price of a change to the SSH configuration of a shared host — the owner's hands | Yes — reopens when the service host's sshd is changed for another reason |
| 13 | **The exact-match stderr scrubbing** (§5.8) | For a step that carries a value, the unit's stderr is not logged unless asked; when asked, it is scrubbed by exact match as today | A failing key step is harder to diagnose — its stderr is seen only on request | Today: the diagnostic is always shown, and a tool that echoes part of a value puts that part in the log | Yes — reopens when a key step fails on hardware and its stderr is needed |
| 14 | **Generic image then adoption (mode A), or per-unit images (mode B)** (§5.1) | Mode A, with decision 2 as ruled: its default until that work lands, then its target | Under the default, one per-device secret per image request and image; under the target, the interval of §5.6. Either way the management access point is encrypted only from adoption on — a generic image can carry the isolated network with its access point disabled, or none | Mode B: no interval and an encrypted access point at first boot, at the price of a self-hosted builder, one image per unit, and an image file that is one unit's credentials | Yes — the two modes coexist. Reopens if the interval proves too long on hardware |
| 15 | **Pin the unit's host key on the Python applier** (§4, row g) | Once a unit's derived host key is installed, the Python applier requires it on every dial — the model of the Rust path's `--trust-host-key` — learning a key only on an explicit first-contact flag | A reflash regenerates the host key, so it needs the explicit relearn step; a unit on v1/v2 keeps today's behaviour | Today (`StrictHostKeyChecking=no`): no friction, and an impostor at the unit's address is handed every value the run places | Yes — reopens when first contact can be verified another way (TOFB, a console-recorded host key) |
| 16 | **`provision_key`: now or later** (§5.7) | Later — unless `provision.v1`'s salt is the preset's salt, which §2 assumes neither way: then now, before the date of decision 9, because that date destroys the salt | Later: the envelope key still derives from a fleet salt; if that is the exposed value, envelopes sealed with it are open to a holder | Now: the envelope key's source changes in the same step as identity v3, and the agent and the server move together | Yes — a new domain by construction. Reopens when the envelope key's salt is found exposed, or is known to be the preset's |
| 17 | **What the local recovery record stores for a v3 unit** (§5.5) | The identifier, the derivation and the bump — not the value | Recovering a unit's password needs the service or the mnemonic; a unit and a dead service leave the key door only | Today: the value, in a clear-text list of root passwords on the operator's host | Yes — reopens when a recovery needs the value while the service is down |

Rows 1, 2, 9 and 12 decide whether the design is worth building as drawn:
without 1 a profile is still pointed at a unit rather than written for a
role; without 2 the interval has no mechanical end; without 9 the exposure that
motivates this document has no end; without 12 a leak of a client key cannot
be attributed to a host.

## 9. The first proof on one bench unit

The AGENTS sequence, taken literally: by hand over SSH first; read the value
back; reboot and verify it persists; know the undo; only then automate. The
unit is one the owner names. It changes configuration, not boot media — the
config class of ADR-0018 — and it is still done under the bench rules, in
this order.

**Count the doors before anything is knocked down.** The rule is AGENTS,
"Escape-Hatch Discipline", rule 1: enumerate the independent ways in that
will still work *after* the change; fewer than two verified doors means stop.
The doors here are four, where the species has them, and each is exercised
before the first write, not assumed:

1. **Key SSH.** A key of the operator's host is on the unit as a bare line,
   and the proof of it cannot come from the password: log in once with a
   wrong password offered on purpose, the way `stage_adopt` does
   (`scripts/bench_adopt.py`).
2. **Password SSH.** The unit's v1 root password, taken decrypted from the
   bench's secret store (the bench rule: never send a secret you have not
   decrypted), proven by one login.
3. **The unit's management access point**, where the species has a radio —
   for a unit on v1 today that is the `fleet-identity` access point with
   its v1 key (§5.7): the operator's station is joined to it.
4. **The serial console**, where the species has one: attached, and showing
   a shell prompt, before the first write.

The IPv6 link-local address is not a fifth door. It is the path by which the
first two are reached when the IPv4 address is unknown or wrong (`conwrt
adopt` dials it first; ADR-0018 D3, invariant 6): it counts toward
reachability, never toward the two verified doors. The unit of the proof is
on v1 and has a password, so on a species with neither a radio nor a console
it still has two doors, key SSH and password SSH, and the proof proceeds.
One door is the state of a blank, keyed unit — the interval of §5.6 — and
there nothing runs but the adoption.

The public key and the management access point stay valid throughout the
proof — no step touches the key, and the access point's key changes only to
one the operator holds — so a wrong password can never lock the operator
out.

**Proven on the service side before the first write.** The endpoint is
configured on the operator's host and one `conwrt fleet-derive --id <unit>
--purpose wg --public-only` answers: the service is up and the client key is
accepted, and nothing private was asked for. The unit's registry record has
its identity block, and a `fleet check` over the complete registry exits 0.
The values are then fetched by hand — `conwrt fleet-derive --id <unit>
--purpose root_pw --purpose wifi:<net> --out <new file>` writes a new file
with mode 0600 and refuses a name that exists — and that file is removed when
the proof ends.

**Rogue DHCP.** The unit stays disarmed throughout: `dhcp.lan.ignore='1'`,
`dhcp.lan.ra='disabled'`, `dhcp.lan.dhcpv6='disabled'`, read back before the
first write and again after the reboot. A reboot in the middle of the proof
must not leave the unit answering DHCP or emitting a router advertisement on
a shared segment (AGENTS, "Rogue-DHCP Discipline").

**The deadman.** A unit reached only over the network gets a self-reboot
armed before the first commit, cancelled once reachability is verified again
(AGENTS, "Network-Gear Config Discipline", rule 1) — detached with
`setsid cmd &`, because `nohup cmd &` over ssh dies when the session closes
(AGENTS, "Reset Failsafe Discipline", rule 8).

**Backup and undo, written before the write that needs them** (AGENTS,
"Irreversible Write Discipline", rule 5: pair a destructive write with its
corrective in the same step). A `sysupgrade -b` of the current configuration,
kept on the operator's host; the dropbear host key files copied off with
`scp -O`, for the host-key step; and, for every value the proof replaces,
the old value and the one command that puts it back, written next to the
step.

**Step 1 — by hand over SSH first.** Nothing from the apply path; no script
of this repository's. One value per session, each on a clean uci baseline —
`uci revert <config>` first, because uncommitted changes live in `/tmp/.uci`,
survive the session and poison a later commit (AGENTS, "Test Before You
Commit"). The value is read into a shell variable from stdin and used with
double quotes, so it is in no command line and no history line, and expanded
rather than written literally (the single-quote lesson of the same section):

- the root password: `passwd root`, the value on stdin, twice;
- the management key: `uci set wireless.<iface>.key="$_k"`, `uci commit
  wireless`, `wifi reload`;
- a WireGuard key: `uci set network.<wg>.private_key="$_k"`, `uci commit
  network`, the interface restarted;
- the host key: the file written to
  `/etc/dropbear/dropbear_ed25519_host_key`, mode 0600, owned by root, and
  dropbear restarted — from a session that stays open, so a bad key file
  cannot end the only one.

**Step 2 — read the value back.** After each write, and before the next
(AGENTS: after `uci set`, confirm with `uci get` — the value, not the
variable name):

- `[ "$(uci get wireless.<iface>.key)" = "$_k" ] && echo KEY-OK` — compared
  on the unit, so the value is confirmed without being printed;
- where a key has a public half: `wg show <wg> public-key` and the public
  line of `dropbearkey -y -f /etc/dropbear/dropbear_ed25519_host_key`, each
  compared with the `public` the service returned for the unit: the unit
  proves it holds the right private key, and no value crosses the log;
- the shadow field read as a length, never printed
  (`blank_password_probe`, `scripts/conwrt/device_credentials.py`);
- from a **second** session, while the first stays open: one login with the
  new root password. The new password door is proven before the old one is
  given up.

**Step 3 — reboot, and verify that it persists.** `sync; sync; reboot`:
`uci commit` syncs, a host key file does not, and regular file writes sit in
write-back cache on a UBIFS overlay (`verify_persistence`,
`scripts/profile/apply.py`). After the reboot, every readback of step 2
again, plus key login, password login, the management access point on its
new key, and the rogue-DHCP triple. A value that did not survive was never
committed.

**Step 4 — know the undo, and prove one.** Every undo was written before its
write. One is run, the cheapest to reverse: the old root password is put
back by hand, a login with it succeeds from a second session, and the new one
is set again. An undo that was never run is a rumour (AGENTS, "Escape-Hatch
Discipline", rule 7). The others stay as written: one command each, with the
session that runs it.

**Step 5 — only then automate.** The same sequence becomes the adoption rung
of §5.5, with the service in the loop, and is proven three times — each on a
unit whose doors were counted first:

1. **as a transition**: a unit still on v1 is adopted on v3 by the
   automated run — a second unit, or the first after its v1 password was put
   back by hand;
2. **as a rerun**: the same run on the same unit changes nothing — the
   setter leaves a password that exists alone unless asked to replace it,
   and the uci values already equal — and says so;
3. **as a refusal**: with the endpoint misconfigured, or the client key
   removed from the service's `authorized_keys`, the run touches nothing,
   and the unit still answers on both doors.

**The state throughout: v1 and v2 keep working, unchanged, until the proof
passes.** No line of `derive_v1`, `derive_v2`, `scripts/fleet_secrets.py` or
of the preset's script changes before step 5 passes, and nothing is
automated before step 4 passes. A unit that fails the proof is put back with
the undo of its last step and stays on v1.

**Evidence banked.** The operator's log with every value redacted — verdicts
only, such as `KEY-OK` and a length — the readbacks after the reboot, the
registry row reading `derivation: bip85-v1`, the service's audit lines for
the asks, and the undo notes as written. Which readback worked on which
release is a species-level fact and goes to the model's record; the unit's
identifiers go nowhere public (AGENTS: conwrt is species-level).

## 10. Rollout and rollback

**Rollout.**

- **v1 and v2 are frozen.** Their code paths stay as they are, with no
  behaviour change, until the date of decision 9 (`derive_v1`: "Never change
  it: devices in the field derive their root password with it").
- **New adoptions go to v3 once the proof passes** (§9): from then on a unit
  adopted gets its keys from the service, and a registry row reading
  `derivation: bip85-v1`. Under decision 2's target the adoption is the last
  step of the chain that flashed the unit; under its default until that work
  lands, the chain ends with a per-device random password and the adoption
  over the key door rotates it. A unit that already has a password — every
  unit on v1 or v2 — is always adopted over the key door (§5.6), by
  `conwrt configure`.
- **Existing units are re-adopted in the order the owner sets** (decision
  9). Recommended: the bench first — units in hand are the most exposed
  (§4, row b) and the cheapest to re-adopt — then every unit at its next
  touch, and one date by which the last of them has moved.
- **A unit's old credentials stop at its re-adoption**, not before: the v1
  root password and the v1 management key are replaced on that day, and
  whoever holds the salt loses that unit then.
- **The salt, the v1/v2 paths and rollback stay until that date**, and go
  together on it: the preset refuses the salt, the salt is destroyed, and
  the v1/v2 code paths are retired. A row that has not moved by then moves
  the date — the registry's validator does not pass while one reads `v1` or
  `v2` on or after it — never the unit.

**Rollback is re-adoption with v1/v2 — until that date.** A unit that must
go back is configured again with the salt in its profile, delivered over SSH
to that one unit — the refusal's way out (b), `conwrt configure` — and its
registry row returns to `derivation: v1`. The cost is stated plainly: the
unit is again reachable by anyone who holds the salt. After the date there is
no way back to the salt: a unit that must leave v3 gets a random per-device
password (decision 2, the default until the work lands) through the one setter, or a reflash.

**What does not roll back.** Public halves the unit placed on peers while on
v3 — a WireGuard server's peer list, a peer's configuration, the operator's
`known_hosts` — stay behind as stale entries, to be removed by hand. And the
service forgets nothing: a key that was on the unit is still that
identifier's key until the identifier is bumped (§6).

## 11. What this document does not decide

- **The BIP85KMS housekeeping** carried on BIP85KMS#25–#28: the LICENSE line,
  the Workers policy in that repository's `AGENTS.md`, the `vitest` major
  bump. The owner's, on those PRs.
- **The Rust apply paths.** `conwrt apply` and `conwrt profile apply
  --execute` refuse a `secret://kms/` reference today (#1457, "Not
  covered"; `docs/PROFILE-V1.md`, "Secrets"): a v3 profile does not apply
  there in the first cut, and giving those paths a resolver is not in §12.
- **#1453's three P3 follow-ups** — a no-network guard for dry runs,
  `docs/PROVISIONING.md`, and one comment that claimed more than its test
  checked. They were landed in #1454 (the dry-run guard was reverted there,
  by ruling); they were follow-ups, not decisions, and they are none here.
- **Three items on the #1453 and #1454 records that lose their object
  here.** Whether a cached build may be reused via `--request-image` under a
  public builder while it carries fleet-wide material: a v3 request carries
  none, so there is nothing to gate — the rule stands as it is for any
  request that still carries the salt. The gate recognises a salt in only
  two spellings: under this design there is no salt to spell. And
  `scripts/conwrt/initramfs_bake.py` writes the preset's script — salt
  included — into an image on disk: under this design there is no salt to
  write.
- **Where the mnemonic lives in the long run.** A hardware-signer project is
  the recorded direction, and the service's key source is its extension
  point. Not designed here.
- **The offline backup of the mnemonic.** The owner's hands; on record as
  owed.
- **Whether routers carry Nostr keys at all** (ADR-0018 D6), and the rest of
  ADR-0018's open questions — the D7 interpretation, the stock open access
  point per species, the artifact channel — except the two this document
  answers: where the fleet salt lives and how it rotates (it is replaced),
  and how a unit's credentials reach it once the salt stops travelling (at
  adoption — the chain's last step, §5.6).
- **The species refused by default on the minimum OpenWrt version** until
  requalified, and the unattended-transition envelope: the owner's, on
  record elsewhere.
- **Trusted boot, a TPM, a hardware signer; derivation on the unit.** Out
  of scope by non-goal.

## 12. The work, in order, after the ruling

No estimates. Each step is a small pull request on its own branch, cut from
`origin/master` (AGENTS, "Branch From origin/master"). A step that a ruling
in §8 turns down is skipped, not adapted.

1. **The registry's identity blocks** (K7, the private repositories): `id`,
   `derivation`, `idx_bump`, `public`, `adopted_at` and `pending_adoption`
   on every unit's record, each existing row reading `v1` or `v2` and none
   pending; the export `fleet check` reads; the gate in the validator, which
   reports every row carrying `pending_adoption`; and the date of decision
   9, from which the validator does not pass while a row reads `v1` or `v2`.
   Nothing else moves before this lands — step 2 needs the bump and step 10
   needs the gate.
2. **`self` in the reference grammar**: `scripts/profile/plan.py`
   (`KMS_ID_PATTERN`, `kms_references`), the Rust planner's two literals
   (`crates/conwrt-profiles/src/secrets.rs`, held to the Python ones by
   `crates/conwrt-profiles/tests/kms_reference.rs`), and the applier's
   substitution from the identifier it read. With it the **binding rule**
   (decision 1): a foreign identifier asked public-only, a private foreign
   ask refused without the override, the override named in the run's log.
3. **The identifier read at the identity gate**: `mac_probe()` beside the
   specimen gate of `ensure_root_password` and `conwrt adopt`; a refusal on
   `random`; the registry's identifier required to be the probe's.
4. **The root password from the service, through the one setter**:
   `ensure_root_password(provided=<reference>)`, with `replace=True` on the
   run that moves a unit off v1/v2 and behind the key proof, and the record
   of §5.5, step 7. The refusals that `build_plan` and
   `ensure_root_password` raise today for a reference in the password's
   place ("fleet identity v3, not built") lift for `self/root_pw` and stay
   for everything else. And the flash chain's last step
   (`_harden_root_password_post_flash`, `scripts/conwrt/flash_dispatcher.py`)
   is made decision 2's target: it runs whenever the profile carries a
   `self/root_pw` reference — in place of today's key-only skip — takes the
   derived password as its own, and a chain that cannot complete it fails,
   or records the unit as `pending_adoption` in its exit status and its
   output, where today it exits 0.
5. **File consumers and public-half readbacks**: `ssh_hostkey` to
   `/etc/dropbear/dropbear_ed25519_host_key` — 0600, root, dropbear restarted
   from a session that stays open; `wg show … public-key` and `dropbearkey
   -y` compared with the service's `public`; verdicts only in the log.
6. **The preset on v3**: `fleet_identity` without a salt — the root password
   and its access point's key from `self`, the hostname, the SSID, the
   rogue-DHCP disarm and the marker as today
   (`scripts/use_cases/fleet_identity.py`); the marker reading
   `derivation=bip85-v1` and carrying the identifier and its bump, which are
   not secret. The parts that carry a reference cannot be baked — a
   first-boot script has no host to ask — and the builder keeps them out of
   an image on its own (`_record_kms_references`,
   `scripts/profile/builder.py`); the non-secret parts may still be. This is
   mode A.
7. **The isolated management access point, keyed by reference** (decision 5):
   the network `build_mgmt_wifi_script` already makes (`scripts/profile/wifi.py`:
   `br-mgmt`, its subnet, its DHCP server, its firewall zone) baked with the
   access point disabled, and enabled at adoption with `wifi:mgmt` — the
   state-fabric roadmap's S1 item, "one management SSID replaces the two
   access points". Until it lands, a per-device key reaches only the
   `fleet-identity` access point; the `mgmt_wifi` access point stays open
   and isolated.
8. **The use cases that take a key**: `wireguard-client` and
   `wireguard-server` (`private_key` as `self/wg`; a peer's key as a
   public-only ask; a preshared key under the override); the Wi-Fi keys,
   which accept a reference already (README); and, if ADR-0018 keeps them on
   the role list, `ap-nostr-id` and `vpn-node`. A reference where a value was
   required, one use case per pull request.
9. **The image side** (decisions 2–4): the random password out of the bake
   once decision 2's target has landed (step 4); the literal password and
   the shared parameters declared `fleet_wide` when so ruled; README ("Root
   password after a flash", "Per-device keys from the key service"),
   `docs/PROVISIONING.md`, `docs/PROFILE-V1.md` and `config.example.toml` to
   match.
10. **The proof of §9** on one bench unit the owner names, then the three runs
    of its step 5.
11. **Host-key pinning on the Python applier** (decision 15), if ruled.
12. **The smaller rulings**: the `fleet-derive` rename (7), the recovery
    record (17), the stderr rule (13), and the outage rule (6) in
    `conwrt flash`.
13. **Audit attribution** (decision 12): a line and an audit file per client
    key, or the sshd change — the owner's hands for the second.
14. **Then the re-adoption in the owner's order** (decision 9), and, on the
    date — by which every row has moved — three things in one last pull
    request: the preset refuses the salt, the v1/v2 code paths are retired
    (`scripts/fleet_secrets.py`, the salt command's alias, the salt
    parameter), and the salt itself is destroyed by the owner's hand. If
    decision 16 was ruled "now" — the two salts one value — its work is a
    step of its own, before this one.

The state-fabric roadmap's S1 — the safe base as the default, whose root
password and management key it records as "derived from the fleet salt" today
— waits on steps 4, 6 and 7.
