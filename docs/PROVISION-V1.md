# Encrypted desired-state provisioning (`provision.v1`)

`profile.v1` says what a router should *be*. `provision.v1` is its
delivery layer: eventual delivery of the desired state to a device over
a network the fleet does not trust — sealed per device, signed by the
fleet, applied and proven by the device itself.

```
conwrt provision envelope --profile ap.toml --model-id <id> --mac <mac> \
    --epoch auto --fleet-salt-file <file> --signing-key-file <file> \
    --out envelopes/          # seal one device's desired state
conwrt provision serve --dir envelopes --bind 192.168.1.1:8080
conwrt provision acks --dir envelopes
conwrt provision keygen --out fleet-seed
```

The device side is `conwrt-provision-agent` (apps/conwrt-provision-agent)
— `--once` for init.d/cron, `--interval N` for the long-running loop.

```
   host (builds)                    provisioning VLAN              device
   ─────────────                    ─────────────────              ──────
   profile.v1 + secret refs
        │ conwrt profile compile + instantiate (ADR-0006)
        ▼
   plan: script + checks ──seal──► envelope {epoch, ct, sig}
        │                            │  ChaCha20-Poly1305 under K_d
        │                            │  Ed25519 by the fleet key
        ▼                            ▼
   envelopes/<mac12>.json ──serve──► GET /device/<mac12>/envelope
                                    (ciphertext only, no keys on the
                                     serving host)
                                                                   verify sig
                                                                   open with K_d
                                                                   epoch > applied?
                                                                   run the guarded script
                                                                   run checks
                                                                   cancel the deadman
                                                                   POST ack ────► ack ledger
   conwrt profile check (SSH)  ◄────────────────────────────────  converged state
   the independent oracle
```

## The lifecycle

1. **Adoption.** The device's MAC (`mac12` — the label the operator can
   read before it boots) is recorded; the per-device key is derived
   host-side and injected with the agent config at flash/adoption time
   (`/etc/conwrt/device.key`, mode 0600). Field key-distribution without
   pre-shared trust is TOFB's job (ADR-0013) — the envelope format is
   key-agnostic; only the delivery of `K_d` changes.
2. **Build.** `conwrt provision envelope` compiles the profile, resolves
   secret references host-side (ADR-0006: the value never enters a plan,
   a log or an error), instantiates the plan, and seals the payload.
3. **Serve.** `conwrt provision serve` answers `GET` with the envelope
   bytes. The serving host holds **only ciphertext** — envelopes are
   built where the keys live, and neither the fleet salt nor any device
   key is needed to serve.
4. **Apply.** The agent on the device verifies the signature **before**
   decrypting (no decryption oracle for a rogue server), refuses
   replayed or older epochs, applies the script with `sh`, runs the
   read-only verification checks, and acknowledges with their results.
5. **Verify.** The host's oracle is `conwrt profile check` over SSH — an
   independent channel from delivery: a forged ack cannot fake
   convergence.

## The guarded apply

The payload's script is the SAME guarded lifecycle the SSH executor
runs (`conwrt profile apply --execute`): staged-uci revert before the
first mutation, and — when the plan restarts networking **or wireless**
(`wifi` in any form reloads radios; on a node managed over one of its
own radios that severs the channel, #1356) AND commits a
uci config (`Plan::arms_deadman`, the one predicate the renderer, the
SSH executor, this builder and the rollback report all ask) — the deadman
(snapshot + detached revert script + cancel window,
`conwrt-core/plan/deadman.rs`). The agent cancels the deadman with the
atomic handshake once every check passes; an **unconfirmed cancel is a
pending revert, never a success** — the epoch does not complete and the
ack says so. A delivery channel that dies mid-apply leaves the deadman
armed: the device reverts to the pre-apply state at window expiry
instead of staying wedged. `--deadman-window` on the builder (default
`CONWRT_DEADMAN_WINDOW`, 300 s).

## Delivery details that fail closed

- **Pending acks**: the applied epoch is persisted with its ack
  *pending* before the POST; a transport failure retries it on the next
  cycle without re-running the payload (re-running is exactly what the
  pending flag exists to avoid).
- **Atomic state**: the state file is written temp-then-rename; a
  present-but-malformed state is a hard error, never fresh state —
  silently treating corruption as epoch 0 would re-apply older desired
  state.
- **Private staging**: the apply script is a fresh 0600 file (created
  before any plaintext byte is written), removed after apply.
- **Bounded transport**: every connect/read/write is timeout-bounded —
  a stalling server is a transport error the poll loop recovers from.
- **Server truthfulness**: an ack that cannot be recorded (store
  failure) gets HTTP 500, not 204 — the device keeps it pending.
- **The ledger names the door** (#1359): beside each device's latest
  ack the server records `source`, the IP address the ack was posted
  from, and `received_unix`, the time it arrived. A device is named by
  its `mac12` and pulls on its own, so this is the only place its
  address is written down — and the SSH oracle (`conwrt profile check`)
  needs one; a unit that came back on another lease would otherwise
  keep answering at an address nobody could find. `conwrt provision
  acks` prints `from <address> at <time>`. The ack is unauthenticated
  telemetry, so the source is the server's observation of the
  connection, never a field the device supplies. Both fields take a
  default: a ledger written before them still reads, and says so per
  row ("did not record"). The ledger keeps only the latest ack per
  device, so "when did it last answer" has one data point.

## Artifacts (the backend-delivery channel)

A payload can carry ARTIFACTS — public build output (a backend binary,
an image) delivered through the same channel and proven the same way:

```
conwrt provision artifact --file tollgate-wrt --out store
# → artifact <sha256> stored — reference it with:
#   --artifact <sha256>:<name>:<dest>:<mode>

conwrt provision envelope … \
    --artifact <sha256>:tollgate-wrt:/usr/bin:755
```

- The store holds them content-addressed (`artifacts/<sha256>`); the
  server serves them at `GET /artifact/<sha256>` in the clear — the
  bytes are public CI output, and their INTEGRITY rides the envelope:
  the fleet signature covers the digest, the device-side script
  verifies the same digest (`sha256sum -c`) before installing, and the
  placed file is proved by a payload verification check.
- The device-side fetch resolves `$CONWRT_PROVISION_SERVER` — the
  agent exports its own transport's base URL, so artifacts come from
  the SAME server that delivered the envelope (uclient-fetch → wget →
  curl fallback chain, matching what OpenWrt images carry).
- Names are `[A-Za-z0-9._-]` and never `.` or `..`, dests are absolute
  quote-free paths, modes are octal: anything else is REFUSED at build
  time rather than quoted into a device-side script (no
  shell-injection surface).
- The builder reads every artifact back from the store BEFORE it seals:
  a digest the store does not hold — or holds with other bytes — is
  refused at build time. An envelope for a missing artifact would
  otherwise reach the device and die at the fetch, on every cycle,
  because the epoch never completes.
- The steps run FIRST in the apply script: right after `set -e`, before
  the staged-uci revert, the deadman arm and the plan's first step —
  the plan's service ops reference the very files the artifacts place
  (found live on the VM e2e: a service enable for a not-yet-installed
  init dies under `set -e`). A fetch that fails there has touched
  nothing outside `/tmp` and armed nothing.
- The file is placed by RENAME: the verified bytes are copied and
  mode-set as `<target>.new`, then moved over `<target>`. A service
  running the old file keeps running it, and no reader ever sees half a
  file. Nothing is written outside `/tmp` until the digest has checked
  out. Every command the steps run is in OpenWrt's DEFAULT BusyBox
  (`mkdir`, `sha256sum`, `cp`, `chmod`, `mv`, `rm`) — `install` is not:
  the applet is `n` in OpenWrt's own busybox config, on 24.10, 25.12
  and main. `crates/conwrt-provision/src/artifact.rs` pins that by test.
- A directory a backend expects (e.g. `/etc/tollgate`) is created by
  placing a marker artifact inside it: the steps run `mkdir -p` on the
  dest once the digest has checked out. The ipk's installer would have
  made it, the artifact channel must too (found live on the VM e2e).
- Run on a real OpenWrt userspace, not yet on a physical unit: the QEMU
  e2e (`tests/integration/test_provision_vm.py`) carries a backend and
  its init through these steps on OpenWrt 25.12.5 — BusyBox 1.37.0,
  `uclient-fetch` (which is what `wget` is there), `/tmp` on tmpfs and
  the target on the root filesystem — and the agent's own log reads
  `/tmp/conwrt-provision.<name>: OK`, then `applied epoch 1`. The steps
  also ran by hand under BusyBox 1.36.1 with nothing but BusyBox applets
  on the PATH. Still owed: a physical unit, and a squashfs image (the
  e2e image is plain ext4, so no overlay filesystem has seen the rename).
- What a revert does NOT undo: the deadman restores uci config, not
  artifacts. A rolled-back epoch leaves a placed file in place; to go
  back to the previous build, place it as the next epoch's artifact.

This is the PRTA integration surface (docs/PROVISION-PRTA.md): a
TollGate backend build becomes an artifact, the DUT's desired state
becomes a profile, and `conwrt profile check` is the deployment gate
the test tiers wait behind.

## The envelope

```json
{
  "schema": "provision.v1",
  "device": "aabbccddeeff",
  "profile_id": "profile.v1:lab-ap",
  "model_id": "extreme-ws-ap3915i",
  "epoch": 2,
  "created": "2026-12-20T17:40:00Z",
  "nonce": "…base64, 12 bytes…",
  "ciphertext": "…base64: payload || Poly1305 tag…",
  "signature": "…base64: Ed25519 over the canonical header||nonce||ciphertext…"
}
```

The payload is JSON: `{profile_id, model_id, epoch, script, deadman,
checks}` — `script` is the rendered guarded apply script (BusyBox `ash`,
`set -e`), the same artifact `conwrt profile render` prints; `deadman`
says whether the script armed the revert window — it is `true` only
then: a plan that restarts networking without committing a config has
nothing to restore, arms nothing and declares none (a payload that
claimed one would have the agent wait for a cancel that never comes,
never record the epoch, and re-apply every cycle); `checks` are the plan's
read-only verification commands. Secrets appear only inside the sealed
payload — and after apply, in the device's uci, which is the existing
profile.v1 secret model (device-side digest checks prove them).

**Encrypt-then-sign.** The signature covers the header, nonce and
ciphertext, so the agent authenticates the envelope before spending
decryption effort, and the signature binds the epoch (replay protection)
and the device (misdelivery is caught by the agent's own `device`
match). AEAD failure and signature failure are distinct, fail-closed
errors.

**Epochs** are monotonic per device. The agent applies only strictly
greater epochs; equal or lower is `NoChange`. Rotating desired state is
a new epoch; rolling back is also a new epoch (with the previous
payload), never a stale resend.

## Keys

- **Per-device key** `K_d` = 32 bytes of
  `HKDF-SHA256(ikm = fleet salt, salt = mac12, info = "conwrt-provision-v1:envelope")`
  — the RFC 5869 construction of `conwrt-core`'s identity v2 (same
  extract-then-expand shape, a new domain), deliberately not the frozen
  v1/v2 password domains: those keep their jobs, HKDF info separation
  keeps this one from ever colliding with them.
- **Fleet signing key**: an Ed25519 seed, held SOPS-encrypted in the
  private bench store (conwrt-bench `secrets/`, name-matched by its
  `.sops.yaml`); the public key is baked with the agent config on every
  device and is not secret.
- Nothing secret ships in this repository; CI uses generated test keys.

## Transport

Plain HTTP/1.1 on the isolated provisioning VLAN (P0):

- `GET /device/<mac12>/envelope` → `200` + envelope bytes, or `404`
- `POST /device/<mac12>/ack` → `{epoch, checks: [{description, pass}]}` —
  telemetry for the ledger

No TLS at this stage: authenticity is the Ed25519 signature (verified
before decrypt), confidentiality is the AEAD, and the VLAN is an
isolated bench bay. TLS is added when the transport leaves the bench.
The ack is unauthenticated by design in P0 — it is telemetry; the
convergence oracle is `conwrt profile check` on its own channel.

## The agent

`conwrt-provision-agent` — a small static binary for the device:

- config: `--server ip:port`, `--device-mac mac12` (identity pin; the
  envelope's `device` must match), `--device-key /etc/conwrt/device.key`,
  `--fleet-pubkey /etc/conwrt/fleet.pub`, `--state /etc/conwrt/provision.json`
- `--once` for init.d/cron; `--interval SECS` for the long-running loop
  with jitter
- state: `{applied_epoch, envelope_digest, last_ack}` — plain JSON;
  deleting it forces a re-apply
- the payload script runs via `sh` from a 0600 file in `/tmp` (tmpfs),
  removed after apply; the checks run after and all must pass for the
  ack to say so
- fail-closed: bad signature, wrong device, AEAD failure, stale epoch —
  each refuses with a distinct message; nothing is ever applied unsigned
- cross-built for OpenWrt's MIPS targets with the lane's own recipe
  (`scripts/cross-mipsel.sh`: OpenWrt's toolchain, a pinned nightly, std
  from source — rustup ships none for mips/mipsel). 32-bit MIPS has no
  64-bit atomics, which no code the agent links may assume (2026-12-27:
  the serving store's `AtomicU64` failed the cross build with E0432);
  `scripts/cross-check-mips.sh` (`make cross-check-mips`, CI's gate)
  `cargo check`s the crate and the agent for both `mipsel_24kc` and
  `mips_24kc`

## What the encryption buys

- **Serve-host compromise** → ciphertext only; no keys on the server.
- **VLAN capture** → ciphertext + metadata (`mac12`, epoch); no secrets.
- **Wrong device / key mixup** → AEAD open fails; nothing runs.
- **Rogue server or MITM** → signature verification fails; refuse.
- **Replay / rollback** → epoch monotonicity; a stale envelope is
  `NoChange`.
- **One device compromised** → that device's key and its own secrets
  (uci already held them); HKDF separation leaves every other device
  alone.
- **Fleet salt compromised** → all envelopes decryptable: keep it
  offline, SOPS-encrypted; rotation is a new `provision.v2` domain.

## Segment discipline

The provisioning network is an isolated bench bay VLAN (the
rogue-DHCP rule: one DHCP authority per segment — the bench switch's
per-bay dnsmasq). The DUT's own profile carries `dhcp.lan.ignore='1'`
and RA-off, per the standing rules; a profile that would make the
device a DHCP authority on a shared segment is a review-time refusal,
not an agent-time one.

## Recovery

The agent is one more client of the same convergent machinery: apply is
idempotent, `conwrt profile check` is the oracle, and a plan that
restarts networking or wireless arms the same deadman as a direct apply
(`CONWRT_DEADMAN_WINDOW`) — by the same rule: only with a committed
config to restore. Agent state is plain JSON; the envelope
store is a directory of files. Nothing about the delivery layer
introduces an unrecoverable state.

## P1 / P2 (hardware and persistence)

- **P1 (DONE 2026-12-20, ap3915i-3893, bay 1002)**: the agent
  cross-compiled (armv7 musl) and run live — two sealed epochs delivered
  over the isolated bay VLAN, the independent `profile check` oracle
  green both times, ciphertext-only serving. Evidence:
  conwrt-bench sessions/2026-12-20-provision-p1-3893.md.
- **P2**: `provisiond` — the agent as an OpenWrt procd service
  (`apps/conwrt-provision-agent/openwrt/provisiond.init` +
  `provision.conf`): the binary lives at `/usr/bin/conwrt-provision-agent`
  (persistent overlay), config at `/etc/config/provision` (server,
  device_mac, interval, and `interface` — the one the server is reached
  over: when it is down at boot the poll loop waits for it and a procd
  trigger starts it as the interface comes up, instead of a refused
  first connect; empty means no trigger), keys + state pinned under
  `/etc/conwrt/`.
  procd respawns the poll loop; the reboot re-assertion and the
  no-touch eventual delivery (host seals a new epoch, the service's
  next poll converges the device) are the acceptance tests.

## Relation to prior art in this repo

- ADR-0006 (profiles): the payload IS an instantiated profile plan.
- ADR-0013 (TOFB): the future field path for `K_d` delivery; nothing
  here conflicts — the envelope is key-delivery-agnostic.
- `scripts/derive_device_secret.py`: the Nostr-lineage HKDF twin; this
  design follows the conwrt-canonical identity construction instead,
  and the two never share a domain.
