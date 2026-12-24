# provision.v1 × PRTA — the encrypted deploy layer for TollGate backend testing

How `physical-router-test-automation` (PRTA) uses `provision.v1`
(docs/PROVISION-V1.md) to deploy and test the TollGate backends —
`tmbg` (OpenTollGate/tollgate-module-basic-go, the Go backend) and
`tollgate-rs` (Amperstrand/tollgate-rs-ai-research-and-experiments, the
experimental Rust backend) — on physical and virtual OpenWrt DUTs.

## What changes

Today (`lib/venue.py` deploy): the artifact is scp'd through the venue
host and installed with `apk add --allow-untrusted` — an unverified
package over two unauthenticated hops, with no convergence gate before
the tiers run.

With provision.v1:

```
ensure venue → conwrt provision artifact (the PR's build) →
conwrt provision envelope (profile + artifact, fleet-signed) →
the DUT's provisiond converges (fetch → verify → apply → check) →
the ack ledger + `conwrt profile check` = the deployment gate →
PRTA tiers run against a PROVEN backend state
```

What the tiers gain:

- **Integrity**: the artifact's digest is fleet-signed inside the
  envelope and verified on-device before install (no
  `--allow-untrusted`); the placement is proved by a payload check.
- **The deployment gate**: the tiers only start once `profile check`
  reads the device in sync — no more racing a half-installed backend.
- **Provenance**: the ack ledger records which epoch (which build)
  each DUT ran, and when.
- **Safety**: a network-touching deploy rides the deadman (snapshot +
  revert window), and a failed check leaves the epoch unadvanced —
  the next poll retries or the operator reseals. The artifact is
  fetched, verified and placed BEFORE the plan's first step, so a deploy
  that cannot get its backend touches nothing. The revert restores
  config, not the artifact: the previous build goes back as a new
  epoch's artifact.

## The pieces

1. **The backend build artifact** — the raw binary (not the .ipk):
   `tmbg` builds one (`GOARM=7` for the ap3915i-class DUTs, native for
   x86-64 VMs); `tollgate-rs` builds one per target. Content-addressed
   into the store by `conwrt provision artifact`.
2. **The tollgate profile.v1** (PRTA `configs/tollgate-backend.toml`):
   the TEST_DEPS packages, the tollgate uci (the test mint pin, listen
   address), the procd service that runs the placed binary, and the
   rogue-DHCP off — the same declarative state whether the deploy goes
   over SSH or provision.
3. **`deploy_provision(venue, profile, artifact)`** (PRTA
   `lib/provision.py`): seals the envelope with the artifact, waits
   for the DUT's ack (polling `conwrt provision acks` / the ledger
   file), gates on `conwrt profile check`, then hands the venue to the
   tiers. Same shape for VIRTUAL (QEMU), BAY, and ISLAND venues — the
   server binds on the venue's own bridge/gateway address.
4. **The DUT prep** (once per DUT): provisiond installed + boot-enabled
   (the P2 flow), the device key + fleet pub pinned at adoption. The
   flash pipeline bakes these for fleet units.

## The acceptance test (the extensive one)

On a virtual venue (QEMU OpenWrt on the driver host): provisiond in
the VM, the serve on the bridge, a real `tmbg` build deployed as an
artifact, the PRTA api tier green against the converged backend, the
ack ledger + oracle as evidence. The same flow on a bay DUT when one
is seated; tollgate-rs binary for the second backend leg.

## What is deliberately NOT changed

The nostr/blossom CI publish path (build provenance upstream of the
store) and the tier suites themselves — provision.v1 replaces only the
deploy+gate step of `venue.deploy`.
