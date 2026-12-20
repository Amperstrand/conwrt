# conwrt-provision-agent

The device half of `provision.v1` ([docs/PROVISION-V1.md]): polls the
provisioning server, verifies the fleet signature **before** decrypting,
applies the payload script, runs the read-only checks, and
acknowledges. Runs on OpenWrt (static musl build) and on any Linux
(the P0 tests run it against a stub `uci`).

## Usage

```
conwrt-provision-agent --server 192.168.102.1:8080 \
    --device-mac aa:bb:cc:dd:ee:ff \
    --device-key /etc/conwrt/device.key \
    --fleet-pubkey /etc/conwrt/fleet.pub \
    --state /etc/conwrt/provision.json \
    [--interval 30 | --once]
```

- `--device-mac`: this device's MAC — the envelope must name it
  (colon-stripped, case-insensitive).
- `--device-key`: 64 hex chars, the HKDF-derived per-device key, mode
  0600. Injected at adoption/flash time; field delivery without
  pre-shared trust is TOFB's job (ADR-0013).
- `--fleet-pubkey`: 64 hex chars, the fleet's Ed25519 public key —
  baked on every device, not secret.
- `--state`: the agent's persisted `{applied_epoch, …}`; delete it to
  force a re-apply. The apply script itself never touches disk — it
  runs through `sh -s` stdin (the deadman's verified process shape).
- `--interval N`: the poll loop (with N≥1). Without it (or with
  `--once`): one cycle, then exit — the init.d/cron shape.

## Exit codes (one-shot mode)

- `0`: applied and verified, or nothing to do
- `1`: a check failed, an envelope was refused, or the cycle failed
- `2`: bad arguments or config

## On the device

The agent is one more client of the same convergent machinery
(`conwrt profile apply`): the apply script is the same rendered plan,
the checks are the same read-only verification, and the host's oracle is
`conwrt profile check` over SSH — an independent channel from delivery.
Nothing is ever applied unsigned; a stale epoch is a healthy no-op.
