# TollGate compatibility

Goal: WAN failover must never create a connectivity-authorization bypass, and
the routing backend must not couple TollGate to multi-WAN internals.

## Source-audit facts (tollgate-module-basic-go + tollgate-rs)

* **Mark allocation.** nodogsplash/TollGate use fwmark bits `0x00030000`
  (16–17: pre-auth / trusted / authenticated) in mangle PREROUTING priority
  −150; TollGate's fw4 includes (`20-nds-enforce.nft`,
  `30-backend-firewall.nft`, `31/32-*.nft`) hook `inet fw4` input/forward at
  priority −1. The multi-WAN mark mask default `0x3F00` (bits 8–13) does not
  overlap any of those bits.
* **Chain priorities.** TollGate enforcement lives in `inet fw4` includes and
  in `inet tollgate` (tollgate-rs: `forward` chain priority 0 with
  `policy drop`, `ingress` prerouting priority −300 for per-MAC counters).
  Multi-WAN marks live in mangle/prerouting+output (mwan3: `table ip mangle`
  via iptables-nft; dl12345: `table inet mwan3`; mwan4: `table inet fw4`
  chains). None of these own a forward-chain drop.
* **No coupling.** TollGate keys enforcement on bridge/mark/next-hop-MAC; it
  never references mwan3/mwan4 chains, and the multi-WAN renderers never
  reference TollGate tables. Uplink selection and payment enforcement are
  independent layers; a failover changes the egress interface, not the
  authorization decision.

## Black-box verification (QEMU harness, `tollgate_sim` scenario)

The harness builds a *simulated* TollGate/NDS environment inside the VM:

1. a client in a network namespace behind the router (`veth` pair added to
   the fw4 `lan` zone);
2. `table inet tollgate_sim` with a `prerouting` chain at priority −160 that
   stamps the NDS mark bits `0x00030000` on every forwarded packet
   (TollGate/NDS does this at −150; we run just ahead of it);
3. a `forward` chain at priority 0 with `policy drop`, accepting only
   established/related traffic and addresses in the `paid_peers_v4` set.

Checks:

* unpaid client HTTP through the router fails (enforcement intact);
* after adding the client to `paid_peers_v4`, the same HTTP flow succeeds;
* `conntrack` shows the flow mark carrying both the NDS bits and the
  backend's uplink mark (e.g. `0x30100` for wan, `0x30200` for wanb), i.e.
  the backend's mask-preserving update did not strip TollGate's bits;
* the simulated TollGate table survives backend restarts and fw4 reloads;
* with the paid client active, forcing the primary WAN down still leaves the
  client's HTTP working over the backup uplink.

Observed results per backend are recorded in `BENCHMARKS.md`.

## Residual risks

* The harness exercises the *shape* of TollGate's nftables rules, not a live
  TollGate install. The physical HIL plan re-runs the same scenario on a
  router with tollgate-module-basic-go installed (see
  `PHYSICAL-TEST-PLAN.md`).
* mwan4 (once usable) installs its chains inside `inet fw4`; TollGate's fw4
  includes are also `inet fw4`. That is compatible today because each side
  owns its own chain names, but any future change that makes either side
  hook the *same* chain name would need re-verification.
* `flush_conntrack=ifdown` kills existing flows on failover by design. That
  is the correct default for a captive portal (stale flows must not keep
  riding a dead uplink) and it does not weaken enforcement: a new flow is
  re-evaluated from scratch, including NDS marks.
