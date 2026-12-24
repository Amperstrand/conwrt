# Future multipath integration points

This campaign deliberately does **not** implement MPTCP, OpenMPTCProuter,
Glorytun, MQVPN or VPS-based bonding. The architecture leaves room for them
without rework:

* **Uplink abstraction.** A bonded/VPS-backed tunnel is just another
  `Uplink` in the logical model (`conwrt multiwan` renders whatever the
  active backend needs). Quota/metering/accounting already treat uplinks as
  independent of bearer type.
* **Policy layer.** `Policy`/`Rule` selection is backend-neutral; a future
  multipath policy can be expressed as an additional named policy (e.g.
  `bonded_first`) and switched at runtime with the same `conwrt multiwan
  policy` path.
* **Backend boundary.** The backend owns per-flow stickiness and failover.
  A bonding layer (MPTCP proxy, tunnel manager) would sit *behind* that
  boundary: the tunnel interface becomes one uplink member; ordinary
  multi-WAN keeps working if the tunnel dies, because the tunnel is just
  another tracked uplink.
* **Accounting.** `conwrt-uplink` counts bytes per uplink; tunnel overhead
  and VPS egress would appear as an extra uplink record instead of a new
  accounting subsystem.
* **Physical termination.** A VPS termination point (for example `inr2`)
  would be reached through a WireGuard/MPTCP tunnel interface; the campaign
  does not configure it. When that work starts, it should reuse the same
  `Uplink`/`Policy` model and the same QEMU/HIL harness.
