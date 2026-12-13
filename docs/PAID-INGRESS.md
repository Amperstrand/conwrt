# Paid ingress preset

`paid-ingress` is the router side of the OpenTollGate public-ingress product.
It composes three pieces that can also be applied separately:

1. **Port forward** — DNAT a WAN port to one LAN service (`port-forward`).
2. **DDNS** — keep an A or AAAA record on the router's dynamic WAN address
   (`ddns`, including a non-default direct WAN interface).
3. **Lease agent** — a procd service that reconciles the redirect from the
   control plane's lease state.

## Static and agent mode

- `lease_agent=true` (default): the builder emits **no** static port forward.
  The agent installs the redirect on its first poll, within one poll interval
  of the service starting, and removes it when the lease is no longer active.
- `lease_agent=false`: the `port-forward` preset is applied directly and no
  agent runs. The redirect stays until it is removed by hand.

A static forward alongside the agent would be committed with no ownership
record, so nothing would ever remove it while the lease is inactive.

## Control-plane contract

The agent polls:

```text
GET {control_plane_url}/v1/leases/{lease_id}
Authorization: Bearer {control_plane_token}
```

The control plane refuses to start without `TOLLGATE_INGRESS_TOKEN`, so
`control_plane_token` is required for a real deployment. An empty token is
allowed only for an embedding/test app where auth is disabled.

Every poll sorts the answer into one of three outcomes:

| Answer | Outcome |
|---|---|
| 2xx with `state=active` | ensure the redirect (install or update it, reload once) |
| 2xx with an explicit state other than `active` | the control plane answered and the lease is no longer active: remove the managed redirect |
| 2xx with a body that has no `state` | **fail open**: not a signal (it may be a captive-portal page or a broken answer); keep the last applied redirect, one syslog line per outage |
| HTTP 404 or 410 | the lease is gone: remove the managed redirect, one syslog line |
| any other HTTP status, a transport error, a timeout | **fail open**: keep the last applied redirect, one syslog line per outage |

A 2xx answer is read from the body with `jsonfilter`, a 404/410 from the
status code. The agent calls `curl` without `-f`: with it, those two answers
look like a transport failure and a deleted lease would fail open forever.
The fail-open branch is reserved for outages (control plane down, DNS,
timeout, 5xx), so a control-plane blip does not take a working paid service
down.

`port_start` is used only when it is an integer within 1..65535; otherwise
the redirect uses `public_port`.

## Ownership records

The agent owns exactly one redirect section, `pf_{proto}_{port}`, and records
its name in two places:

- `/var/run/tollgate-ingress-agent.section` — tmpfs, rewritten on every
  active poll;
- `/etc/tollgate-ingress-agent.section` — the persistent mirror, rewritten
  only when the owned section changes (a port change) or when the mirror is
  missing. Never per poll: `/etc` is flash.

On every poll the agent takes the `/var/run` record when present, otherwise
the mirror. A committed redirect therefore survives a reboot without becoming
an orphan: if the lease expired or was revoked while the router was off, the
first definitive answer after boot removes the redirect. Until the control
plane is reachable the agent fails open and the redirect stays. A port change
deletes the old section and moves both records to the new one; removing the
section removes both records. A redirect the agent has no record of is left
alone.

## Parameters

|| Param | Default | Notes |
||---|---|---|
|| `public_port` | required | Initial lease port |
|| `target_ip` | required | LAN IPv4 target |
|| `target_port` | `0` | `0` = same as public port |
|| `proto` | `tcp` | `tcp` or `udp` |
|| `ddns_enabled` | `true` | Publish the WAN address |
|| `ddns_provider` | `cloudflare` | `cloudflare`, `duckdns`, `noip`, `dynu`, `desec`, `custom` |
|| `ddns_domain` | — | Required when DDNS is enabled |
|| `ddns_password` | — | Required when DDNS is enabled |
|| `ddns_ip_version` | `ipv4` | `ipv4` (A) or `ipv6` (AAAA) |
|| `ddns_ip_network` | auto | `wan` for IPv4, `wan6` for IPv6 |
|| `lease_agent` | `true` | Run the poller |
|| `control_plane_url` | — | Required when the agent is enabled; `http(s)` |
|| `lease_id` | — | Required when the agent is enabled |
|| `control_plane_token` | — | Bearer token (`TOLLGATE_INGRESS_TOKEN`); empty only for a no-auth test app |
|| `agent_interval` | `60` | Poll seconds, floor 15 |

## Generated state

- firewall redirect `pf_{proto}_{port}`: installed statically in static mode,
  by the agent's first poll in agent mode;
- `/etc/config/ddns` `myddns` service (when DDNS is enabled);
- `/etc/config/tollgate_ingress` `main` service (mode `0600`; it may hold the
  bearer token);
- `/etc/init.d/tollgate-ingress-agent` + `/usr/bin/tollgate-ingress-agent`;
- the agent service enabled and restarted.

## Verification

- `tests/test_paid_ingress_ops.py`: composition (no static forward in agent
  mode, one in static mode), custom `src`/`dest` propagation, IPv6
  propagation, target-port default, and invalid-input rejection.
- `tests/test_paid_ingress_agent.py`: the generated agent, extracted from
  the builder's output and executed under BusyBox `sh` with stubbed `curl`,
  `jsonfilter`, `uci` and the firewall init script — install, port change,
  revoke, outage, HTTP 404/410, a 2xx body without `state`, the `port_start`
  bound, the flash-wear guard, and the reboot-then-revoked case.
- `tests/test_use_case_transport_sweep.py`: the generated payload is valid
  shell over both transports.
- `tests/test_config_matrix.py`: every model builds a plan with the preset.

### Hardware verification (2026-12-09, MT6000)

Live control plane on the LAN (`<control-plane-ip>:18088`), lease
`lease-fd9702be0db94442`, public port `18099` → `<lan-host-ip>:18080`.

The MT6000 reaches the internet through the OMR `vpn` zone, not `wan`, so the
preset was applied with `src=vpn`, `dest=private`. This exposed and fixed a real
bug: the agent used to hardcode `src=wan`/`dest=lan`; it now reads `src`,
`dest` and `family` from `/etc/config/tollgate_ingress`.

```text
nft dstnat_vpn:
  meta nfproto ipv4 tcp dport 18099 counter packets 0 bytes 0
    dnat ip to <lan-host-ip>:18080 comment "!fw4: Port-Forward-18099"
```

From the OMR VPS (`<router-tunnel-ip>` is the router's tunnel address):

```text
curl http://<router-tunnel-ip>:18099/  -> HTTP 200
counter after: packets 1 bytes 60
```

Lease release (`DELETE /v1/leases/{id}`, state `revoked`) removed both the UCI
redirect and the nft rule within 22 s (15 s poll interval).

Cleanup: agent stopped/disabled, `/etc/init.d/tollgate-ingress-agent`,
`/usr/bin/tollgate-ingress-agent` and `/etc/config/tollgate_ingress` removed,
firewall reloaded. Router health after cleanup: `token_error=0`,
`omr.server=up`, default via `tun0`.

That run predates three agent changes made in review: the static forward is no
longer emitted in agent mode, ownership is mirrored under `/etc`, and HTTP
404/410 is read from the status code. Those are covered by the executed
BusyBox tests and were verified on a unit on 2026-12-11 (next section).

### On-device pass for the review fixes (2026-12-11, COVR-X1860 A1, OpenWrt 25.12.6)

The agent and its init file were installed from the preset's own bytes (sha256
compared against what the builder emits; `curl` installed with `apk add curl`,
the package the preset declares). Poll interval 15 s. The control plane was a
stub reached through the unit's loopback, with its answer changed between
polls.

| Step | Unit state after the poll |
|---|---|
| `active` | redirect `pf_tcp_18090` committed (`target=DNAT`), one nft rule, the runtime record and the `/etc` mirror both name the section |
| 2xx body with no `state` | redirect kept; one syslog line, `lease answer without a state (HTTP 200); keeping last redirect` |
| `revoked` | redirect, nft rule and both records gone |
| agent stopped, control plane turned to 404, unit restarted | after the boot the committed redirect was still installed, the runtime record was gone and the mirror still named the section; the agent started from its init script, failed open while the control plane was unreachable, then logged `lease gone (HTTP 404); removed redirect pf_tcp_18090` and removed the redirect, the nft rule and both records |

Cleanup left the firewall configuration identical to a backup taken before the
test (line-set comparison), with no agent files or service links left. fw4 logs
a note on every reload while the redirect exists on a unit without an external
address: `external address range cannot be determined, disabling reflection`
(harmless).

Limits of this pass: the control plane ran on loopback (a host-side stub was
not reachable from the unit on that bench path), the redirect carried no
traffic, and the AAAA DDNS half of the preset was not exercised.

### Bearer-token re-test (2026-12-13, MT6000)

The control plane now refuses to start without `TOLLGATE_INGRESS_TOKEN`.
Re-applied on the MT6000 with `control_plane_token` set and a token-enforcing
local API:

- the API access log shows the router's `GET /v1/leases/{id} 200` with the
  bearer header;
- the redirect installed (`DNAT`, one nft rule);
- `/etc/config/tollgate_ingress` is mode `0600`;
- lease revoke removed the UCI redirect and the nft rule;
- cleanup restored the router (`token_error=0`, `omr.server=up`).

The external packet path (OMR VPS -> `10.255.220.7:18099` -> target) returned
HTTP 200 in the 2026-12-09 run (pre-auth). In the 2026-12-13 re-test the
external probe timed out while the target was reachable from the router, so
only the auth/reconcile half was re-proven; the DNAT rendering is unchanged.
