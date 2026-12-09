# Paid ingress preset

`paid-ingress` is the router side of the OpenTollGate public-ingress product.
It composes three pieces that can also be applied separately:

1. **Port forward** — DNAT a WAN port to one LAN service (`port-forward`).
2. **DDNS** — keep an A or AAAA record on the router's dynamic WAN address
   (`ddns`, including a non-default direct WAN interface).
3. **Lease agent** — a procd service that reconciles the redirect from the
   control plane's lease state.

## Control-plane contract

The agent polls:

```text
GET {control_plane_url}/v1/leases/{lease_id}
```

It reads `state` and `port_start` with `jsonfilter`. Only `state=active`
installs the redirect. `released`, `expired`, or any other state removes the
managed redirect.

A fetch failure (control plane down, DNS, timeout) **fails open**: the last
applied redirect is kept, and a single syslog line is emitted per outage. This
avoids taking a working paid service down during a control-plane blip.

The agent tracks the section it owns in
`/var/run/tollgate-ingress-agent.section`, so a lease port change removes the
old redirect before installing the new one.

## Parameters

| Param | Default | Notes |
|---|---|---|
| `public_port` | required | Initial lease port |
| `target_ip` | required | LAN IPv4 target |
| `target_port` | `0` | `0` = same as public port |
| `proto` | `tcp` | `tcp` or `udp` |
| `ddns_enabled` | `true` | Publish the WAN address |
| `ddns_provider` | `cloudflare` | `cloudflare`, `duckdns`, `noip`, `dynu`, `desec`, `custom` |
| `ddns_domain` | — | Required when DDNS is enabled |
| `ddns_password` | — | Required when DDNS is enabled |
| `ddns_ip_version` | `ipv4` | `ipv4` (A) or `ipv6` (AAAA) |
| `ddns_ip_network` | auto | `wan` for IPv4, `wan6` for IPv6 |
| `lease_agent` | `true` | Run the poller |
| `control_plane_url` | — | Required when the agent is enabled; `http(s)` |
| `lease_id` | — | Required when the agent is enabled |
| `agent_interval` | `60` | Poll seconds, floor 15 |

## Generated state

- firewall redirect `pf_{proto}_{port}` (also the section the agent manages);
- `/etc/config/ddns` `myddns` service (when DDNS is enabled);
- `/etc/config/tollgate_ingress` `main` service;
- `/etc/init.d/tollgate-ingress-agent` + `/usr/bin/tollgate-ingress-agent`;
- the agent service enabled and restarted.

## Verification

- `tests/test_paid_ingress_ops.py`: composition, static mode, custom
  `src`/`dest` propagation, IPv6 propagation, target-port default, fail-open
  text, and invalid-input rejection.
- `tests/test_use_case_transport_sweep.py`: the generated payload is valid
  shell over both transports.
- `tests/test_config_matrix.py`: every model builds a plan with the preset.

### Hardware verification (2026-12-09, MT6000)

Live control plane on the LAN (`192.168.50.160:18088`), lease
`lease-fd9702be0db94442`, public port `18099` → `192.168.50.160:18080`.

The MT6000 reaches the internet through the OMR `vpn` zone, not `wan`, so the
preset was applied with `src=vpn`, `dest=private`. This exposed and fixed a real
bug: the agent used to hardcode `src=wan`/`dest=lan`; it now reads `src`,
`dest` and `family` from `/etc/config/tollgate_ingress`.

```text
nft dstnat_vpn:
  meta nfproto ipv4 tcp dport 18099 counter packets 0 bytes 0
    dnat ip to 192.168.50.160:18080 comment "!fw4: Port-Forward-18099"
```

From the OMR VPS (`10.255.220.7` is the router's tunnel address):

```text
curl http://10.255.220.7:18099/  -> HTTP 200
counter after: packets 1 bytes 60
```

Lease release (`DELETE /v1/leases/{id}`, state `revoked`) removed both the UCI
redirect and the nft rule within 22 s (15 s poll interval).

Cleanup: agent stopped/disabled, `/etc/init.d/tollgate-ingress-agent`,
`/usr/bin/tollgate-ingress-agent` and `/etc/config/tollgate_ingress` removed,
firewall reloaded. Router health after cleanup: `token_error=0`,
`omr.server=up`, default via `tun0`.
