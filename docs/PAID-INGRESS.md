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

- `tests/test_paid_ingress_ops.py`: composition, static mode, IPv6 propagation,
  target-port default, fail-open text, and invalid-input rejection.
- `tests/test_use_case_transport_sweep.py`: the generated payload is valid
  shell over both transports.
- `tests/test_config_matrix.py`: every model builds a plan with the preset.

No hardware apply has been recorded yet; the router's production firewall was
left untouched. The agent and DDNS paths need a live control-plane URL and DDNS
credentials before a real-device run.
