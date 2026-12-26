# OpenWRT 24 / 25 Compatibility Notes

Reference for flow and use-case authors targeting both OpenWRT release lines.

> **Since 2026-12-26, OpenWrt 25.12.7 is the minimum supported release**
> (owner ruling 2026-12-25; `docs/version-pins-ssot.md`). Anything below it is
> refused by every path that plans, renders or builds for a version — the
> 24.10 line below is history, kept for reading an old unit. The one way
> past the floor is `CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1`
> (`docs/DEPRECATION-24.10.md`).

## Version Map

| Release line | Newest on 2026-12-11 | Package manager | Package format |
|---|---|---|---|
| 24.10.x | 24.10.8 (the last release of the line) | opkg | `.ipk` |
| 25.12.x | 25.12.6 (25.12.7 since 2026-12-26: the minimum) | apk (apk-tools) | `.apk` |

The versions are a dated reading (ASU's `latest.json`, `docs/DEPRECATION-24.10.md`),
not a standing fact: the current patch release is on
<https://downloads.openwrt.org/releases/>, and which versions conwrt itself pins
and tests against is governed by `docs/version-pins-ssot.md`.

OpenWRT 25.x does NOT ship opkg. OpenWRT 24.x does NOT ship apk. A router
running 25.x has no `opkg` binary, and vice versa. Detect at runtime:

```python
pm = "apk" if router.ssh("command -v apk") else "opkg"
```

## Artifact URLs in Flows

`Step.artifact_urls` supports two keying strategies:

1. **Arch-keyed** (for arch-dependent packages like `tollgate-wrt`):
   ```python
   artifact_urls={
       "mipsel_24kc": "...ipk",
       "aarch64_cortex-a53": "...apk",
   }
   ```
   The renderer (`flows/render.py:_install_package`) looks up by `target["arch"]`.

2. **Format-keyed** (for arch-independent packages, `PKGARCH:=all`):
   ```python
   artifact_urls={
       "ipk": "...ipk",
       "apk": "...apk",
   }
   ```
   The renderer falls back to format keys (`"ipk"` or `"apk"`) when the arch
   lookup returns empty. This covers packages like `configurationwizzard`
   that build one file per format, valid on all architectures.

If a URL value is empty, the renderer emits a `# no artifact URL` comment
and skips the install step. Use this for formats not yet published.

## mDNS (.local resolution)

The `umdns` package is available on both 24.x (`.ipk`) and 25.x (`.apk`) but
is NOT installed in the base image. Install it explicitly when a flow needs
`.local` hostname resolution:

- opkg: `opkg update && opkg install umdns`
- apk: `apk update && apk add umdns`

After install, `umdns` announces and resolves `<hostname>.local` via
multicast DNS (RFC 6762) on port 5353.

## Hostname Configuration for Branded Gateways

Three separate UCI values must be set for `net4sats.lan` / `net4sats.local`
to work end-to-end:

| UCI path | Purpose |
|---|---|
| `system.@system[0].hostname` | Kernel hostname (`/proc/sys/kernel/hostname`) |
| `dhcp.@dnsmasq[0].domain` + `address=/net4sats.lan/<router-ip>` | dnsmasq resolves `net4sats.lan` for DHCP clients |
| `nodogsplash.@nodogsplash[0].gatewayname` | Display name shown in the captive portal |
| `nodogsplash.@nodogsplash[0].gatewaydomainname` | NDS injects this as the DNS name clients use for portal redirect |

The conwrt `net4sats` flow currently sets only `gatewayname`. The system
hostname, dnsmasq domain, and gatewaydomainname must be added for full
`.lan` / `.local` resolution.
