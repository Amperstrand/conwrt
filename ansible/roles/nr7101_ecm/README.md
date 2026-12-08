# `nr7101_ecm` — NR7101 cellular data path over ECM

Takes an NR7101 whose eSIM already holds an enabled profile and makes it a
working IPv4 gateway with NAT — then **proves it from the node itself**: a
default route via `usb0`, live masquerade *and* forward rules covering the
device, and a public ping answered.

It does not purchase, holds no activation codes, and runs no profile operation.
This is transport.

## Why ECM, and why not wwand

`docs/nr7101/NR7101-CELLULAR-GUIDE.md` §1 records, on this firmware:

- **stock QMI — DEAD**: the `uqmi` client cannot handshake the CTL. The unit
  retries forever, reports `registration timeout`, and never routes.
- **wwand — the documented default**, and an SDK build with a
  `datapath_rmnet_nss.uc` add-on that silently kills traffic if omitted.
- **ECM — PROVEN (57.1 Mbit/s, 24h+)** via `proto dhcp` on `usb0`.

ECM is a *config* change, not a build. That is why this role exists first: it
is the shortest path from a provisioned eSIM to a packet, and it needs nothing
the image does not already have except one kernel module.

## The two failures this exists to encode

Both were silent on live hardware, and both cost real time:

1. **`usbnet=0` means no `usb0` will ever exist.** It is the QMI-only USB
   composition. Nothing reports an error — there is simply no interface to
   configure, so a config written for `usb0` looks correct and cannot come up.
   `ecm_composition` reads the value; `ecm_composition_set` changes it.
2. **A DHCP lease without a default route.** The unit obtained an address, a
   gateway *and* a `ubus` route object — and `ip route` had no default, so it
   registered, held an IP, and forwarded nothing (`Destination Net
   Unreachable` to every client). Setting `defaultroute=1` plus one re-`ifup`
   fixed it. The gate reads `ip route` from the node, never the DHCP event.

A third, found while writing the role: after `uci commit firewall` the live
ruleset still named only `"wan"` until a reload. Masquerade existed; forwarding
was refused. `ecm_verify_nat` checks the **forward chain** names the device, not
merely that a masquerade rule exists.

## What it deliberately does not touch

`br-lan`, the LAN address, DHCPv4, DHCPv6, RA. The silent link is the point of
this unit — a data path that starts competing for clients is worse than no data
path. The change is additive: one logical interface, one zone membership.

## Requirements

- OpenWrt on an NR7101 (`board_name` = `zyxel,nr7101`); the role refuses anything else.
- An eSIM with an **enabled** profile.
- `kmod-usb-net-cdc-ether` installed (the role can install it offline; see below).

No Python on the target: every remote action is `ansible.builtin.raw`.

## Installing the kernel module offline

The unit has **no WAN before this path works**, so `apk add` with the network on
cannot resolve: it needs the release index over HTTPS, which needs the very link
being built. Stage the matching signed index and package, then the role installs
from a local repository.

**The layout is load-bearing** (found by measurement):

```
/tmp/ecm-repo/<arch>/APKINDEX.tar.gz
/tmp/ecm-repo/<arch>/kmod-usb-net-cdc-ether-<version>.apk
```

A flat directory, or the `.apk` under its download name, fails with
`package mentioned in index not found` — which reads like a missing package and
is actually a layout mismatch.

```bash
# on a host with internet
REL=25.12.4
KREL=$(ssh root@<unit> 'uname -r')            # e.g. 6.12.87
ARCH=$(ssh root@<unit> 'apk --print-arch')    # e.g. mipsel
BASE=https://downloads.openwrt.org/releases/$REL/targets/ramips/mt7621/kmods/<kver-hash>
curl -fLO "$BASE/packages.adb"
curl -fLO "$BASE/kmod-usb-net-cdc-ether-$KREL-r1.apk"
# stage it in the layout apk v3 expects
ssh root@<unit> "mkdir -p /tmp/ecm-repo/$ARCH"
scp -O packages.adb root@<unit>:/tmp/ecm-repo/$ARCH/APKINDEX.tar.gz
scp -O kmod-usb-net-cdc-ether-*.apk root@<unit>:/tmp/ecm-repo/$ARCH/
```

There is no `--allow-untrusted` anywhere in this role, and there should not be:
the packages are signed and the index is the matching signed index.

Set `nr7101_ecm_index_sha256` / `nr7101_ecm_kmod_sha256` to have the role verify
them **on the unit** before installing. A hash checked on the controller says
nothing about what arrived.

## Run it

Make targets, so nobody has to recall the invocation:

```bash
make ecm-check                            # parse playbook + role, contact nothing
make ecm-gates     HOST=<unit>            # read-only gates against the unit
make ecm-verify    HOST=<unit>            # route + NAT + public probe, changing nothing
make ecm-apply     HOST=<unit>            # configure and verify (additive, no re-enumeration)
make ecm-apply-ecm HOST=<unit>            # ...and switch USB composition (re-enumerates the modem)
make ecm-status    HOST=<unit>            # board, composition, usb, route, iface
make ecm-tests                            # the hardware-free suites
```

Raw invocations, identical in effect:

```bash
# prove the unit can carry traffic, changing nothing
ansible-playbook -i ansible/inventory/nr7101.yml ansible/playbooks/nr7101-ecm.yml \
  --check -e @my-unit.yml

# apply and verify
ansible-playbook -i ansible/inventory/nr7101.yml ansible/playbooks/nr7101-ecm.yml \
  -e @my-unit.yml

# a unit still in QMI-only mode needs one modem re-enumeration
ansible-playbook -i ansible/inventory/nr7101.yml ansible/playbooks/nr7101-ecm.yml \
  -e @my-unit.yml -e nr7101_ecm_switch_composition=true
```

Pass the connection settings through a **vars file**, not `-e key=value`:
`-e ansible_ssh_common_args='-o X -o Y'` is re-split by the shell and Ansible
reports `command-line line 0: no argument after keyword "-o"`, which reads like
a broken ssh config on the target.

```yaml
# my-unit.yml — keep this out of the repo
ansible_host: 192.0.2.10
ansible_ssh_common_args: >-
  -o UserKnownHostsFile=~/.ssh/known_hosts_nr7101
  -o StrictHostKeyChecking=yes
  -o ConnectTimeout=10
```

## Variables worth knowing

| Variable | Default | Why |
|---|---|---|
| `nr7101_ecm_apn` | `data.esim` | Belongs to the profile, not the hardware |
| `nr7101_ecm_iface` | `ecmw` | Distinct from the stock (dead) `wwan` |
| `nr7101_ecm_usb_if` | `usb0` | The ECM netdev the RG502Q presents |
| `nr7101_ecm_switch_composition` | **`false`** | Re-enumerates the modem; the only step that can take it away |
| `nr7101_ecm_install_kmod` | `true` | A unit without `cdc_ether` cannot work at all |
| `nr7101_ecm_probe_target` | `1.1.1.1` | A public IP, so DNS is not a confound |

## Verification, and what `--check` cannot do

The role ends with `ecm_verify`, which reads three things **from the node**:
the default route (anchored on `^default `, because BusyBox
`ip route show default` ignores its own filter and prints the whole table), the
live NAT chains, and a public ping. The `PLAY RECAP` is the role reporting on
itself; this is the evidence.

`--check` runs the read-only gates and writes nothing. It **cannot** preview the
mutators: interface creation, zone membership, the module install and the modem
re-enumeration all need to run. On a bare unit it reports the absence correctly
and stops, which is the right answer.

## A note on a working unit and the card

Once the ECM path is up, the modem holds the card for its own data session and
**`/dev/cdc-wdm0` does not exist** — so the usual `uqmi` slot power-cycle
recovery is unavailable, and an `lpac` read competes with the modem.

The first version of the profile gate always read `lpac` and therefore **failed
a working unit** (`euicc_init`). It now treats a live, passing data path as
proof the profile is enabled — which it is: the modem is carrying packets on
that profile. The `lpac` read is the fallback for when nothing is up yet.

If you do hit `euicc_init` with no data path, the recovery rung in ECM mode is
to re-power the unit, or switch the composition back to QMI where `uqmi` works.

## Idempotency

Second converge reports `changed=0`. Removing the zone membership by hand makes
the next run report `changed=2` and the one after `changed=0` — both directions
were measured, because a green that cannot go red is not evidence.

## Undo

`nr7101-ecm.sh ecm_rollback` restores the saved `/etc/config/network` and
`/etc/config/firewall` from `/etc/nr7101-ecm-backup/` (a `uci revert` cannot
undo a commit). `ecm_rollback --to-qmi` also restores the previous USB
composition. The LAN, DHCP and RA were never modified, so nothing else needs
undoing.
