# LTE3316-M604 — SIM borrowing from the NR7101 (plan, pre-hardware)

Goal (operator, 2026-12-20): once OpenWrt runs on the LTE3316-M604, borrow
the NR7101's SIM for its EP06 modem — the same rig as the proven
LTE5388-M804 session (2026-12-13, `conwrt-bench/data/bench/lte5388-rsim-…`).

## The chain (proven shape on the sibling device)

```
EP06-EA (QMI UIM Remote CLIENT, radio held off until the card is in use)
  → dbclient -T -y -K 15 -p <port> -i /etc/wwand/rsim/id_dropbear root@<relay>
  → relay host (ai-legion-small) forwards to the donor over SSH
  → donor NR7101 (RG502Q-EA) dropbear: restricted rsim-card --serve key
  → donor wwand (QMI UIM server / SIM Access) → the 9eSIM profile
```

## What to check first on this device (the EP06 is NOT a verified client)

UIM Remote is a firmware property, not a modem-name property
(wwand-rsim docs + ddimension's 2026-12-15 comment). Order:

1. `wwandctl rsim switch` — is UIM Remote already on in the EP06 firmware?
2. `wwandctl rsim enable --reset` — the Quectel EFS route (`AT+QNVFW`).
   EG12-EA (our row in the matrix) switched on the first try; the EP06 is
   an older Cat-6 part — if the EFS write is refused, the DIAG/qfenix
   fallback is the next rung (unproven for Quectel — their firmware
   refuses EFS access over DIAG).
3. `wwandctl rsim wwmodem0 probe` — does the modem REGISTER the UIM Remote
   service after the switch? (The Foxconn T99W373 accepts the switch write
   and never registers — that is the failure class to expect.)
4. If registered: `rsim_reader 'ssh:root@<relay>:wwand:wwmodem_auto'`
   against the NR7101 donor (SIM Access mode), per the lte5388 rig.

## Prerequisites on our image

- kmod-usb-net-qmi-wwan + kmod-usb-serial-option + uqmi are in
  DEVICE_PACKAGES (already)
- wwand + wwand-rsim from ddimension/openwrt-repo (not in our image yet —
  add as packages when the modem is reachable)
- lte_power GPIO 10 / lte_reset GPIO 9 must be HIGH for the modem to
  enumerate (the v1 image hogged them; the v2+ images leave them to
  userspace — verify the modem enumerates before anything else)

## Donor side (unchanged from the LTE5388 session)

nr7101-4ec5, bench bay lan3/VLAN 1005, UIM Remote on (EFS, since
2026-11-04), slot-1 9eSIM with the silent.link profile. The donor parks
its radio while lending.
