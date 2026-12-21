# Quectel EG12-EA — species notes from the LTE5388-M804

Read-only facts collected 2026-12-13 on a stock modem (OpenWrt 25.12.6,
kernel 6.12.112): a static-musl AT probe on `/dev/ttyUSB2` before wwand owned
the modem, plus QMI facts from `wwandctl` afterwards. Unit-level identifiers
(IMEI, anything card-specific) stay in the private bench registry.

## Identity and ports

- Model **Quectel EG12-EA** (LTE Cat 12), USB `2c7c:0512`, sysfs path
  `platform/1e1c0000.xhci/usb2/2-1` (SuperSpeed).
- Firmware (QMI DMS): **EG12EAPAR01A10M4G**.
- Interfaces: `/dev/cdc-wdm0` + netdev `wwan0` (stock `qmi_wwan`;
  `AT+QCFG="usbnet",0`) and `/dev/ttyUSB0-3`: **AT port ttyUSB2**, NMEA
  ttyUSB1 (wwand leaves it alone — see `gps_port`), telemetry ttyUSB3.
  `AT+QCFG="usbcfg"` → `0x2C7C,0x0512,1,1,1,1,1,0,0` (diag, nmea, at,
  modem, rmnet).

## AT behavior (stock firmware)

- Answers at 115200 on ttyUSB2: `AT`, `AT+CFUN?` (`+CFUN: 1`), `AT+CSQ`,
  `AT+CREG?/CGREG?/CEREG?`, `AT+COPS?`, `AT+QNWINFO`, `AT+GSN`, `AT+QCCID`,
  `AT+CCLK?`, and `AT+QCFG` for `usbnet`, `usbcfg`, `nwscanseq`
  (`0403010502`), `servicedomain` (`2`), `roamservice` (`2`),
  `urc/ri/ring`, `ims` (`0,0`).
- **Not supported** (plain `ERROR`): `nwscanmask`, `simcard`,
  `iotopermode`, `QCAPLIST`, `CGAUTH?`, `CGACT?`, `autoconnect`,
  `dataretry`, `cmux`, `nb2hbc` — and `iotopmode` also via wwand's AT
  channel ("optional setting, declined by the modem").
- Without a SIM: `AT+QCCID` → `+CME ERROR: 13`, `AT+CIMI` →
  `+CME ERROR: 3`.
- No RTC: `AT+CCLK?` shows the image build date until the network NITZ
  syncs — wwand sets the system clock from NITZ automatically once
  registered.

## QMI facts (wwand view)

- Full service list (DMS/WDS/UIM/NAS/DSD among ~35 services); capabilities
  "max tx 50000000 rx 100000000 kbps, radio ifs [5 8]"; thermal-mitigation
  devices reported; carrier aggregation "answered by qmi"; data mode
  "answered by dsd".
- **Datapath: `raw_ip` on the qmi_wwan parent.** No vendor QMAP driver is
  needed and none ships for this board — the daemon logs "rmnet needs mux
  channels and none are configured — plain raw-IP parent, no QMAP
  negotiated". Leave `mux`/`mux_id` unset (contrast with the NR7101
  `rmnet_nss` recipe, which exists because that board binds a vendor QMAP
  driver).
- **UIM Remote (remote SIM) works** — this modem is a proven remote-card
  *consumer*: with `uim_remote_service_enable` switched to `01`
  (`wwandctl rsim enable --reset`, one modem reset) it accepts a card
  served over QMI UIM from another wwand router, reads its ICCID/IMSI,
  registers and carries data (see `LTE5388-M804-RSIM-RELAY.md`).
- Over the remote card the modem reports an **SGP.22 2.2.2** eUICC; the
  APDU transport reports `qmi`.
- `wwandctl slots` on this modem shows the remote card as slot 1
  **[active]** with the physical slots "absent" — the remote card is not a
  physical presence, unlike the RG502Q which reports it "present".

## Fragility observed

- An **eSIM REFRESH over the remote UIM link** can fail mid-flight
  ("sim refresh (mode 0) started and did not complete", the card
  power-cycle refused, "PIN state stayed unreadable"). wwand's own recovery
  converges in ~5 min (card re-read → re-register → context). Do not
  power-cycle the router through that window; watch `wwandctl status`.
- Registration wobbles while roaming: one `network reject: cause 9 (UE
  identity cannot be derived)` and one `EMM detached` were observed; both
  recovered on their own within the attach retry cycle.
