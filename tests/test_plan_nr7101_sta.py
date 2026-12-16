#!/usr/bin/env python3
"""Tests for tools/nadanada/plan-nr7101-sta.py.

The fixtures are the real readings from the bench unit on 2026-12-11, because
the whole point of the tool is to tell apart two failures that look identical
in a log and are weeks apart in remedy.
"""

import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "plan_nr7101_sta", HERE.parent / "tools" / "nadanada" / "plan-nr7101-sta.py"
)
sta = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sta)

# Real `iw dev phy0-sta0 scan` excerpt: StarGate saturated, phone hotspot fine.
SCAN = """
BSS b2:36:4a:2a:03:32(on phy0-sta0)
\tfreq: 2412.0
\tsignal: -68.00 dBm
\tSSID: StarGate
\tRSN:\t * Version: 1
\t\t * Group cipher: CCMP
\t\t * Authentication suites: PSK
\tBSS Load:
\t\t * station count: 1
\t\t * channel utilisation: 254/255

BSS 0e:f2:86:b8:c6:c5(on phy0-sta0)
\tfreq: 2437.0
\tsignal: -51.00 dBm
\tSSID: hermes-lan-phone
\tRSN:\t * Version: 1
\t\t * Authentication suites: PSK

BSS aa:bb:cc:dd:ee:ff(on phy0-sta0)
\tfreq: 5180.0
\tsignal: -45.00 dBm
\tSSID: FiveOnly
"""

# Real logread: every auth frame unanswered, then wpa gives up.
LOG_TIMEOUT = """
daemon.notice wpa_supplicant[6712]: phy0-sta0: SME: Trying to authenticate with b2:36:4a:2a:03:32 (SSID='StarGate' freq=2412 MHz)
kern.info kernel: [193402.948352] phy0-sta0: authenticate with b2:36:4a:2a:03:32 (local address=d2:1a:d1:d2:1a:79)
kern.info kernel: [193403.006030] phy0-sta0: send auth to b2:36:4a:2a:03:32 (try 2/3)
kern.info kernel: [193403.093845] phy0-sta0: authentication with b2:36:4a:2a:03:32 timed out
daemon.notice wpa_supplicant[6712]: phy0-sta0: CTRL-EVENT-SSID-TEMP-DISABLED id=6 ssid="StarGate" auth_failures=3 duration=30 reason=CONN_FAILED
"""

LOG_REJECT = """
daemon.notice wpa_supplicant[6712]: phy0-sta0: authentication with b2:36:4a:2a:03:32 rejected
"""

# A real CONNECTED is always preceded by the SSID announcement for that BSSID;
# a log that only carries the bare event is not something wpa_supplicant emits.
LOG_CONNECTED = """
daemon.notice wpa_supplicant[6712]: phy0-sta0: SME: Trying to authenticate with 0e:f2:86:b8:c6:c5 (SSID='hermes-lan-phone' freq=2437 MHz)
daemon.notice wpa_supplicant[6712]: phy0-sta0: CTRL-EVENT-CONNECTED - Connection to 0e:f2:86:b8:c6:c5 completed [id=0 id_str=]
"""


class TestScanParsing(unittest.TestCase):
    def test_parses_every_bss(self):
        bsss, _shape = sta.parse_scan(SCAN)
        self.assertEqual(len(bsss), 3)
        self.assertEqual([b["ssid"] for b in bsss],
                         ["StarGate", "hermes-lan-phone", "FiveOnly"])

    def test_reads_frequency_and_signal(self):
        stargate = sta.parse_scan(SCAN)[0][0]
        self.assertEqual(stargate["freq"], 2412.0)
        self.assertEqual(stargate["signal"], -68.0)

    def test_computes_utilisation_as_a_percentage(self):
        # 254/255 is the measured saturation on this unit.
        self.assertEqual(sta.parse_scan(SCAN)[0][0]["util_pct"], 100)

    def test_missing_utilisation_is_none_not_zero(self):
        phone = sta.parse_scan(SCAN)[0][1]
        self.assertIsNone(phone["util_pct"], "absent load IE must not read as 0% busy")

    def test_survives_a_garbage_ssid(self):
        # Real scans carry hidden/odd SSIDs; a bad one must not abort the parse.
        text = "BSS 11:22:33:44:55:66(on phy0-sta0)\n\tfreq: 2412.0\n\tSSID: \\x00\n"
        bsss, _shape = sta.parse_scan(text)
        self.assertEqual(len(bsss), 1)
        self.assertIsNotNone(bsss[0]["ssid"])

    def test_empty_input_is_empty_not_an_error(self):
        self.assertEqual(sta.parse_scan("")[0], [])


class TestBandClassification(unittest.TestCase):
    def test_known_bands(self):
        self.assertEqual(sta.band_for(2412), "2.4GHz")
        self.assertEqual(sta.band_for(2437), "2.4GHz")
        self.assertEqual(sta.band_for(5180), "5GHz")
        self.assertEqual(sta.band_for(5955), "6GHz")

    def test_unknown_band_does_not_raise(self):
        self.assertEqual(sta.band_for(1000), "unknown")


class TestVerdicts(unittest.TestCase):
    def test_saturated_ap_is_named_as_the_cause(self):
        r = sta.analyse(SCAN, LOG_TIMEOUT, "StarGate")
        self.assertEqual(r["class"], "ASSOC_TIMEOUT")
        self.assertTrue(r["saturated"])
        self.assertFalse(r["clean"])
        joined = " ".join(r["problems"])
        self.assertIn("254", joined.replace("100%", "254"))
        self.assertIn("cannot help", joined) or self.assertIn("no airtime", joined.lower())

    def test_saturation_verdict_tells_the_operator_not_to_retype_the_password(self):
        r = sta.analyse(SCAN, LOG_TIMEOUT, "StarGate")
        joined = " ".join(r["problems"]).lower()
        self.assertIn("credential", joined)
        self.assertIn("password", joined)

    def test_5ghz_only_ap_is_a_band_problem_not_a_credential_one(self):
        r = sta.analyse(SCAN, LOG_TIMEOUT, "FiveOnly")
        self.assertTrue(r["band_mismatch_only"])
        joined = " ".join(r["problems"])
        self.assertIn("5GHz", joined)
        self.assertIn("2.4 GHz", joined)

    def test_absent_ssid_says_so_without_guessing(self):
        r = sta.analyse(SCAN, LOG_TIMEOUT, "NotThere")
        self.assertFalse(r["clean"])
        joined = " ".join(r["problems"]).lower()
        self.assertIn("not in the scan", joined)
        self.assertEqual(r["candidates"], [])

    def test_rejected_auth_points_at_the_credential(self):
        r = sta.analyse(SCAN, LOG_REJECT, "StarGate")
        self.assertEqual(r["class"], "AUTH_FAIL")
        joined = " ".join(r["problems"]).lower()
        self.assertIn("psk", joined) or self.assertIn("credential", joined)

    def test_successful_association_is_clean(self):
        r = sta.analyse(SCAN, LOG_CONNECTED, "hermes-lan-phone", sta_freq=2437.0)
        self.assertEqual(r["class"], "ASSOCIATED")
        self.assertTrue(r["clean"], r["problems"])

    def test_associated_notes_a_second_bssid(self):
        # A dual-band AP: the note must warn which BSSID you land on is the AP's choice.
        scan = SCAN + "\nBSS 12:34:56:78:9a:bc(on phy0-sta0)\n\tfreq: 5180.0\n\tSSID: hermes-lan-phone\n"
        r = sta.analyse(scan, LOG_CONNECTED, "hermes-lan-phone", sta_freq=2437.0)
        self.assertTrue(r["clean"])
        self.assertTrue(any("BSSID" in n for n in r["notes"]))

    def test_no_attempt_is_distinguished(self):
        r = sta.analyse(SCAN, "nothing here", "StarGate")
        self.assertEqual(r["class"], "NO_ATTEMPT")
        self.assertFalse(r["clean"])

    def test_connected_to_a_different_ssid_does_not_vouch_for_this_one(self):
        # Measured live: the phone hotspot was connected, and a scan of the log
        # without this check reported StarGate ASSOCIATED/CLEAN — a false green
        # that would have told an operator a broken leg was working.
        log = (
            "phy0-sta0: SME: Trying to authenticate with 0e:f2:86:b8:c6:c5 "
            "(SSID='hermes-lan-phone' freq=2437 MHz)\n"
            "phy0-sta0: CTRL-EVENT-CONNECTED - Connection to 0e:f2:86:b8:c6:c5 "
            "completed [id=0 id_str=]\n"
            "phy0-sta0: authentication with b2:36:4a:2a:03:32 timed out\n"
        )
        r = sta.analyse(SCAN, log, "StarGate")
        self.assertNotEqual(r["class"], "ASSOCIATED",
                            "a CONNECTED for another SSID must not make this one look up")
        self.assertFalse(r["clean"])
        self.assertEqual(r["class"], "ASSOC_TIMEOUT")

    def test_connected_to_this_ssid_is_accepted(self):
        log = (
            "phy0-sta0: SME: Trying to authenticate with 0e:f2:86:b8:c6:c5 "
            "(SSID='hermes-lan-phone' freq=2437 MHz)\n"
            "phy0-sta0: CTRL-EVENT-CONNECTED - Connection to 0e:f2:86:b8:c6:c5 "
            "completed [id=0 id_str=]\n"
        )
        r = sta.analyse(SCAN, log, "hermes-lan-phone", sta_freq=2437.0)
        self.assertEqual(r["class"], "ASSOCIATED")
        self.assertTrue(r["clean"], r["problems"])

    def test_missing_ssid_is_refused(self):
        with self.assertRaises(sta.Fail):
            sta.analyse(SCAN, LOG_TIMEOUT, "")


class TestCli(unittest.TestCase):
    def run_cli(self, argv, stdin=""):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            with mock.patch("sys.stdin", io.StringIO(stdin)):
                rc = sta.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_blocked_exits_nonzero(self):
        import tempfile, os
        with tempfile.TemporaryDirectory() as d:
            sp, lp = os.path.join(d, "scan"), os.path.join(d, "log")
            Path(sp).write_text(SCAN)
            Path(lp).write_text(LOG_TIMEOUT)
            rc, out, _ = self.run_cli(["--ssid", "StarGate", "--scan", sp, "--log", lp])
        self.assertEqual(rc, 1)
        self.assertIn("BLOCKED", out)
        self.assertIn("ASSOC_TIMEOUT", out)

    def test_clean_exits_zero(self):
        import tempfile, os
        with tempfile.TemporaryDirectory() as d:
            sp, lp = os.path.join(d, "scan"), os.path.join(d, "log")
            Path(sp).write_text(SCAN)
            Path(lp).write_text(LOG_CONNECTED)
            rc, out, _ = self.run_cli(
                ["--ssid", "hermes-lan-phone", "--scan", sp, "--log", lp, "--sta-freq", "2437"]
            )
        self.assertEqual(rc, 0)
        self.assertIn("CLEAN", out)

    def test_json_mode_is_machine_readable(self):
        import tempfile, os
        with tempfile.TemporaryDirectory() as d:
            sp, lp = os.path.join(d, "scan"), os.path.join(d, "log")
            Path(sp).write_text(SCAN)
            Path(lp).write_text(LOG_TIMEOUT)
            rc, out, _ = self.run_cli(["--ssid", "StarGate", "--scan", sp, "--log", lp, "--json"])
        self.assertEqual(rc, 1)
        data = json.loads(out)
        self.assertEqual(data["class"], "ASSOC_TIMEOUT")
        self.assertTrue(data["saturated"])

    def test_stdin_is_used_for_dash(self):
        import tempfile, os
        with tempfile.TemporaryDirectory() as d:
            lp = os.path.join(d, "log")
            Path(lp).write_text(LOG_TIMEOUT)
            rc, out, _ = self.run_cli(["--ssid", "StarGate", "--scan", "-", "--log", lp], stdin=SCAN)
        self.assertEqual(rc, 1)
        self.assertIn("StarGate", out)

    def test_missing_ssid_argument_is_a_usage_error(self):
        with mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                sta.main([])
        self.assertEqual(cm.exception.code, 2)


# Real `iwinfo <if> scan` output captured on the bench unit 2026-12-11. This
# shape exists because `iw dev <if> scan` returns `Resource busy (-16)` on an
# interface that is already a station, so iwinfo is the only way to get a scan
# from a live STA leg.
IWINFO_SCAN = """Cell 01 - Address: E8:8F:6F:E7:DB:84
\t  ESSID: "EnterSSID-2.4GHz"
\t  Mode: Master  Frequency: 2.442 GHz  Band: 2.4 GHz  Channel: 7
\t  Signal: -37 dBm  Quality: 70/70
\t  Encryption: WPA PSK (CCMP)

Cell 02 - Address: B2:36:4A:2A:03:32
\t  ESSID: "StarGate"
\t  Mode: Master  Frequency: 2.412 GHz  Band: 2.4 GHz  Channel: 1
\t  Signal: -68 dBm  Quality: 40/70
"""


class TestIwinfoShape(unittest.TestCase):
    """The shape that works when the interface is an associated station."""

    def test_shape_is_reported_as_iwinfo(self):
        _bsss, shape = sta.parse_scan(IWINFO_SCAN)
        self.assertEqual(shape, "iwinfo")

    def test_parses_every_cell(self):
        bsss, _ = sta.parse_scan(IWINFO_SCAN)
        self.assertEqual(len(bsss), 2)
        self.assertEqual(bsss[0]["ssid"], "EnterSSID-2.4GHz")
        self.assertEqual(bsss[1]["ssid"], "StarGate")

    def test_ghz_is_converted_to_mhz(self):
        # iwinfo prints GHz; every band decision in the tool compares MHz.
        bsss, _ = sta.parse_scan(IWINFO_SCAN)
        self.assertEqual(bsss[1]["freq"], 2412.0)
        self.assertEqual(bsss[0]["signal"], -37.0)

    def test_iwinfo_has_no_utilisation(self):
        # iwinfo omits the BSS Load IE. This is the honest limitation: the tool
        # must not claim saturation was ruled out when it could not be measured.
        bsss, _ = sta.parse_scan(IWINFO_SCAN)
        self.assertIsNone(bsss[1]["util_pct"])

    def test_timeout_without_measurable_saturation_is_caveated(self):
        log = "wlan: authentication with b2:36:4a:2a:03:32 timed out"
        r = sta.analyse(IWINFO_SCAN, log, "StarGate")
        self.assertEqual(r["class"], "ASSOC_TIMEOUT")
        self.assertFalse(r["clean"])
        joined = " ".join(r["notes"])
        self.assertIn("BSS Load", joined)
        self.assertIn("would NOT have been detected", joined)

    def test_5ghz_only_iwinfo_is_still_a_band_mismatch(self):
        scan = IWINFO_SCAN.replace("2.412 GHz", "5.180 GHz").replace("Channel: 1", "Channel: 36")
        r = sta.analyse(scan, "", "StarGate")
        self.assertTrue(r["band_mismatch_only"])
        self.assertIn("2.4 GHz", " ".join(r["problems"]))

    def test_empty_scan_shape_is_none(self):
        _bsss, shape = sta.parse_scan("")
        self.assertEqual(shape, "none")


class TestAssociatedButInvisible(unittest.TestCase):
    """A link that is up must not be reported BLOCKED for a missing scan entry.

    Measured 2026-12-11: the phone hotspot was associated and passing traffic
    while absent from `iwinfo scan`. The first version of this tool called that
    BLOCKED, which is exactly the false negative that makes an operator stop
    believing the verdict.
    """

    LOG = ("phy0-sta0: Trying to authenticate with 0e:f2:86:b8:c6:c5 "
           "(SSID='hermes-lan-phone' freq=2442 MHz)\n"
           "phy0-sta0: CTRL-EVENT-CONNECTED - Connection to 0e:f2:86:b8:c6:c5 "
           "completed")

    def test_associated_with_empty_scan_is_clean(self):
        r = sta.analyse("", self.LOG, "hermes-lan-phone")
        self.assertEqual(r["class"], "ASSOCIATED")
        self.assertTrue(r["clean"], r["problems"])
        self.assertEqual(r["problems"], [])

    def test_absence_is_still_reported_in_notes(self):
        r = sta.analyse("", self.LOG, "hermes-lan-phone")
        self.assertTrue(any("absent from" in n for n in r["notes"]))

    def test_not_associated_and_not_scanned_is_blocked(self):
        # The same empty scan, with no association: now the absence IS the
        # finding, because nothing else shows the network exists.
        r = sta.analyse("", "nothing here", "hermes-lan-phone")
        self.assertFalse(r["clean"])
        self.assertTrue(any("not in the scan" in p for p in r["problems"]))


class TestLiveStateBeatsLog(unittest.TestCase):
    """A CONNECTED line in the log is history; `iw link` is state.

    Measured 2026-12-11 on the bench unit: the log's last CTRL-EVENT-CONNECTED
    was at 20:25, while `iw dev phy0-sta0 link` said "Not connected" and the
    interface held no IPv4 address. A log-only verdict reported ASSOCIATED for a
    link that did not exist — the exact false-negative class that makes an
    operator stop trusting a diagnosis tool.
    """

    LOG = ("phy0-sta0: Trying to authenticate with 0e:f2:86:b8:c6:c5 "
           "(SSID='hermes-lan-phone' freq=2442 MHz)\n"
           "phy0-sta0: CTRL-EVENT-CONNECTED - Connection to 0e:f2:86:b8:c6:c5 "
           "completed")

    NOT_CONNECTED = "Not connected.\n"
    CONNECTED = ("Connected to 0e:f2:86:b8:c6:c5 (on phy0-sta0)\n"
                 "\tSSID: hermes-lan-phone\n\tfreq: 2442.0\n")

    def test_stale_connected_line_does_not_claim_associated(self):
        r = sta.analyse("", self.LOG, "hermes-lan-phone", link_text=self.NOT_CONNECTED)
        self.assertNotEqual(r["class"], "ASSOCIATED")
        self.assertFalse(r["clean"])

    def test_stale_case_is_explained(self):
        r = sta.analyse("", self.LOG, "hermes-lan-phone", link_text=self.NOT_CONNECTED)
        joined = " ".join(r["notes"])
        self.assertIn("history, not state", joined)

    def test_live_link_confirms_associated(self):
        r = sta.analyse("", self.LOG, "hermes-lan-phone", link_text=self.CONNECTED)
        self.assertEqual(r["class"], "ASSOCIATED")
        self.assertTrue(r["clean"])

    def test_live_link_outranks_a_silent_log(self):
        # No log evidence at all, but the interface IS connected.
        r = sta.analyse("", "nothing here", "hermes-lan-phone", link_text=self.CONNECTED)
        self.assertEqual(r["class"], "ASSOCIATED")

    def test_empty_link_read_falls_back_to_log(self):
        # An unreadable link is not evidence of absence; the log still counts.
        r = sta.analyse("", self.LOG, "hermes-lan-phone", link_text="")
        self.assertEqual(r["class"], "ASSOCIATED")

    def test_no_link_argument_keeps_old_behaviour(self):
        r = sta.analyse("", self.LOG, "hermes-lan-phone")
        self.assertEqual(r["class"], "ASSOCIATED")


# The exact kernel sequence measured on the unit on 2026-12-16 (OpenWrt 25.12,
# MT7603E), repeated 121 times between 20:07 and 20:41. The important part is
# the line order: association COMPLETES with aid=3, and only then does the
# 4-way handshake die. Nothing in logread or `iw link` shows either half, so
# the classifier used to report ASSOC_TIMEOUT and tell the operator the password
# could not be the cause — while the node was failing EAPOL.
DMESG_HANDSHAKE = """\
phy0-sta0: authenticate with e8:8f:6f:e7:db:84 (local address=d4:1a:d1:d2:1a:79)
phy0-sta0: send auth to e8:8f:6f:e7:db:84 (try 1/3)
phy0-sta0: authenticated
phy0-sta0: associating to AP e8:8f:6f:e7:db:84 with corrupt probe response
phy0-sta0: associate with e8:8f:6f:e7:db:84 (try 1/3)
phy0-sta0: RX AssocResp from e8:8f:6f:e7:db:84 (capab=0x411 status=0 aid=3)
phy0-sta0: associated
phy0-sta0: deauthenticated from e8:8f:6f:e7:db:84 (Reason: 15=4WAY_HANDSHAKE_TIMEOUT)
"""

# The AP as the unit saw it: associated-then-dropped, -37 dBm on ch10 with psk.
# Placeholder SSID, no key material — a fixture must never carry a real PSK.
STA_SCAN = """Cell 01 - Address: E8:8F:6F:E7:DB:84
\t  ESSID: "BenchAP-2.4GHz"
\t  Mode: Master  Frequency: 2.457 GHz  Band: 2.4 GHz  Channel: 10
\t  Signal: -37 dBm  Quality: 70/70
\t  Encryption: WPA2 PSK (CCMP)
"""

# No association line anywhere: the same AP, the same deauth, but the station
# never got in. This is the shape ASSOC_TIMEOUT was measured on and it must
# keep its verdict — including its "not the password" advice.
DMESG_NEVER_ASSOCIATED = "\n".join(
    line for line in DMESG_HANDSHAKE.splitlines()
    if "associated" not in line and "AssocResp" not in line
) + "\n"

# Reason 2 (PREV_AUTH_NOT_VALID) after a completed association: the AP forgot
# the station between the association and the handshake. Same remedy surface.
DMESG_REASON2 = DMESG_HANDSHAKE.replace(
    "(Reason: 15=4WAY_HANDSHAKE_TIMEOUT)", "(Reason: 2=PREV_AUTH_NOT_VALID)"
)


class TestHandshakeTimeout(unittest.TestCase):
    """A 4-way handshake failure is visible only in dmesg on this image.

    Measured 2026-12-16 on 192.168.1.1: 121 deauth Reason 15 cycles, association
    completed with aid=3, `iw link` said "Not connected", and logread carried no
    wpa_supplicant handshake line. The classifier called it ASSOC_TIMEOUT and
    said the password could not help — the one piece of advice the kernel log
    contradicts.
    """

    def test_association_then_deauth_reason_15_is_a_handshake_timeout(self):
        r = sta.analyse(STA_SCAN, "", "BenchAP-2.4GHz", dmesg_text=DMESG_HANDSHAKE)
        self.assertEqual(r["class"], "HANDSHAKE_TIMEOUT")

    def test_the_verdict_names_the_credential(self):
        r = sta.analyse(STA_SCAN, "", "BenchAP-2.4GHz", dmesg_text=DMESG_HANDSHAKE)
        joined = " ".join(r["problems"]).lower()
        self.assertIn("credential", joined)
        self.assertTrue("psk" in joined or "passphrase" in joined, joined)

    def test_the_verdict_does_not_say_the_password_cannot_help(self):
        r = sta.analyse(STA_SCAN, "", "BenchAP-2.4GHz", dmesg_text=DMESG_HANDSHAKE)
        joined = " ".join(r["problems"]).lower()
        self.assertNotIn("cannot help", joined,
                         "this class is exactly where the password CAN be the cause")
        self.assertNotIn("not a credential problem", joined)

    def test_it_is_blocked(self):
        r = sta.analyse(STA_SCAN, "", "BenchAP-2.4GHz", dmesg_text=DMESG_HANDSHAKE)
        self.assertFalse(r["clean"])

    def test_the_ap_mode_is_named_as_the_other_cause(self):
        r = sta.analyse(STA_SCAN, "", "BenchAP-2.4GHz", dmesg_text=DMESG_HANDSHAKE)
        joined = " ".join(r["problems"]).upper()
        self.assertIn("WPA3", joined)
        self.assertIn("PMF", joined)

    def test_a_note_says_dmesg_is_the_only_source(self):
        r = sta.analyse(STA_SCAN, "", "BenchAP-2.4GHz", dmesg_text=DMESG_HANDSHAKE)
        joined = " ".join(r["notes"]).lower()
        self.assertIn("dmesg", joined)
        self.assertIn("logread", joined)

    def test_reason_2_without_an_ap_side_reject_is_a_handshake_timeout(self):
        r = sta.analyse(STA_SCAN, "", "BenchAP-2.4GHz", dmesg_text=DMESG_REASON2)
        self.assertEqual(r["class"], "HANDSHAKE_TIMEOUT")

    # --- negative controls -------------------------------------------------

    def test_without_any_association_line_it_stays_assoc_timeout(self):
        r = sta.analyse(STA_SCAN, "", "BenchAP-2.4GHz", dmesg_text=DMESG_NEVER_ASSOCIATED)
        self.assertEqual(r["class"], "ASSOC_TIMEOUT")

    def test_no_association_keeps_the_auth_frame_advice(self):
        # Negative control: with no completed association the verdict must still
        # say the AP is not answering this station, and must NOT blame a
        # credential — that advice belongs to HANDSHAKE_TIMEOUT alone.
        r = sta.analyse(STA_SCAN, "", "BenchAP-2.4GHz", dmesg_text=DMESG_NEVER_ASSOCIATED)
        joined = " ".join(r["problems"]).lower()
        self.assertIn("not answering", joined)
        self.assertNotIn("passphrase", joined)
        self.assertNotIn("4-way handshake", joined)

    def test_absent_dmesg_leaves_the_saturated_ap_verdict_alone(self):
        r = sta.analyse(SCAN, LOG_TIMEOUT, "StarGate")
        self.assertEqual(r["class"], "ASSOC_TIMEOUT")
        self.assertTrue(r["saturated"])

    def test_empty_dmesg_leaves_the_saturated_ap_verdict_alone(self):
        r = sta.analyse(SCAN, LOG_TIMEOUT, "StarGate", dmesg_text="")
        self.assertEqual(r["class"], "ASSOC_TIMEOUT")
        self.assertTrue(r["saturated"])

    def test_empty_dmesg_leaves_the_5ghz_verdict_alone(self):
        r = sta.analyse(SCAN, LOG_TIMEOUT, "FiveOnly", dmesg_text="")
        self.assertEqual(r["class"], "ASSOC_TIMEOUT")
        self.assertTrue(r["band_mismatch_only"])

    def test_empty_dmesg_leaves_a_working_link_alone(self):
        r = sta.analyse(SCAN, LOG_CONNECTED, "hermes-lan-phone", sta_freq=2437.0,
                        dmesg_text="")
        self.assertEqual(r["class"], "ASSOCIATED")
        self.assertTrue(r["clean"])

    def test_live_link_still_outranks_a_historical_handshake_failure(self):
        # dmesg is history like the log: an interface that IS connected wins.
        link = ("Connected to 0e:f2:86:b8:c6:c5 (on phy0-sta0)\n"
                "\tSSID: BenchAP-2.4GHz\n\tfreq: 2457.0\n")
        r = sta.analyse(STA_SCAN, "", "BenchAP-2.4GHz", link_text=link,
                        dmesg_text=DMESG_HANDSHAKE)
        self.assertEqual(r["class"], "ASSOCIATED")


class TestHandshakeCli(unittest.TestCase):
    def run_cli(self, argv, stdin=""):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            with mock.patch("sys.stdin", io.StringIO(stdin)):
                rc = sta.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def _files(self, d):
        import os
        sp, lp, dp = (os.path.join(d, "scan.txt"), os.path.join(d, "log.txt"),
                      os.path.join(d, "dmesg.txt"))
        Path(sp).write_text(STA_SCAN)
        Path(lp).write_text("")
        Path(dp).write_text(DMESG_HANDSHAKE)
        return sp, lp, dp

    def test_cli_reads_dmesg_and_reports_the_handshake_class(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            sp, lp, dp = self._files(d)
            rc, out, _ = self.run_cli(
                ["--ssid", "BenchAP-2.4GHz", "--scan", sp, "--log", lp, "--dmesg", dp]
            )
        self.assertEqual(rc, 1)
        self.assertIn("HANDSHAKE_TIMEOUT", out)
        self.assertIn("credential", out.lower())

    def test_cli_tolerates_an_empty_dmesg_file(self):
        # The role writes dmesg.txt even when the ring has wrapped and grep
        # matched nothing; that must not change the verdict.
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            sp, lp, dp = self._files(d)
            Path(dp).write_text("")
            Path(lp).write_text(LOG_TIMEOUT)
            rc, out, _ = self.run_cli(
                ["--ssid", "BenchAP-2.4GHz", "--scan", sp, "--log", lp, "--dmesg", dp]
            )
        self.assertEqual(rc, 1)
        self.assertIn("ASSOC_TIMEOUT", out)

    def test_cli_without_dmesg_is_unchanged(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            sp, lp, _dp = self._files(d)
            Path(lp).write_text(LOG_TIMEOUT)
            rc, out, _ = self.run_cli(["--ssid", "StarGate", "--scan", sp, "--log", lp])
        self.assertEqual(rc, 1)
        self.assertIn("ASSOC_TIMEOUT", out)

    def test_cli_tolerates_a_dmesg_path_that_does_not_exist(self):
        # A wrapped ring plus a failed ssh leaves no file at all; a missing
        # dmesg must degrade to "no kernel evidence", never to a traceback.
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            sp, lp, _dp = self._files(d)
            Path(lp).write_text(LOG_TIMEOUT)
            rc, out, _ = self.run_cli(
                ["--ssid", "StarGate", "--scan", sp, "--log", lp,
                 "--dmesg", os.path.join(d, "absent.txt")]
            )
        self.assertEqual(rc, 1)
        self.assertIn("ASSOC_TIMEOUT", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)