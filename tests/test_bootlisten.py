"""Offline tests for the bootlisten classifier (#323 item 2).

Pure text-in → verdict-out: every verdict path is pinned with
real-shaped `tcpdump -ne` lines; no hardware needed.
"""
import json
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from conwrt.bootlisten import BootVerdict, classify, parse_line

KERNEL_LINE = (
    "14:52:01.012345 b4:2d:56:25:47:a2 > 33:33:00:00:00:01, ethertype IPv6"
    " (0x86dd), length 90: fe80::b62d:56ff:fe25:47a2 > ff02::1: ICMP6,"
    " multicast listener report v2, 1 record(s)"
)
RS_LINE = (
    "14:52:01.223001 b4:2d:56:25:47:a2 > 33:33:00:00:00:02, ethertype IPv6"
    " (0x86dd), length 86: fe80::b62d:56ff:fe25:47a2 > ff02::2: ICMP6,"
    " router solicitation"
)
DAD_LINE = (
    "14:52:01.410112 b4:2d:56:25:47:a2 > 33:33:ff:25:47:a2, ethertype IPv6"
    " (0x86dd), length 78: :: > ff02::1:ff25:47a2: ICMP6, neighbor"
    " solicitation, who has fe80::b62d:56ff:fe25:47a2, length 24"
)
ARP_LEAK = (
    "14:53:00.000001 00:11:22:33:44:55 > ff:ff:ff:ff:ff:ff, ARP, length 42:"
    " Request who-has 192.0.2.1 tell 192.0.2.77, length 28"
)
DHCP_LINE = (
    "14:53:02.515001 aa:bb:cc:dd:ee:01 > ff:ff:ff:ff:ff:ff, ethertype IPv4"
    " (0x0800), length 305: 0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP,"
    " Request from aa:bb:cc:dd:ee:01, length 271"
)
BEACON_LINE = (
    "14:54:00.000001 aa:bb:cc:dd:ee:ff > ff:ff:ff:ff:ff:ff, ethertype IPv4"
    " (0x0800), length 81: 10.0.0.5.4919 > 255.255.255.255.4919: UDP,"
    " length 39"
)
# real shapes from a stock unit on a bench seat (2026-12-05), identities
# neutralized: RFC 5227 probe / announce of a vendor fallback address
ARP_PROBE = (
    "18:46:03.068973 00:11:22:33:44:55 > ff:ff:ff:ff:ff:ff, ethertype ARP"
    " (0x0806), length 60: Request who-has 192.168.1.20 (ff:ff:ff:ff:ff:ff)"
    " tell 0.0.0.0, length 46"
)
ARP_ANNOUNCE = (
    "18:46:05.107508 00:11:22:33:44:55 > ff:ff:ff:ff:ff:ff, ethertype ARP"
    " (0x0806), length 60: Request who-has 192.168.1.20 (ff:ff:ff:ff:ff:ff)"
    " tell 192.168.1.20, length 46"
)
# `tcpdump -ne -v`: the decode lives on indented lines under the header
DHCP_VERBOSE = [
    "18:49:54.026857 00:11:22:33:44:55 > ff:ff:ff:ff:ff:ff, ethertype IPv4"
    " (0x0800), length 332: (tos 0x0, ttl 64, id 0, offset 0, flags [none],"
    " proto UDP (17), length 318)",
    "    0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP, Request from"
    " 00:11:22:33:44:55, length 290, xid 0xe648104b, Flags [none]",
    "\t  Client-Ethernet-Address 00:11:22:33:44:55",
    "\t  Vendor-rfc1048 Extensions",
    "\t    Magic Cookie 0x63825363",
    "\t    DHCP-Message (53), length 1: Discover",
    '\t    Hostname (12), length 12: "site-ap-3081"',
]


class TestParseLine:
    def test_tcpdump_noise_is_skipped(self):
        assert parse_line("tcpdump: listening on eth0, link-type EN10MB") is None
        assert parse_line("") is None

    def test_mld(self):
        o = parse_line(KERNEL_LINE)
        assert o is not None and o.kind == "mld"
        assert o.src_mac == "b4:2d:56:25:47:a2"

    def test_dad_ns_vs_generic_ns(self):
        assert parse_line(DAD_LINE).kind == "dad_ns"  # ff02::1-targeted

    def test_excluded_mac_is_ignored(self):
        assert parse_line(KERNEL_LINE, exclude_macs=("B4:2D:56:25:47:A2",)) is None

    def test_beacon_port_match(self):
        assert parse_line(BEACON_LINE).kind == "udp_beacon"
        assert parse_line(BEACON_LINE, beacon_ports=(9999,)).kind == "other"


class TestVerdicts:
    def test_kernel_up_points_at_v6door(self):
        v = classify([KERNEL_LINE, RS_LINE, DAD_LINE])
        assert v.kernel_up
        assert set(v.kernel_evidence) == {"mld", "rs", "dad_ns"}
        assert v.next_action == "v6door"
        assert "conwrt v6door --mac b4:2d:56:25:47:a2" in v.next_action_reason

    def test_arp_leak_names_the_static_ip(self):
        v = classify([ARP_LEAK])
        assert not v.kernel_up
        assert v.next_action == "alias-probe"
        assert "192.0.2.77" in v.arp_leak_candidates[0]
        assert "192.0.2.77/24" in v.next_action_reason

    def test_kernel_up_outranks_arp_leak(self):
        # ladder order: v6 door is cheaper than v4 archaeology
        v = classify([ARP_LEAK, KERNEL_LINE])
        assert v.next_action == "v6door"

    def test_dhcp_client_verdict(self):
        v = classify([DHCP_LINE])
        assert v.dhcp_client and v.next_action == "dhcp-adopt"
        assert "ONE DHCP authority" in v.next_action_reason

    def test_vendor_beacon_verdict(self):
        v = classify([BEACON_LINE])
        assert 4919 in v.vendor_fallback_ports
        assert v.next_action == "vendor-fallback"
        assert "detection.vendor_subnets" in v.next_action_reason

    def test_silence_goes_phy_first(self):
        v = classify([])
        assert v.next_action == "no-frames"
        assert "carrier" in v.next_action_reason

    def test_frames_without_signature_capture_longer(self):
        v = classify(["14:00:00.000001 01:80:c2:00:00:00 > 01:80:c2:00:00:00, STP, length 60"])
        assert v.frames == 1 and v.next_action == "capture-longer"

    def test_json_roundtrip(self):
        v = classify([KERNEL_LINE])
        d = json.loads(v.to_json())
        assert d["kernel_up"] is True and d["next_action"] == "v6door"

    def test_arp_announce_is_an_address_claim(self):
        # target == teller: RFC 5227 announce of a vendor fallback IP
        v = classify([ARP_PROBE, ARP_ANNOUNCE])
        assert v.announced_ips == ["192.168.1.20"]
        assert v.arp_leak_candidates == []
        assert v.next_action == "alias-probe"
        assert "address claim" in v.next_action_reason
        assert "192.168.1.20" in v.next_action_reason
        assert not v.kernel_up and not v.dhcp_client

    def test_arp_probe_alone_names_nothing(self):
        # "tell 0.0.0.0" is the probe half of the claim: no address yet
        v = classify([ARP_PROBE])
        assert v.announced_ips == [] and v.arp_leak_candidates == []
        assert v.next_action == "capture-longer"

    def test_leak_teller_keeps_its_comma_out(self):
        v = classify([ARP_LEAK])
        assert v.arp_leak_candidates == ["192.0.2.77 (gateway 192.0.2.1)"]

    def test_verbose_dhcp_is_one_frame_carrying_the_hostname(self):
        # seven lines, ONE packet: the option-12 line has no MAC of its own
        v = classify(DHCP_VERBOSE)
        assert v.frames == 1 and v.dhcp_client
        assert v.dhcp_hostnames == ["site-ap-3081"]
        assert v.source_macs == ["00:11:22:33:44:55"]

    def test_claim_names_the_dhcp_hostname(self):
        v = classify([*DHCP_VERBOSE, ARP_ANNOUNCE])
        assert v.next_action == "alias-probe"
        assert "DHCP hostname site-ap-3081" in v.next_action_reason

    def test_render_shows_claim_and_hostname(self):
        from conwrt.bootlisten import _render
        text = _render(classify([*DHCP_VERBOSE, ARP_ANNOUNCE]))
        assert "announced addresses: 192.168.1.20" in text
        assert "DHCP hostnames: site-ap-3081" in text

    def test_kernel_up_outranks_a_claim(self):
        v = classify([ARP_ANNOUNCE, KERNEL_LINE])
        assert v.next_action == "v6door" and v.announced_ips == ["192.168.1.20"]

    def test_leading_continuation_line_still_counts(self):
        # a transcript cut mid-packet has no header to join to
        assert classify(["\t    Magic Cookie 0x63825363"]).frames == 1


FAKE_TCPDUMP = '''#!{python}
import os, signal, sys, time
with open(os.environ["FAKE_ARGV"], "w") as fh:
    fh.write("\\n".join(sys.argv[1:]))
mode = os.environ["FAKE_MODE"]
if mode == "nolib":
    sys.stderr.write("Error loading shared library libpcap.so.1: No such file"
                     " or directory (needed by tcpdump)\\n")
    sys.exit(127)
sys.stderr.write("tcpdump: listening on eth0, link-type EN10MB (Ethernet),"
                 " snapshot length 262144 bytes\\n")
sys.stderr.flush()
if mode == "quiet":
    signal.signal(signal.SIGINT, lambda *_: sys.exit(0))
    time.sleep(60)
elif mode == "stubborn":
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    time.sleep(60)
elif mode == "died":
    print("{dhcp}")
    sys.exit(1)
else:
    print("{dhcp}")
    print("{arp}")
'''


class TestCaptureLive:
    """`conwrt listen --iface` must END, and a capture that never started
    must not read as a silent segment (2026-12-05: two seats on the bench
    switch — the old -G/-W form never stopped on a quiet segment, and the
    switch's own tcpdump was missing libpcap)."""

    @pytest.fixture
    def fake(self, tmp_path, monkeypatch):
        def install(mode: str):
            argv = tmp_path / "argv"
            script = tmp_path / "tcpdump"
            script.write_text(FAKE_TCPDUMP.format(
                python=sys.executable, dhcp=DHCP_LINE, arp=ARP_LEAK))
            script.chmod(0o755)
            monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
            monkeypatch.setenv("FAKE_MODE", mode)
            monkeypatch.setenv("FAKE_ARGV", str(argv))
            return argv
        return install

    def test_quiet_segment_ends_at_the_window(self, fake):
        from conwrt.bootlisten import _capture_live
        fake("quiet")
        t0 = time.monotonic()
        assert _capture_live("eth0", 1) == []
        assert time.monotonic() - t0 < 10

    def test_capture_that_never_listened_is_an_error(self, fake):
        # the bench switch's own tcpdump: rc 127, no "listening on"
        from conwrt.bootlisten import CaptureError, _capture_live
        fake("nolib")
        with pytest.raises(CaptureError, match="libpcap.so.1"):
            _capture_live("eth0", 1)

    def test_capture_that_died_unprompted_is_an_error(self, fake):
        from conwrt.bootlisten import CaptureError, _capture_live
        fake("died")
        with pytest.raises(CaptureError, match="exited 1"):
            _capture_live("eth0", 1)

    def test_packet_cap_ending_early_returns_lines(self, fake):
        from conwrt.bootlisten import _capture_live
        fake("counted")
        lines = _capture_live("eth0", 30)
        assert lines == [DHCP_LINE, ARP_LEAK]

    def test_stubborn_capture_is_killed_not_hung_on(self, fake, monkeypatch):
        from conwrt import bootlisten
        monkeypatch.setattr(bootlisten, "CAPTURE_DRAIN_S", 1)
        fake("stubborn")
        t0 = time.monotonic()
        assert bootlisten._capture_live("eth0", 1) == []
        assert time.monotonic() - t0 < 10

    def test_command_line_has_no_never_ending_form(self, fake):
        from conwrt.bootlisten import _capture_live
        argv = fake("counted")
        _capture_live("eth0", 30)
        args = argv.read_text().splitlines()
        assert "-ne" in args and "-l" in args   # -ne stays the classifier's input format
        assert "-G" not in args and "-W" not in args

    def test_cmd_listen_reports_a_failed_capture_as_2(self, fake, capsys):
        from conwrt import bootlisten
        fake("nolib")
        rc = bootlisten.main(["--iface", "eth0", "--seconds", "1", "--json"])
        assert rc == 2
        err = capsys.readouterr().err
        assert "capture failed" in err and "libpcap.so.1" in err
        assert capsys.readouterr().out == ""

    def test_cmd_listen_gives_a_verdict_on_a_quiet_segment(self, fake, capsys):
        from conwrt import bootlisten
        fake("quiet")
        rc = bootlisten.main(["--iface", "eth0", "--seconds", "1", "--json"])
        assert rc == 0
        d = json.loads(capsys.readouterr().out)
        assert d["frames"] == 0 and d["next_action"] == "no-frames"


class TestModelHints:
    def test_ap3915i_detection_block_present_and_evidence_only(self):
        repo = Path(__file__).resolve().parents[1]
        m = json.loads((repo / "models" / "extreme-networks-ws-ap3915i.json").read_text())
        d = m.get("detection", {})
        assert d.get("vendor_subnets") == ["192.168.1.0/24"]
        # no fabricated telemetry: watts/beacon_ports stay absent until measured
        assert "watts" not in d and "beacon_ports" not in d
