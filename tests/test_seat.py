"""Offline tests for `conwrt seat` — a scripted switch door; nothing dials out.

The transcripts are the bench switch's real probe shapes (2026-12-05) with
the identities neutralized: the parser is pinned to what OpenWrt actually
prints, and every verdict rule to the incident that earned it.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from conwrt import seat as S  # noqa: E402

UNIT_MAC = "00:11:22:33:44:55"
LAPTOP_MAC = "66:77:88:99:aa:bb"
T0 = 2408994.26

VLANS = """network.@device[0].ports='lan1' 'lan2' 'lan3' 'lan4' 'lan5' 'lan6' 'lan7' 'lan8'
network.v1.ports='lan1:u*'
network.v12.ports='lan1:t lan8:u*'
network.v12.device='switch'
network.v12.vlan='12'
network.v1002.ports='lan1:t lan8:t lan2:u*'
network.v1002.device='switch'
network.v1002.vlan='1002'
network.v1006.ports='lan1:t' 'lan6:u*' 'lan8:t'
network.v1006.device='switch'
network.v1006.vlan='1006'
network.v1007.ports='lan1:t' 'lan7:u*' 'lan8:t'
network.v1007.device='switch'
network.v1007.vlan='1007'
network.v1008.ports='lan1:t' 'lan2:t'
network.v1008.device='switch'
network.v1008.vlan='1008'
network.v998.ports='lan8:t' 'lan4:u*'
network.v998.device='switch'
network.v998.vlan='998'"""
SVI = """1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
228: switch.12    inet 10.12.0.2/24 brd 10.12.0.255 scope global switch.12\\       valid_lft forever preferred_lft forever
232: switch.1006    inet 10.106.0.1/24 brd 10.106.0.255 scope global switch.1006\\       valid_lft forever preferred_lft forever
233: switch.1007    inet 10.107.0.1/24 brd 10.107.0.255 scope global switch.1007\\       valid_lft forever preferred_lft forever
233: switch.1007    inet 10.107.0.250/24 brd 10.107.0.255 scope global secondary switch.1007\\       valid_lft forever preferred_lft forever"""
NEIGH = f"""10.106.0.10 dev switch.1006 lladdr {LAPTOP_MAC} used 0/0/0 probes 1 STALE
10.105.0.52 dev switch.1005  used 0/0/0 probes 6 FAILED
fe80::caea:f8ff:fec1:7e:c5 dev switch.1007 lladdr 02:00:00:00:00:01 router used 0/0/0 probes 0 STALE
fe80::80d:605e:bac7:d87f dev switch.1006 lladdr {LAPTOP_MAC} used 0/0/0 probes 4 STALE"""
LINKS = """[2408923.472232] rtl83xx-switch switch@1b000000 lan6: Link is Up - 1Gbps/Full - flow control rx/tx
[2408926.109564] rtl83xx-switch switch@1b000000 lan7: Link is Down
[2408926.124453] rtl83xx-switch switch@1b000000 lan7: Link is Up - 1Gbps/Full - flow control rx/tx
[2408926.827355] rtl83xx-switch switch@1b000000 lan7: Link is Down
[2408930.989581] rtl83xx-switch switch@1b000000 lan7: Link is Up - 1Gbps/Full - flow control rx/tx
[2408947.847923] rtl83xx-switch switch@1b000000 lan6: Link is Down
[2408947.854664] rtl83xx-switch switch@1b000000 lan6: Link is Up - 1Gbps/Full - flow control rx/tx
[2408948.429939] rtl83xx-switch switch@1b000000 lan6: Link is Down
[2408952.592158] rtl83xx-switch switch@1b000000 lan6: Link is Up - 1Gbps/Full - flow control rx/tx
[2408990.855201] rtl83xx-switch switch@1b000000 lan7: Link is Down
[2408990.861940] rtl83xx-switch switch@1b000000 lan7: Link is Up - 1Gbps/Full - flow control rx/tx
[2408991.307518] rtl83xx-switch switch@1b000000 lan7: Link is Down"""
POE_PORTS = {
    "lan1": ("Disabled", None), "lan2": ("Delivering power", 7.5),
    "lan3": ("Delivering power", 5.0999999046325684), "lan4": ("Delivering power", 4.6999998092651684),
    "lan5": ("Delivering power", 4.5), "lan6": ("Delivering power", 4.0999999046325684),
    "lan7": ("Delivering power", 3.7999999523162842), "lan8": ("Disabled", None),
}
ENABLE = {"lan1": "0", "lan2": "1", "lan3": "1", "lan4": "1", "lan5": "1", "lan6": "1", "lan7": "1", "lan8": "0"}


def poe_info(**status: Any) -> str:
    """`ubus call poe info` as the daemon prints it (tab-indented)."""
    ports = {p: ({"priority": 0, "mode": "PoE", "status": st} | ({"consumption": w} if w is not None else {}))
             for p, (st, w) in {**POE_PORTS, **status}.items()}
    return json.dumps({"firmware": "v17.1", "mcu": "ST Micro ST32F100 Microcontroller", "budget": 70,
                       "consumption": 27.399999618530273, "ports": ports}, indent="\t") + "\n"


def transcript(*, uptime: Any = T0, ports: dict[str, tuple[Any, Any, Any, Any, Any]] | None = None,
               poe: str | None = None, enable: dict[str, str] | None = None,
               links: str = LINKS, vlans: str = VLANS) -> str:
    """The probe's real shape. `ports`: name -> (carrier, speed, carrier_changes, rx, tx)."""
    ports = {"lan2": (1, 1000, 5349, 589758, 1459462), "lan6": (1, 1000, 791, 726589, 212600),
             "lan7": (0, -1, 1438, 1363369, 1348844), "lan8": (0, -1, 12, 589758, 1459462),
             **(ports or {})}
    en = {**ENABLE, **(enable or {})}
    out = [f"--- uptime\n{uptime}"]
    for name, (carrier, speed, cc, rx, tx) in ports.items():
        out.append(f"--- port {name}\ncarrier={carrier}\nspeed={speed}\nduplex={'unknown' if speed == -1 else 'full'}"
                   f"\ncarrier_changes={cc}\nrx_packets={rx}\ntx_packets={tx}\nrx_errors=0\ntx_errors=0")
    out.append(f"--- poe\n{poe if poe is not None else poe_info()}")
    out.append("--- poe-uci\npoe.@global[0]=global\npoe.@global[0].budget='70'\n" + "\n".join(
        f"poe.@port[{i}]=port\npoe.@port[{i}].name='{name}'\npoe.@port[{i}].id='{i + 1}'\npoe.@port[{i}].enable='{en[name]}'"
        for i, name in enumerate(POE_PORTS)))
    out.append(f"--- bridge-vlans\n{vlans}")
    out.append(f"--- svi\n{SVI}")
    out.append(f"--- neigh\n{NEIGH}")
    out.append(f"--- links\n{links}")
    out.append("--- end")
    return "\n".join(out) + "\n"


def two(**later: Any) -> tuple[S.Sample, S.Sample]:
    """Samples T0 and T0+30s: the second moves the counters by the given deltas."""
    a = S.parse_sample(transcript())
    rx = (later.pop("lan6_rx", 0), later.pop("lan7_rx", 0))
    cc = (later.pop("lan6_cc", 0), later.pop("lan7_cc", 0))
    b = S.parse_sample(transcript(
        uptime=T0 + 30,
        ports={"lan6": (1, 1000, 791 + cc[0], 726589 + rx[0], 212600),
               "lan7": (0, -1, 1438 + cc[1], 1363369 + rx[1], 1348844)}, **later))
    return a, b


class FakeDoor(S.Door):
    """Scripted replies in call order; records every script it was handed."""

    def __init__(self, *replies: Any):
        self.replies = list(replies)
        self.calls: list[tuple[str, tuple[str, ...]]] = []

    def run(self, script: str, *args: str, timeout: int = 30) -> S.DoorResult:
        self.calls.append((script, args))
        if not self.replies:
            raise AssertionError(f"unexpected door call: {script[:60]!r} {args}")
        r = self.replies.pop(0)
        return r if isinstance(r, S.DoorResult) else S.DoorResult(0, r, "")

    def scripts(self) -> list[str]:
        return [c[0] for c in self.calls]


class TestParse:
    def test_real_shaped_transcript(self) -> None:
        s = S.parse_sample(transcript())
        assert s.uptime == T0
        lan6 = s.ports["lan6"]
        assert (lan6.carrier, lan6.speed, lan6.duplex, lan6.carrier_changes, lan6.rx_packets) == (1, 1000, "full", 791, 726589)
        assert (s.ports["lan7"].carrier, s.ports["lan7"].speed) == (0, -1)
        assert s.poe is not None and s.poe["ports"]["lan6"]["status"] == "Delivering power"
        assert s.poe_text.startswith("{") and "ST Micro" in s.poe_text
        assert s.poe_uci["lan6"] == ("poe.@port[5]", True) and s.poe_uci["lan8"] == ("poe.@port[7]", False)
        assert s.vlans[1006] == [("lan1", "t"), ("lan6", "u*"), ("lan8", "t")]
        assert s.vlans[12] == [("lan1", "t"), ("lan8", "u*")]  # the space-separated string form
        assert not any(len(members) == 8 for members in s.vlans.values())  # the device's port list is not a VLAN
        assert s.svi["switch.1006"] == "10.106.0.1/24"
        assert s.svi["switch.1007"] == "10.107.0.1/24"  # the primary: a seat's gateway, never its secondary
        n = next(x for x in s.neigh if x.ip == "10.106.0.10")
        assert (n.dev, n.lladdr, n.state, n.router) == ("switch.1006", LAPTOP_MAC, "STALE", False)
        assert next(x for x in s.neigh if x.dev == "switch.1005").state == "FAILED"
        assert next(x for x in s.neigh if x.router).lladdr == "02:00:00:00:00:01"
        assert [(e.port, e.up, e.speed) for e in s.links][:3] == [("lan6", True, "1Gbps"), ("lan7", False, ""), ("lan7", True, "1Gbps")]

    def test_silent_daemon_is_not_an_empty_answer(self) -> None:
        s = S.parse_sample(transcript(poe="Command failed: Not found\n"))
        assert s.poe is None and "Not found" in s.poe_error

    def test_door_failure_is_an_error_not_a_sample(self) -> None:
        with pytest.raises(S.SeatError, match="Permission denied"):
            S.fetch(FakeDoor(S.DoorResult(255, "", "root@sw: Permission denied")), ["lan6"])


class TestJudge:
    def test_silent_cycling_seat_is_dark_only_after_a_long_window(self) -> None:
        v30 = S.judge("lan7", *two(lan7_cc=8), window=30)
        assert v30.state == "unprobed" and v30.boot_looping  # a short window proves nothing on a cycling link
        assert "--window 180" in v30.next_action and "cannot call it dark" in " ".join(v30.reasons)
        v = S.judge("lan7", *two(lan7_cc=8), window=180)
        assert v.state == "dark" and v.boot_looping
        assert (v.rx_delta, v.flaps, v.poe_status, v.watts) == (0, 8, "Delivering power", 3.7999999523162842)
        assert "not one frame arrived" in v.reasons[0] and "resets itself" in v.reasons[1]
        assert "boot-window capture" in v.next_action

    def test_a_stock_unit_silent_in_a_short_window_is_not_dark(self) -> None:
        # 2026-12-05 20:19Z, lan6: 4 link changes inside a 30 s window, rx +0 — and a working SSH door
        v = S.judge("lan6", *two(lan6_cc=4), window=30)
        assert v.state == "unprobed" and "--window 180" in v.next_action

    def test_alternating_resets_have_no_period(self) -> None:
        # lan7, same night: link drops alternating ~64 s / ~35 s — a median of that means nothing
        downs = ""
        for d in (200.0, 136.0, 71.0, 36.0):
            downs += f"[{2408994.26 - d:.6f}] rtl83xx-switch switch@1b000000 lan7: Link is Down\n"
            downs += f"[{2408994.26 - d + 9:.6f}] rtl83xx-switch switch@1b000000 lan7: Link is Up - 1Gbps/Full\n"
        a, b = two()
        a.links = S.parse_sample(transcript(links=downs)).links
        v = S.judge("lan7", a, b, window=30)
        assert (v.cycle_s, v.reset_gaps, v.downs_in_census) == (None, [64, 65, 35], 4)
        assert "irregular gaps (64s, 65s, 35s)" in " ".join(v.reasons)
        assert v.state == "unprobed"  # recent resets + a 30 s window
        assert S.judge("lan7", a, b, window=180).state == "dark"

    def test_one_reset_is_an_event_not_a_loop(self) -> None:
        downs = f"[{2408900.5:.6f}] rtl83xx-switch switch@1b000000 lan6: Link is Down"
        a, b = two(lan6_rx=5)
        a.links = S.parse_sample(transcript(links=downs)).links
        v = S.judge("lan6", a, b, window=30)
        assert v.state == "l2-alive" and not v.boot_looping

    def test_frames_without_a_signature_are_l2_alive(self) -> None:
        v = S.judge("lan6", *two(lan6_rx=17), window=30)
        assert v.state == "l2-alive" and v.rx_delta == 17 and not v.boot_looping
        assert "no boot signature yet" in v.reasons[0]
        assert (v.access_vlan, v.svi, v.speed, v.carrier) == (1006, "10.106.0.1/24", "1000Mb/s", True)

    def test_signature_makes_it_alive_and_names_the_next_move(self) -> None:
        listen = {"frames": 3, "next_action": "dhcp-adopt", "next_action_reason": "DHCP client live: one DHCP authority"}
        v = S.judge("lan6", *two(lan6_rx=3), window=30, listen=listen)
        assert v.state == "alive" and v.next_action.startswith("DHCP client live")

    def test_alive_but_resetting_says_to_stop_the_reboot_first(self) -> None:
        listen = {"frames": 3, "next_action": "alias-probe", "next_action_reason": "address claim"}
        v = S.judge("lan6", *two(lan6_rx=3, lan6_cc=4), window=30, listen=listen)
        assert v.state == "alive" and v.boot_looping
        assert "stop the reboot first" in v.next_action

    def test_vlan_chatter_is_not_the_seats_frames(self) -> None:
        # the capture saw frames on the VLAN; none entered through lan7
        v = S.judge("lan7", *two(), window=180, listen={"frames": 12, "next_action": "dhcp-adopt"})
        assert v.state == "dark"
        assert any("from elsewhere" in r for r in v.reasons)

    def test_loop_period_comes_from_the_kernel_log(self) -> None:
        downs = "\n".join(f"[{2408900.5 + 35 * i:.6f}] rtl83xx-switch switch@1b000000 lan6: Link is Down"
                          for i in range(5))
        a, b = two(lan6_rx=5, lan6_cc=4)
        a.links = S.parse_sample(transcript(links=downs)).links
        v = S.judge("lan6", a, b, window=30)
        assert (v.boot_looping, v.cycle_s, v.downs_in_census) == (True, 35, 5)
        assert "every ~35s" in " ".join(v.reasons)

    def test_a_double_bounce_is_one_reset_not_a_period(self) -> None:
        # lan7's log: Down, Up (+6 ms), Down — one reset, twice in the window
        v = S.judge("lan7", *two(lan7_cc=4), window=30)
        assert v.boot_looping and v.cycle_s is None

    def test_poe_off_is_off(self) -> None:
        v = S.judge("lan8", *two(), window=30)
        assert v.state == "off" and v.poe_enabled is False
        assert v.next_action == "conwrt seat --via <switch> --poe on lan8"

    def test_enabled_empty_seat_is_off_with_plug_in(self) -> None:
        empty = dict(enable={"lan1": "1"}, poe=poe_info(lan1=("Searching", None)),
                     ports={"lan1": (0, -1, 0, 0, 0)})
        v = S.judge("lan1", S.parse_sample(transcript(**empty)),
                    S.parse_sample(transcript(uptime=T0 + 30, **empty)), window=30)
        assert v.state == "off" and v.poe_enabled is True
        assert "empty seat" in v.reasons[0] and v.next_action == "plug something in, or check the cable"

    def test_delivering_without_a_phy_is_dark(self) -> None:
        a, b = two(lan7_cc=0)
        for s in (a, b):
            s.links = [e for e in s.links if not (e.port == "lan7" and e.up)]
        v = S.judge("lan7", a, b, window=30)
        assert v.state == "dark" and "PHY never came up" in v.reasons[0]

    def test_zero_frames_ever_is_stated(self) -> None:
        a, b = two()
        for sample in (a, b):
            sample.ports["lan9"] = S.PortCounters(carrier=1, speed=1000, carrier_changes=3, rx_packets=0, tx_packets=5)
        v = S.judge("lan9", a, b, window=30)
        assert v.state == "dark" and "none since the switch booted" in " ".join(v.reasons)

    def test_single_sample_makes_no_liveness_claim(self) -> None:
        v = S.judge("lan6", S.parse_sample(transcript()), None, window=0)
        assert v.state == "unprobed" and v.rx_delta is None
        assert "--window 180" in v.next_action

    def test_unknown_port(self) -> None:
        v = S.judge("lan42", S.parse_sample(transcript()), None)
        assert v.state == "unprobed" and v.reasons == ["no such port on this switch"]

    def test_pvid_conflict_is_flagged(self) -> None:
        a, b = two()
        for s in (a, b):
            s.vlans[999] = [("lan8", "t"), ("lan6", "u*")]
        v = S.judge("lan6", a, b, window=30)
        assert v.access_vlan is None
        assert v.warnings == ["PVID conflict: untagged/primary in VLANs 999, 1006 — netifd accepts both and the port"
                              " keeps only one (2026-11-05)"]


class TestCensus:
    def test_two_samples_one_window_apart(self) -> None:
        door = FakeDoor(transcript(), transcript(uptime=T0 + 30, poe=poe_info(lan6=("Delivering power", 4.3)),
                                                 ports={"lan6": (1, 1000, 795, 726606, 212600)}))
        sleeps: list[float] = []
        c = S.run_census(door, ["lan2", "lan6"], window=30, control="lan2", sleep=sleeps.append, switch="sw")
        assert sleeps == [30] and len(door.calls) == 2
        assert c.control == {"port": "lan2", "rx_delta": 0, "carrier": True, "state": "silent"}
        assert c.poe_daemon == {"state": "live", "detail": ""}
        assert [(s.port, s.state) for s in c.seats] == [("lan2", "dark"), ("lan6", "l2-alive")]

    def test_no_window_takes_one_sample_and_claims_nothing(self) -> None:
        door = FakeDoor(transcript())
        c = S.run_census(door, ["lan6"], window=0, sleep=lambda s: pytest.fail("must not wait"))
        assert len(door.calls) == 1 and c.seats[0].state == "unprobed"
        assert c.poe_daemon["state"] == "unknown"

    @pytest.mark.parametrize("window", [10, 30, 120, 180, 900])
    def test_an_unchanged_snapshot_is_never_a_wedge_verdict(self, window: int) -> None:
        # 2026-12-05: six idle PDs, byte-identical snapshot across 30 s AND 180 s, healthy daemon
        door = FakeDoor(transcript(), transcript(uptime=T0 + window, ports={"lan6": (1, 1000, 791, 726589, 212600)}))
        c = S.run_census(door, ["lan6"], window=window, sleep=lambda s: None)
        assert c.poe_daemon["state"] == "unknown" and "not a verdict" in c.poe_daemon["detail"]
        assert not any("restart" in w for w in c.warnings)  # never a nudge toward a PoE restart

    def test_a_changed_snapshot_proves_a_live_daemon(self) -> None:
        door = FakeDoor(transcript(), transcript(uptime=T0 + 30, poe=poe_info(lan6=("Delivering power", 4.3))))
        c = S.run_census(door, ["lan6"], window=30, sleep=lambda s: None)
        assert c.poe_daemon == {"state": "live", "detail": ""}

    def test_silent_control_withholds_trust_from_dark(self) -> None:
        door = FakeDoor(transcript(), transcript(uptime=T0 + 30))
        dark = S.run_census(door, ["lan6", "lan7"], window=30, control="lan6", sleep=lambda s: None)
        assert dark.seats[0].state == "dark" and dark.control is not None and dark.control["state"] == "silent"
        assert not dark.trusted()

    def test_ticking_control_vouches_for_dark(self) -> None:
        door = FakeDoor(transcript(), transcript(uptime=T0 + 180, poe=poe_info(lan7=("Delivering power", 3.8)),
                                                 ports={"lan2": (1, 1000, 5349, 589758 + 900, 1459462)}))
        c = S.run_census(door, ["lan2", "lan7"], window=180, control="lan2", sleep=lambda s: None)
        assert c.control is not None and c.control["state"] == "ok" and c.seats[1].state == "dark"
        assert c.trusted()
        assert c.warnings == []

    def test_dark_without_a_control_says_so(self) -> None:
        door = FakeDoor(transcript(), transcript(uptime=T0 + 180))
        c = S.run_census(door, ["lan7"], window=180, sleep=lambda s: None)
        assert not c.trusted() and any("rule 11" in w for w in c.warnings)

    def test_control_must_be_censused(self) -> None:
        with pytest.raises(S.SeatError, match="must be one of the censused ports"):
            S.run_census(FakeDoor(), ["lan6"], window=0, control="lan2")

    def test_capture_failure_does_not_sink_the_census(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from conwrt import bootlisten
        monkeypatch.setattr(bootlisten, "_capture_live",
                            lambda *a, **k: (_ for _ in ()).throw(bootlisten.CaptureError("libpcap.so.1: No such file")))
        door = FakeDoor(transcript(), transcript(uptime=T0 + 30))
        c = S.run_census(door, ["lan6"], window=30, listen_iface="eth0.1006", sleep=lambda s: None)
        assert c.listen is None and c.seats[0].state == "dark"
        assert any("capture on eth0.1006 failed: libpcap.so.1" in w for w in c.warnings)

    def test_capture_supplies_the_signature_alongside(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from conwrt import bootlisten
        line = ("18:45:09.389857 00:11:22:33:44:55 > ff:ff:ff:ff:ff:ff, ethertype IPv4 (0x0800), length 332:"
                " 0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP, Request from 00:11:22:33:44:55, length 290")
        monkeypatch.setattr(bootlisten, "_capture_live", lambda iface, secs, **k: [line])
        door = FakeDoor(transcript(), transcript(uptime=T0 + 30, ports={"lan6": (1, 1000, 791, 726592, 212600)}))
        c = S.run_census(door, ["lan6"], window=30, listen_iface="eth0.1006", sleep=lambda s: None)
        assert c.listen is not None and c.listen["source_macs"] == [UNIT_MAC]
        assert c.seats[0].state == "alive" and c.seats[0].next_action.startswith("DHCP client live")



class TestSetPoe:
    OFF = dict(enable={"lan6": "0"}, poe=poe_info(lan6=("Disabled", None)))

    def test_trunk_is_refused_without_a_write(self) -> None:
        door = FakeDoor()
        r = S.set_poe(door, S.parse_sample(transcript()), "lan8", True)
        assert (r.outcome, door.calls) == ("refused", [])
        assert "sits in 5 VLANs" in r.detail and "trunk, not a seat" in r.detail

    def test_unverified_names_the_wedge_class(self) -> None:
        # the runtime did not follow a committed change: that, not a quiet snapshot, is the wedge evidence
        door = FakeDoor("readback=0\n", "COMMITTED\nreload_rc=0\n",
                        transcript(poe=poe_info(lan6=("Delivering power", 4.1))), "",
                        transcript(poe=poe_info(lan6=("Delivering power", 4.1))))
        r = S.set_poe(door, S.parse_sample(transcript()), "lan6", False, timeout=0, sleep=lambda s: None)
        assert r.outcome == "unverified" and r.config_changed
        assert "2026-09-25 wedge class" in r.detail and "owner decision" in r.detail

    def test_silent_daemon_is_refused(self) -> None:
        r = S.set_poe(FakeDoor(), S.parse_sample(transcript(poe="Command failed: Not found\n")), "lan6", True)
        assert r.outcome == "refused" and "silent" in r.detail

    def test_port_without_a_poe_entry_is_refused(self) -> None:
        r = S.set_poe(FakeDoor(), S.parse_sample(transcript()), "lan9", True)
        assert r.outcome == "refused" and "no poe config entry" in r.detail

    def test_already(self) -> None:
        door = FakeDoor()
        r = S.set_poe(door, S.parse_sample(transcript()), "lan6", True)
        assert (r.outcome, r.delivered, door.calls) == ("already", True, [])

    def test_on_reads_back_before_it_commits_then_waits_for_the_daemon(self) -> None:
        a = S.parse_sample(transcript(**self.OFF))
        door = FakeDoor("readback=1\n", "COMMITTED\nreload_rc=0\n", transcript(poe=poe_info(lan6=("Searching", None))),
                        transcript(poe=poe_info(lan6=("Delivering power", 4.1))))
        r = S.set_poe(door, a, "lan6", True, sleep=lambda s: None)
        assert (r.outcome, r.delivered, r.config_changed, r.status) == ("applied", True, True, "Delivering power")
        first, second = door.scripts()[:2]
        assert first.index("uci set poe.@port[5].enable=1") < first.index("uci get poe.@port[5].enable")
        assert "uci commit" not in first and "uci commit poe" in second and "ubus call poe reload" in second
        assert "the daemon followed: Delivering power 4.1 W" == r.detail

    def test_lying_readback_never_commits(self) -> None:
        a = S.parse_sample(transcript(**self.OFF))
        door = FakeDoor("readback=0\n", "")
        r = S.set_poe(door, a, "lan6", True)
        assert (r.outcome, r.config_changed) == ("failed", False)
        assert "nothing committed" in r.detail
        assert not any("uci commit" in s for s in door.scripts())
        assert "uci revert poe.@port[5]" in door.scripts()[1]

    def test_reload_guard_for_a_port_that_is_off_at_runtime(self) -> None:
        a = S.parse_sample(transcript(enable={"lan6": "0"},
                                      poe=poe_info(lan6=("Disabled", None), lan3=("Disabled", None))))
        door = FakeDoor("readback=1\n", "")
        r = S.set_poe(door, a, "lan6", True)
        assert (r.outcome, r.config_changed) == ("refused", False)
        assert "lan3" in r.detail and "--force-reload" in r.detail
        assert "uci revert poe" in door.scripts()[1]
        # with the owner's say-so the same state proceeds
        door = FakeDoor("readback=1\n", "COMMITTED\nreload_rc=0\n", transcript(poe=poe_info(lan6=("Searching", None))))
        r = S.set_poe(door, a, "lan6", True, force_reload=True, timeout=0, sleep=lambda s: None)
        assert (r.outcome, r.config_changed) == ("applied", True)

    def test_reload_that_is_not_acknowledged_is_a_failure_after_the_commit(self) -> None:
        a = S.parse_sample(transcript(**self.OFF))
        door = FakeDoor("readback=1\n", "COMMITTED\nreload_rc=1\n")
        r = S.set_poe(door, a, "lan6", True)
        assert (r.outcome, r.config_changed) == ("failed", True)
        assert "did not acknowledge" in r.detail

    def test_empty_seat_is_applied_but_not_delivered(self) -> None:
        a = S.parse_sample(transcript(**self.OFF))
        door = FakeDoor("readback=1\n", "COMMITTED\nreload_rc=0\n", transcript(poe=poe_info(lan6=("Searching", None))))
        r = S.set_poe(door, a, "lan6", True, timeout=0, sleep=lambda s: None)
        assert (r.outcome, r.delivered, r.status) == ("applied", False, "Searching")
        assert "nothing is drawing power yet" in r.detail

    def test_stale_runtime_gets_one_runtime_only_nudge(self) -> None:
        # config already says on; the daemon says Disabled (the 2026-12-05 lan6 state)
        a = S.parse_sample(transcript(poe=poe_info(lan6=("Disabled", None))))
        door = FakeDoor("", transcript(poe=poe_info(lan6=("Delivering power", 4.1))))
        r = S.set_poe(door, a, "lan6", True, sleep=lambda s: None)
        assert (r.outcome, r.config_changed) == ("applied", False)
        scripts = door.scripts()
        assert not any("uci " in s for s in scripts)
        payload = json.loads(scripts[0].split("ubus call poe manage ", 1)[1].strip("'"))
        assert payload == {"port": "lan6", "enable": True, "action": True}

    def test_off_reads_the_runtime_back_to_disabled(self) -> None:
        a = S.parse_sample(transcript())
        door = FakeDoor("readback=0\n", "COMMITTED\nreload_rc=0\n", transcript(poe=poe_info(lan6=("Disabled", None))))
        r = S.set_poe(door, a, "lan6", False, sleep=lambda s: None)
        assert (r.outcome, r.delivered) == ("applied", False)
        assert "uci set poe.@port[5].enable=0" in door.scripts()[0]

    def test_unverified_when_the_runtime_never_follows(self) -> None:
        a = S.parse_sample(transcript(poe=poe_info(lan6=("Disabled", None))))
        door = FakeDoor("", transcript(poe=poe_info(lan6=("Disabled", None))))
        r = S.set_poe(door, a, "lan6", True, sleep=lambda s: None, timeout=0)
        assert r.outcome == "unverified" and "still says Disabled after manage" in r.detail


class TestCli:
    @pytest.fixture(autouse=True)
    def no_waiting(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(S.time, "sleep", lambda s: None)

    def test_render_names_the_facts(self, capsys: pytest.CaptureFixture[str]) -> None:
        door = FakeDoor(transcript(), transcript(uptime=T0 + 180, poe=poe_info(lan6=("Delivering power", 4.3)),
                                                 ports={"lan2": (1, 1000, 5349, 589758 + 900, 1459462),
                                                        "lan6": (1, 1000, 795, 726606, 212600)}))
        rc = S.main(["--via", "sw", "--window", "180", "--control-port", "lan2", "lan6", "lan7"], door=door)
        text = capsys.readouterr().out
        assert rc == 0  # lan7 is dark, and the control ticked
        assert "seat lan6: l2-alive" in text and "seat lan7: dark, 2 resets in 300s (gaps 65s)" in text
        assert "enabled in config, Delivering power 4.3 W" in text
        assert "rx +17 tx +0 in 180s, 4 link change(s)" in text
        assert "untagged in VLAN 1006 (10.106.0.1/24)" in text
        assert "control lan2: ok (rx +900)" in text
        assert "PoE daemon: live" in text and "warning" not in text

    def test_short_window_render_admits_it_proved_nothing(self, capsys: pytest.CaptureFixture[str]) -> None:
        # the 2026-12-05 20:19Z live run, as it SHOULD have read: cycling, silent, healthy daemon
        door = FakeDoor(transcript(), transcript(uptime=T0 + 30, ports={"lan6": (0, 1000, 795, 726589, 212600)}))
        rc = S.main(["--via", "sw", "--json", "lan6"], door=door)
        d = json.loads(capsys.readouterr().out)
        assert rc == 1 and d["seats"][0]["state"] == "unprobed"
        assert d["poe_daemon"]["state"] == "unknown" and "not a verdict" in d["poe_daemon"]["detail"]
        assert not any("restart" in w or "rule 11" in w for w in d["warnings"])

    def test_json_is_the_whole_census(self, capsys: pytest.CaptureFixture[str]) -> None:
        door = FakeDoor(transcript(), transcript(uptime=T0 + 180))
        rc = S.main(["--via", "sw", "--window", "180", "--json", "lan7"], door=door)
        assert rc == 1  # dark without a control is not a trusted negative
        d = json.loads(capsys.readouterr().out)
        assert d["switch"] == "sw" and d["window"] == 180 and d["control"] is None
        assert d["seats"][0]["port"] == "lan7" and d["seats"][0]["state"] == "dark"
        assert any("rule 11" in w for w in d["warnings"]) and not any("frozen" in w for w in d["warnings"])

    def test_exit_codes(self, capsys: pytest.CaptureFixture[str]) -> None:
        door = FakeDoor(transcript(), transcript(), transcript())
        assert S.main(["--via", "sw", "--window", "0", "lan6"], door=door) == 1  # unprobed
        assert S.main(["--via", "sw", "--window", "0", "lan8"], door=door) == 0  # off is a verdict
        assert S.main(["--via", "sw", "--window", "0", "lan42"], door=door) == 1

    def test_poe_takes_one_port(self, capsys: pytest.CaptureFixture[str]) -> None:
        door = FakeDoor()
        assert S.main(["--via", "sw", "--poe", "on", "lan6", "lan7"], door=door) == 2
        assert "exactly one port" in capsys.readouterr().err and door.calls == []

    def test_port_names_are_validated_before_any_dial(self, capsys: pytest.CaptureFixture[str]) -> None:
        door = FakeDoor()
        assert S.main(["--via", "sw", "lan6;reboot"], door=door) == 2
        assert "not a port name" in capsys.readouterr().err and door.calls == []

    def test_door_failure_is_2(self, capsys: pytest.CaptureFixture[str]) -> None:
        door = FakeDoor(S.DoorResult(255, "", "root@sw: Permission denied"))
        assert S.main(["--via", "sw", "--window", "0", "lan6"], door=door) == 2
        assert "Permission denied" in capsys.readouterr().err

    def test_poe_result_and_exit_code(self, capsys: pytest.CaptureFixture[str]) -> None:
        off = dict(enable={"lan6": "0"}, poe=poe_info(lan6=("Disabled", None)))
        live = dict(off, poe=poe_info(lan6=("Disabled", None), lan7=("Delivering power", 3.8)))
        door = FakeDoor(transcript(**off), transcript(uptime=T0 + 30, **live), "readback=1\n", "COMMITTED\nreload_rc=0\n",
                        transcript(poe=poe_info(lan6=("Searching", None))))
        rc = S.main(["--via", "sw", "--poe", "on", "--timeout", "0", "lan6"], door=door)
        out = capsys.readouterr().out
        assert rc == 0 and "poe on lan6: applied — enabled, nothing is drawing power yet (status: Searching)" in out

    def test_cli_dispatch_end_to_end(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-c",
             "import sys; sys.path.insert(0, 'scripts');"
             "sys.argv=['conwrt','seat','--help'];"
             "from conwrt import main; raise SystemExit(main())"],
            capture_output=True, text=True, cwd=REPO,
            env={"PYTHONPATH": "scripts", "PATH": "/usr/bin:/bin", "TMPDIR": "/tmp"},
        )
        assert proc.returncode == 0, proc.stderr
        assert "census of a bench switch port" in proc.stdout and "--poe {on,off}" in proc.stdout
