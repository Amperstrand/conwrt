#!/usr/bin/env python3
"""Tests for tools/nadanada/route-ownership-check.py.

The live case these encode is conwrt#1082, captured verbatim from the unit:

    network.cellgw  proto dhcp  device wwand0  defaultroute 1
    network.wwan0   proto wwand device wwand0  defaultroute 0
    default via 192.168.225.1 dev wwand0  (owned by cellgw)

wwand reports CONNECTED and owns no route. Every test below is a shape that
has to be caught, or a near-miss that must stay silent.
"""
import importlib.util
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "roc", ROOT / "tools" / "nadanada" / "route-ownership-check.py"
)
roc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(roc)


def uci(**sections):
    return sections


DRIFTED = uci(
    cellgw={".type": "interface", "proto": "dhcp", "device": "wwand0",
            "metric": "30", "defaultroute": "1"},
    wwan0={".type": "interface", "proto": "wwand", "device": "wwand0",
           "modem": "wwmodem_auto", "metric": "30", "defaultroute": "0"},
)
CLEAN = uci(
    wwan0={".type": "interface", "proto": "wwand", "device": "wwand0",
           "metric": "30", "defaultroute": "1"},
)
ROUTE_CELLGW = (
    "default via 192.168.225.1 dev wwand0 proto static "
    "src 192.168.225.39 metric 30\n"
)


def test_drifted_unit_is_blocked():
    v = roc.check(DRIFTED, ROUTE_CELLGW, "wwan0", "wwand0")
    assert v["clean"] is False
    assert v["managers"] == ["cellgw", "wwan0"]


def test_drifted_names_both_problems():
    v = roc.check(DRIFTED, ROUTE_CELLGW, "wwan0", "wwand0")
    txt = " ".join(v["problems"])
    assert "2 managers" in txt
    assert "defaultroute is 0" in txt


def test_clean_single_manager_passes():
    v = roc.check(CLEAN, ROUTE_CELLGW, "wwan0", "wwand0")
    assert v["config_clean"] is True, v["problems"]


def test_device_section_is_not_a_competing_manager():
    # A `config device` with the same name is config, not a manager. Counting it
    # would make every correctly-configured unit look blocked.
    u = uci(
        wwand0={".type": "device", "name": "wwand0"},
        wwan0={".type": "interface", "proto": "wwand", "device": "wwand0",
               "defaultroute": "1"},
    )
    v = roc.check(u, ROUTE_CELLGW, "wwan0", "wwand0")
    assert v["managers"] == ["wwan0"]
    assert v["config_clean"] is True, v["problems"]


def test_no_route_on_device_is_blocked():
    only_wifi = "default via 10.2.0.1 dev phy0-sta0 proto static metric 20\n"
    v = roc.check(CLEAN, only_wifi, "wwan0", "wwand0")
    assert v["clean"] is False
    assert any("no IPv4 default route" in p for p in v["problems"])


def test_a_route_on_another_device_does_not_count():
    # The unit also carries a wifi STA default at metric 20. That must not
    # satisfy the cellular check.
    both = ("default via 10.2.0.1 dev phy0-sta0 proto static metric 20\n"
            + ROUTE_CELLGW)
    v = roc.check(CLEAN, both, "wwan0", "wwand0")
    assert len(v["default_routes_on_device"]) == 1
    assert v["config_clean"] is True


def test_intended_iface_missing_is_blocked():
    # An --intended typo must not read as clean.
    v = roc.check(CLEAN, ROUTE_CELLGW, "wan8", "wwand0")
    assert v["clean"] is False
    assert any("not a configured interface" in p for p in v["problems"])


def test_defaultroute_one_as_int_is_clean():
    u = uci(wwan0={".type": "interface", "proto": "wwand",
                   "device": "wwand0", "defaultroute": 1})
    v = roc.check(u, ROUTE_CELLGW, "wwan0", "wwand0")
    assert v["config_clean"] is True, v["problems"]


def test_route_parse_handles_metric_absent():
    v = roc.check(CLEAN, "default via 1.2.3.4 dev wwand0\n", "wwan0", "wwand0")
    assert v["default_routes_on_device"][0]["metric"] is None
    assert v["config_clean"] is True


if __name__ == "__main__":
    import pytest

    sys.exit(pytest.main([__file__, "-v"]))


def test_configuration_and_kernel_route_do_not_prove_runtime_owner():
    v = roc.check(CLEAN, ROUTE_CELLGW, "wwan0", "wwand0")
    assert v["clean"] is False
    assert any("runtime" in problem for problem in v["problems"])

def test_wrong_proto_cannot_pass_configuration_gate():
    n = {"wwan0": {**CLEAN["wwan0"], "proto": "dhcp"}}
    assert roc.check(n, ROUTE_CELLGW, "wwan0", "wwand0")["clean"] is False
