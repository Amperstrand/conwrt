#!/usr/bin/env python3
"""Tests for tools/nadanada/plan-nr7101-route-owner.py.

The input is the real drift read off the bench unit on 2026-12-10:

    cellgw    dev=wwand0  proto=dhcp   defaultroute=1   <- stale hand-made
    cellular  dev=usb0    proto=dhcp   defaultroute=1   <- usb0 does not exist
    wwan0     dev=wwand0  proto=wwand  defaultroute=0   <- the real manager

Each test pins a decision that has a wrong-but-plausible alternative.
"""
import importlib.util
import pathlib
import sys
import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "planroc", ROOT / "tools" / "nadanada" / "plan-nr7101-route-owner.py"
)
planroc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(planroc)


def uci(**sections):
    return sections


DRIFTED = uci(
    lan={".type": "interface", "device": "br-lan", "proto": "static"},
    wwan={".type": "interface", "device": "phy0-sta0", "proto": "dhcp",
          "metric": "20"},
    cellgw={".type": "interface", "proto": "dhcp", "device": "wwand0",
            "defaultroute": "1"},
    cellular={".type": "interface", "proto": "dhcp", "device": "usb0",
              "defaultroute": "1", "_device_exists": False},
    wwan0={".type": "interface", "proto": "wwand", "device": "wwand0",
           "defaultroute": "0", "modem": "wwmodem_auto"},
)
ZONE = ["wan", "wan6", "cellular", "wwan", "wwan0"]


def test_competing_manager_on_same_device_is_deleted():
    r = planroc.plan(DRIFTED, ZONE)
    assert "cellgw" in r["delete"]


def test_dead_device_interface_is_deleted():
    # usb0 no longer exists; a dhcp interface on it is dead config.
    r = planroc.plan(DRIFTED, ZONE)
    assert "cellular" in r["delete"]


def test_canonical_interface_is_never_deleted():
    r = planroc.plan(DRIFTED, ZONE)
    assert "wwan0" not in r["delete"]


def test_wifi_uplink_is_left_alone():
    # #1078's STA leg is independent; it must not be swept up by this fix.
    r = planroc.plan(DRIFTED, ZONE)
    assert "wwan" not in r["delete"]


def test_defaultroute_is_set_on_the_canonical_interface():
    r = planroc.plan(DRIFTED, ZONE)
    assert ("wwan0", "defaultroute", "1") in r["set"]


def test_zone_drops_only_deleted_names():
    # Read live from the unit: the zone is 'wan wan6 cellular wwan wwan0'.
    # `cellgw` installs a default route but is NOT in the zone at all — which
    # is its own smell, but it means only `cellular` needs removing here.
    r = planroc.plan(DRIFTED, ZONE)
    assert r["zone_remove"] == ["cellular"]


def test_a_clean_unit_needs_no_change():
    clean = uci(
        wwan={".type": "interface", "device": "phy0-sta0", "proto": "dhcp"},
        wwan0={".type": "interface", "proto": "wwand", "device": "wwand0",
               "defaultroute": "1"},
    )
    r = planroc.plan(clean, ["wan", "wan0", "wwan0"])
    assert r["clean"] is True
    assert r["delete"] == []
    assert r["set"] == []


def test_deletes_are_emitted_before_the_default_route_set():
    # Order matters: the competing DHCP client must be gone before the
    # canonical interface installs a default, or both write one and the winner
    # is whichever netifd processes last.
    r = planroc.plan(DRIFTED, ZONE)
    r["_zone_all"] = ZONE
    cmds = planroc.render_commands(r, "@zone[4]")
    first_del = next(i for i, c in enumerate(cmds) if c.startswith("uci delete"))
    first_set = next(i for i, c in enumerate(cmds)
                     if c.startswith("uci set network.wwan0.defaultroute"))
    assert first_del < first_set


def test_zone_removal_emits_one_del_list_per_name():
    # The first version joined them into "uci del_list ...='a' ; uci del_list
    # ...='b'" as a SINGLE command line, which uci cannot parse.
    r = planroc.plan(DRIFTED, ZONE)
    r["zone_remove"] = ["cellular", "cellgw"]
    r["_zone_all"] = ZONE
    cmds = planroc.render_commands(r, "@zone[4]")
    dels = [c for c in cmds if c.startswith("uci del_list")]
    assert len(dels) == 2
    assert all(c.count("uci") == 1 for c in dels)


def test_no_add_list_rebuild():
    # Re-adding every kept name is churn and can reorder the list.
    r = planroc.plan(DRIFTED, ZONE)
    r["_zone_all"] = ZONE
    cmds = planroc.render_commands(r, "@zone[4]")
    assert not any(c.startswith("uci add_list") for c in cmds)


def test_commands_are_committed():
    r = planroc.plan(DRIFTED, ZONE)
    r["_zone_all"] = ZONE
    cmds = planroc.render_commands(r, "@zone[4]")
    assert "uci commit network" in cmds
    assert "uci commit firewall" in cmds


def test_wrong_proto_is_not_silently_rewritten():
    # If wwan0.proto is not 'wwand', that is a different failure. The planner
    # must not quietly change it — someone should look.
    weird = uci(
        wwan0={".type": "interface", "proto": "dhcp", "device": "wwand0",
               "defaultroute": "1"},
    )
    with pytest.raises(ValueError):
        planroc.plan(weird, ["wwan0"])


if __name__ == "__main__":
    import pytest

    sys.exit(pytest.main([__file__, "-v"]))

@pytest.mark.parametrize("name", ["lan2", "sta", "vlan42", "tunnel"])
def test_missing_device_is_not_legacy_evidence(name):
    n = dict(DRIFTED, **{name: {".type": "interface", "proto": "dhcp", "device": "absent", "_device_exists": False}})
    assert name not in planroc.plan(n, ZONE)["delete"]

@pytest.mark.parametrize("change", [{"proto": "static"}, {"device": "usb9"}, {".type": "device"}])
def test_refuses_wrong_canonical(change):
    n = dict(DRIFTED, wwan0={**DRIFTED["wwan0"], **change})
    with pytest.raises(ValueError):
        planroc.plan(n, ZONE)

def test_refuses_unknown_competitor():
    n = dict(DRIFTED, custom={".type": "interface", "device": "wwand0", "proto": "dhcp"})
    with pytest.raises(ValueError):
        planroc.plan(n, ZONE)

def test_dynamic_zone_and_clean_no_commands():
    r = planroc.plan(DRIFTED, ZONE)
    assert "uci del_list firewall.@zone[4].network='cellular'" in planroc.render_commands(r, "@zone[4]")
    n = {k: dict(v) for k,v in DRIFTED.items() if k not in r["delete"]}
    n["wwan0"]["defaultroute"] = "1"
    assert planroc.render_commands(planroc.plan(n, ["wwan0"]), "wan") == []


def test_selects_wan_by_name_not_position():
    firewall = {"@zone[0]": {".type": "zone", "name": "wan", "network": ["cellular", "wwan0"]},
                "@zone[1]": {".type": "zone", "name": "lan", "network": ["lan"]}}
    assert planroc.wan_zone(firewall) == ("@zone[0]", ["cellular", "wwan0"])

@pytest.mark.parametrize("firewall", [{}, {"a": {".type": "zone", "name": "wan"}, "b": {".type": "zone", "name": "wan"}}])
def test_zone_missing_or_ambiguous_refused(firewall):
    with pytest.raises(ValueError):
        planroc.wan_zone(firewall)

def test_repurposed_legacy_name_refused():
    n = dict(DRIFTED, cellular={".type": "interface", "proto": "dhcp", "device": "eth2"})
    with pytest.raises(ValueError):
        planroc.plan(n, ZONE)


def test_provisioner_apply_opt_in_routes_to_transaction_help_without_paid_work(tmp_path):
    import subprocess
    result = subprocess.run(["bash", str(ROOT / "tools/nadanada/nadanada-provision-lpac.sh"),
                             "--route-owner-apply", "--help"],
                            cwd=tmp_path, text=True, capture_output=True)
    assert result.returncode == 0
    assert "--ack-exclusive-uci" in result.stdout
    assert list(tmp_path.iterdir()) == []


def test_provisioner_route_plan_is_offline_and_needs_no_activation_code(tmp_path):
    import json
    import subprocess
    network = tmp_path / "network.json"
    firewall = tmp_path / "firewall.json"
    network.write_text(json.dumps(DRIFTED))
    firewall.write_text(json.dumps({"@zone[4]": {".type": "zone", "name": "wan", "network": ZONE}}))
    result = subprocess.run(["bash", str(ROOT / "tools/nadanada/nadanada-provision-lpac.sh"),
                             "--route-owner-plan", "--network-json", str(network),
                             "--firewall-json", str(firewall), "--json"],
                            cwd=tmp_path, text=True, capture_output=True)
    assert result.returncode == 1
    assert json.loads(result.stdout)["delete"] == ["cellgw", "cellular"]
    assert sorted(x.name for x in tmp_path.iterdir()) == ["firewall.json", "network.json"]
