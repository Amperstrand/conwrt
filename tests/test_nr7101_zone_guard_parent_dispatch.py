"""fw4 puts the zone's device set in the PARENT chain, not the child.

Measured on the bench NR7101 (OpenWrt 25.12.4 / firewall4) 2026-12-15:

    chain srcnat {
        oifname { "wan", "phy0-sta0" } jump srcnat_wan comment "!fw4: ..."
    }
    chain srcnat_wan {
        meta nfproto ipv4 masquerade comment "!fw4: Masquerade IPv4 wan traffic"
    }

`srcnat_wan` itself matches no device at all. The existing guard reads only the
child chain (`zone_chain` returns `srcnat_wan`), finds a bare masquerade, and
reports `missing:wwan -> phy0-sta0 not in srcnat_wan` on a unit whose
forwarding is in fact correct.

That is a FALSE RED on a healthy unit, and it is the blocker for converge:
the role cannot converge on this firmware at all while the guard fails this way.

The stub below serves a SEPARATE document per chain, because the guard asks
`nft -j list chain inet fw4 <name>` once per chain. A fixture that returns one
document for every name would let the guard "find" the parent rule while
reading the child — which is exactly the bug, tested by accident.
"""
import json
import pytest
import os
import pathlib
import stat
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))

from test_nr7101_failover_zone_guard import (  # noqa: E402
    ADD,
    GUARD,
    _fw4_calls,
    _mutations,
    _run,
    _world,
)

# Per-chain nft stub: serves $STUB/chain.<name>.json for the requested chain.
STUB_NFT_PER_CHAIN = r"""#!/bin/sh
case "$*" in
  "-j list chain inet fw4 "*)
    for chain; do :; done
    [ -f "$STUB/chain.$chain.json" ] || exit 1
    cat "$STUB/chain.$chain.json" ;;
  *) exit 1 ;;
esac
"""


def _chain_doc(chain: str, rules: list) -> str:
    doc = {"nftables": [
        {"metainfo": {"json_schema_version": 1, "version": "1.0.9"}},
        {"table": {"family": "inet", "name": "fw4"}},
        {"chain": {"family": "inet", "table": "fw4", "name": chain}},
    ] + rules}
    return json.dumps(doc)


def _parent_dispatch_rule(devices: list[str], target: str = "srcnat_wan") -> dict:
    """The parent chain's dispatch rule: oifname { ... } jump <zone chain>."""
    return {"rule": {"family": "inet", "table": "fw4", "chain": "srcnat",
                     "handle": 300,
                     "expr": [{"match": {"op": "==",
                                         "left": {"meta": {"key": "oifname"}},
                                         "right": {"set": devices}}},
                              {"jump": {"target": target}},
                              {"comment": "!fw4: Handle wan IPv4/IPv6 srcnat traffic"}]}}


def _masq_only_rule() -> dict:
    """The child chain's only rule: no device match, just masquerade."""
    return {"rule": {"family": "inet", "table": "fw4", "chain": "srcnat_wan",
                     "handle": 301,
                     "expr": [{"match": {"op": "==",
                                         "left": {"meta": {"key": "nfproto"}},
                                         "right": "ipv4"}},
                              {"masq": {"flags": "random"}},
                              {"comment": "!fw4: Masquerade IPv4 wan traffic"}]}}


def _fw4_eq_world(tmp_path, *, committed: str, devices: list[str]):
    """A world shaped like the real unit: parent dispatch set + bare child."""
    h = _world(tmp_path, committed=committed, live=" ".join(devices),
               fw4_leave_stale=True,
               live_rules=[_parent_dispatch_rule(devices), _masq_only_rule()])
    stub = h["stub"]
    # Replace the shared-JSON nft stub with a per-chain one and write the two
    # documents the real ruleset has.
    p = stub / "nft"
    p.write_text(STUB_NFT_PER_CHAIN)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    (stub / "chain.srcnat.json").write_text(
        _chain_doc("srcnat", [_parent_dispatch_rule(devices)]))
    (stub / "chain.srcnat_wan.json").write_text(
        _chain_doc("srcnat_wan", [_masq_only_rule()]))
    return h


def test_parent_dispatch_membership_satisfies_check_only(tmp_path):
    """A leg in the PARENT dispatch set must count as present, not missing.

    This is the reported false red: committed zone lists `wwan`, the parent
    chain dispatches `{ "wan", "phy0-sta0" } jump srcnat_wan`, the child is a
    bare masquerade, and the old guard reports
    `missing:wwan -> phy0-sta0 not in srcnat_wan`.
    """
    h = _fw4_eq_world(tmp_path, committed="wan wan6 wwan",
                      devices=["wan", "phy0-sta0"])

    res = _run(h, *ADD, "--check-only")

    assert res.returncode == 0, (
        "guard rejected a unit whose parent chain dispatches the STA leg:\n"
        + res.stdout + res.stderr
    )
    assert "applied=ok" in res.stdout, res.stdout
    assert _mutations(h) == []


def test_parent_dispatch_with_a_genuinely_missing_leg_still_fails(tmp_path):
    """The direction that must NOT flatter us: leg absent from the set = leak."""
    h = _fw4_eq_world(tmp_path, committed="wan wan6 wwan", devices=["wan"])

    res = _run(h, *ADD, "--check-only")

    assert res.returncode != 0, res.stdout
    assert "missing:wwan" in res.stdout, res.stdout


def test_parent_dispatch_leak_is_still_reported(tmp_path):
    """A dropped leg (wwand0) still in the parent set must still be a leak."""
    h = _fw4_eq_world(tmp_path, committed="wan wan6 wwan",
                      devices=["wan", "phy0-sta0", "wwand0"])

    res = _run(h, *ADD, "--check-only")

    assert res.returncode != 0, res.stdout
    assert "leak:wwan0" in res.stdout, res.stdout


@pytest.mark.parametrize("admitted", [False, True])
def test_dhcpv6_companion_shares_dropped_cellular_device(tmp_path, admitted):
    """Companion membership cannot hide the primary's resolved device.

    wwan0_6 is a second logical DHCPv6 interface, not the WiFi wwan.
    The guard need not discover its name when wwan0 resolves to wwand0.
    The excluded-device control prevents a test that merely always rejects.
    """
    devices = ["wan", "phy0-sta0"] + (["wwand0"] if admitted else [])
    h = _fw4_eq_world(tmp_path, committed="wan wan6 wwan",
                      devices=devices)
    with h["db"].open("a") as f:
        f.write("network.wwan0_6.proto='dhcpv6'\n"
                "network.wwan0_6.device='@wwan0'\n")
    (h["stub"] / "dev.wwan0_6").write_text("wwand0")
    before = h["db"].read_bytes()

    result = _run(h, *ADD, "--check-only")

    if admitted:
        assert result.returncode == 1, result.stdout + result.stderr
        assert "leak:wwan0 -> wwand0" in result.stdout
        assert "applied=ok" not in result.stdout
    else:
        assert result.returncode == 0, result.stdout + result.stderr
        assert "applied=ok" in result.stdout
    assert h["db"].read_bytes() == before
    assert _mutations(h) == []
    assert _fw4_calls(h) == []


@pytest.mark.parametrize("device", ["@wwan0", "@@wwan0", ""])
def test_unresolved_companion_cannot_prove_required_membership(tmp_path, device):
    """UCI @device is not a resolved netdev; required ADD must not pass."""
    h = _fw4_eq_world(tmp_path, committed="wan wan6 wwan wwan0_6",
                      devices=["wan", "phy0-sta0", "wwand0"])
    with h["db"].open("a") as f:
        f.write(f"network.wwan0_6.device='{device}'\n")
    result = _run(h, "--zone", "wan", "--add", "wwan wwan0_6",
                  "--drop", "", "--check-only")
    assert result.returncode == 1, result.stdout + result.stderr
    assert ("missing:wwan0_6" if device else "no-device:wwan0_6") in result.stdout
    assert "applied=ok" not in result.stdout
    assert _mutations(h) == []
    assert _fw4_calls(h) == []


def test_child_masquerade_alone_is_not_membership(tmp_path):
    """The bare child masquerade must not be read as 'all devices forward'."""
    h = _world(tmp_path, committed="wan wan6 wwan", live="phy0-sta0",
               fw4_leave_stale=True, live_rules=[_masq_only_rule()])
    stub = h["stub"]
    p = stub / "nft"
    p.write_text(STUB_NFT_PER_CHAIN)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    (stub / "chain.srcnat.json").write_text(_chain_doc("srcnat", []))
    (stub / "chain.srcnat_wan.json").write_text(_chain_doc("srcnat_wan", [_masq_only_rule()]))

    res = _run(h, *ADD, "--check-only")

    assert res.returncode != 0, res.stdout
    assert "missing:wwan" in res.stdout, res.stdout


def test_no_extra_mutation_on_the_parent_dispatch_path(tmp_path):
    """The fix must not turn the read-only check into a writer."""
    h = _fw4_eq_world(tmp_path, committed="wan wan6 wwan",
                      devices=["wan", "phy0-sta0"])
    before = h["db"].read_bytes()

    _run(h, *ADD, "--check-only")

    assert h["db"].read_bytes() == before
    assert not (h["stub"] / "uci.commits").exists()
    assert _fw4_calls(h) == []


@pytest.mark.parametrize('fault', ['unreadable', 'empty', 'negated', 'named-set'])
def test_parent_errors_cannot_hide_behind_valid_child(tmp_path, fault):
    h = _fw4_eq_world(tmp_path, committed='wan wan6 wwan', devices=['wan', 'phy0-sta0'])
    child = _parent_dispatch_rule(['wan', 'phy0-sta0'])
    child['rule']['chain'] = 'srcnat_wan'
    (h['stub'] / 'chain.srcnat_wan.json').write_text(_chain_doc('srcnat_wan', [child]))
    p = h['stub'] / 'chain.srcnat.json'
    if fault == 'unreadable':
        p.unlink()
    elif fault == 'empty':
        p.write_text('')
    else:
        rule = _parent_dispatch_rule(['wwand0'])
        match = rule['rule']['expr'][0]['match']
        if fault == 'negated':
            match['op'] = '!='
        else:
            match['right'] = '@metered'
        p.write_text(_chain_doc('srcnat', [rule]))
    result = _run(h, *ADD, '--check-only')
    assert result.returncode != 0, result.stdout
    assert 'applied=ok' not in result.stdout
    assert _mutations(h) == []
    assert _fw4_calls(h) == []



def test_listed_companion_requires_config_convergence_before_device_check(tmp_path):
    """Upstream companion expansion must not be bypassed by device exclusion."""
    h = _fw4_eq_world(tmp_path, committed="wan wan6 wwan wwan0_6",
                      devices=["wan", "phy0-sta0"])
    before = h["db"].read_bytes()
    result = _run(h, *ADD, "--check-only")
    assert result.returncode == 1
    assert "config-stale" in result.stdout
    assert "would drop: wwan0_6" in result.stdout
    assert "applied=ok" not in result.stdout
    assert h["db"].read_bytes() == before
    assert _mutations(h) == []
    assert _fw4_calls(h) == []
