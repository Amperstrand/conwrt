"""Backend-neutral multi-WAN policy model and renderers for Conwrt.

Conwrt owns uplink policy, accounting and orchestration; routing mechanics are
delegated to an upstream backend. This package renders the same logical model
to the UCI configuration of the supported backends:

* ``mwan3``      — OpenWrt feed mwan3 2.x (iptables-nft compatibility layer)
* ``mwan3-nft``  — dl12345/mwan3 3.x (native nftables table, same UCI schema)
* ``mwan4``      — mossdef-org/mwan4 0.1.x (ucode, native fw4 integration)

It also generates install/apply/rollback/diagnostic scripts that preserve a
backup of the previous backend configuration and record which UCI sections
Conwrt owns.
"""
from .model import (
    BACKENDS,
    Member,
    MultiWANConfig,
    Policy,
    Rule,
    Uplink,
    load_config,
    parse_config,
    preset_dual_uplink,
    render_config_json,
    with_active_policy,
)
from .render import (
    render_apply_script,
    render_config_ops,
    render_policy_script,
    render_rollback_script,
)

__all__ = [
    "BACKENDS",
    "Member",
    "MultiWANConfig",
    "Policy",
    "Rule",
    "Uplink",
    "load_config",
    "parse_config",
    "preset_dual_uplink",
    "render_config_json",
    "with_active_policy",
    "render_apply_script",
    "render_policy_script",
    "render_rollback_script",
    "render_config_ops",
]
