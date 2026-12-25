"""``conwrt multiwan policy-auto`` — wire uplink economics to policy selection.

Reads an uplink state file (produced by ``conwrt uplink status --json`` or
written manually) that marks uplinks eligible/held/ineligible, then picks
the best matching multi-WAN policy whose member uplinks are all eligible:

1. For each policy in the config, check if every member uplink is eligible.
2. Prefer (in order): the currently active policy (if still valid),
   ``failover``, ``balanced``, ``unmetered_first``, then any other.
3. If no policy has all members eligible, pick the one with the most
   eligible members (graceful degradation).
4. Switch to the winning policy via the normal ``conwrt multiwan policy``
   mechanism.

Example uplink state file (``uplink-state.json``):
{
  "selected": "wan",
  "ranked": [
    {"id": "wan", "eligibility": "eligible"},
    {"id": "wanb", "eligibility": "held", "reason": "quota exhausted"}
  ]
}

Excluded (quota exhausted / unknown cost) uplinks are those whose
eligibility is not ``eligible``. Held uplinks are excluded from policy
members but may be used as failover if no other option exists (handled by
the graceful-degradation step).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .model import MultiWANConfig, ValidationError, load_config, render_config_json
from .render import render_policy_script

POLICY_PREFERENCE = ("failover", "balanced", "unmetered_first")


def load_uplink_state(path: str | Path) -> dict[str, Any]:
    """Load an uplink state JSON (from `conwrt uplink status --json` or manual)."""
    p = Path(path)
    data = json.loads(p.read_text())
    ranked = data.get("ranked", [])
    eligible: set[str] = set()
    for entry in ranked:
        if isinstance(entry, dict):
            uid = entry.get("id", "")
            elig = entry.get("eligibility", "")
            if elig == "eligible" and uid:
                eligible.add(uid)
    return {"eligible": eligible, "raw": data}


def pick_policy(cfg: MultiWANConfig, eligible: set[str]) -> tuple[str, str]:
    """Pick the best policy whose members are all eligible.

    Returns (policy_name, reason).
    """
    all_uplinks = {u.name for u in cfg.uplinks}
    policy_scores: list[tuple[str, int, int]] = []  # (name, eligible_members, total_members)

    for policy in cfg.policies:
        members = {m.uplink for m in policy.members}
        elig_count = len(members & eligible)
        policy_scores.append((policy.name, elig_count, len(members)))

    # 1. Active policy still valid (all members eligible)
    active = next((p for p in cfg.policies if p.name == cfg.active_policy), None)
    if active:
        members = {m.uplink for m in active.members}
        if members <= eligible:
            return active.name, "active policy still valid"

    # 2. Preferred policies in order
    for pref in POLICY_PREFERENCE:
        policy = next((p for p in cfg.policies if p.name == pref), None)
        if policy:
            members = {m.uplink for m in policy.members}
            if members <= eligible:
                return policy.name, f"preferred policy '{pref}' all members eligible"

    # 3. Any policy with all members eligible (most eligible members first)
    full = [(n, e, t) for n, e, t in policy_scores if e == t and t > 0]
    if full:
        full.sort(key=lambda x: (-x[1], x[0]))
        return full[0][0], f"best full-eligibility policy ({full[0][1]}/{full[0][2]} members eligible)"

    # 4. Graceful degradation: most eligible members, even if not all
    policy_scores.sort(key=lambda x: (-x[1], x[0]))
    if policy_scores and policy_scores[0][1] > 0:
        name = policy_scores[0][0]
        return name, f"graceful degradation ({policy_scores[0][1]}/{policy_scores[0][2]} members eligible)"

    # 5. Everything ineligible: keep the failover policy (safest default) —
    #    the backend will mark all uplinks offline anyway.
    failover = next((p for p in cfg.policies if p.name == "failover"), None)
    if failover:
        return "failover", "all uplinks ineligible; keeping failover as safe default"

    raise ValidationError(
        "no eligible uplinks and no failover policy defined. "
        "Uplink state: " + json.dumps(sorted(eligible))
    )


def policy_auto(args: argparse.Namespace) -> int:
    state = load_uplink_state(args.uplink_state)
    cfg = load_config(args.config)
    policy_name, reason = pick_policy(cfg, state["eligible"])

    if args.dry_run:
        print(json.dumps({
            "policy": policy_name,
            "reason": reason,
            "eligible": sorted(state["eligible"]),
            "active_policy": cfg.active_policy,
            "action": "would switch" if policy_name != cfg.active_policy else "no change needed",
        }, indent=2, sort_keys=True))
        return 0

    if policy_name == cfg.active_policy:
        print(f"policy-auto: active policy '{policy_name}' still valid ({reason}); no change")
        return 0

    script = render_policy_script(cfg, policy_name)
    if args.dry_run:
        print(script, end="")
        return 0

    # execute via the same mechanism as `conwrt multiwan policy`
    from .cli import _run_script
    r = _run_script(args, script, f"policy-auto-{cfg.backend}")
    if r.stdout:
        print(r.stdout, end="")
    if r.returncode != 0:
        print(r.stderr, file=sys.stderr, end="")
        return r.returncode
    print(f"policy-auto: switched to '{policy_name}' ({reason})")
    return 0


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "policy-auto",
        help="Auto-select the best policy from uplink economics state",
    )
    p.add_argument("--config", required=True, help="multi-WAN config file (TOML or JSON)")
    p.add_argument("--uplink-state", required=True,
                   help="JSON state file (from `conwrt uplink status --json` or manual)")
    p.add_argument("--dry-run", action="store_true",
                   help="Print the selected policy + reason without applying")
    p.add_argument("--ip", default=None, help="router SSH host (required unless --dry-run)")
    p.add_argument("--port", type=int, default=None)
    p.add_argument("--ssh-key", default=None)
    p.set_defaults(func=policy_auto)
