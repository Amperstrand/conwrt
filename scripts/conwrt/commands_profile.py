from __future__ import annotations
import importlib
import sys
import argparse
from pathlib import Path

_CONWRT_DIR = str(Path(__file__).resolve().parent)
if _CONWRT_DIR not in sys.path:
    sys.path.insert(0, _CONWRT_DIR)

from config import load_config as _load_config
from model_loader import load_model
from profile import build_plan, print_plan

# The offline guard a dry run renders its plan in (firmware-manager, where
# `request --dry-run` is guarded the same way).
_fm = importlib.import_module("firmware-manager")


def cmd_profile_plan(args: argparse.Namespace) -> int:
    """Print the profile plan from config.toml (dry-run preview)."""
    cfg = _load_config()
    model_caps: list[str] = []
    if args.model_id:
        try:
            model = load_model(args.model_id)
            model_caps = model.get("capabilities", [])
        except FileNotFoundError as exc:
            print(f"Warning: {exc}", file=sys.stderr)
    try:
        # A dry run renders its plan offline: a use case that has to fetch in
        # order to render stops it, and nothing is fetched.
        with _fm.no_network():
            plan = build_plan(cfg, mode="preview", model_capabilities=model_caps)
    except _fm.NetworkAttempt as exc:
        return _fm.dry_run_needs_the_network(exc)
    print_plan(plan)
    return 0
