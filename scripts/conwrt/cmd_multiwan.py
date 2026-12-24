"""Entry point for the ``conwrt multiwan`` subcommand."""
from __future__ import annotations

from multiwan.cli import (
    cmd_apply,
    cmd_package_info,
    cmd_policy,
    cmd_render,
    cmd_rollback,
    cmd_rollback_script,
    cmd_status,
    cmd_validate,
)

__all__ = [
    "cmd_apply",
    "cmd_multiwan",
    "cmd_package_info",
    "cmd_policy",
    "cmd_render",
    "cmd_rollback",
    "cmd_rollback_script",
    "cmd_status",
    "cmd_validate",
]


def cmd_multiwan(args) -> int:
    handler = getattr(args, "func", None)
    if handler is None:
        print("usage: conwrt multiwan {validate,render,rollback-script,apply,policy,status,rollback,package-info}", flush=True)
        return 1
    return handler(args)
