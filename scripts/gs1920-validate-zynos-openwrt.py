#!/usr/bin/env python3
"""Compatibility shim: ``gs1920_validate_zynos_openwrt`` is this module's name since 2026-12-30 (ops
#671 D6). The old path imports and re-exports the module, and runs it when
invoked; it goes away after one release. Patch the new name, not this file:
names copied here are snapshots, not aliases."""
import importlib
import runpy
import sys
from pathlib import Path

_NAME = "gs1920_validate_zynos_openwrt"
_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

if __name__ == "__main__":
    runpy.run_module(_NAME, run_name="__main__", alter_sys=True)
else:
    _real = importlib.import_module(_NAME)
    for _k, _v in vars(_real).items():
        if not _k.startswith("__"):
            globals()[_k] = _v
