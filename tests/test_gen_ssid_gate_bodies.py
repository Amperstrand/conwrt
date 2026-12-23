"""Tests for gen_ssid_gate_bodies — the generator that keeps the Rust
`mt3000-ssid-gate` script constants byte-exact with
scripts/use_cases/mt3000_ssid_gate.py (the net_roles_bodies pattern).

The generator runs its whole body at import, so the harness loads a FRESH
module instance with a sandbox repo + chdir, then the drift detector runs it
against the REAL preset source and compares the checked-in
crates/conwrt-core/src/plan/ssid_gate_bodies.rs byte-for-byte.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
GEN_PATH = REPO / "scripts" / "gen_ssid_gate_bodies.py"
NAMES = ("_GATE_TEMPLATE", "_BOOT_SAFE_BLOCK")
REAL_OUT_REL = Path("crates/conwrt-core/src/plan/ssid_gate_bodies.rs")


def load_gen(monkeypatch, tmp_path: Path, source: str) -> Path:
    (tmp_path / "scripts/use_cases").mkdir(parents=True)
    (tmp_path / REAL_OUT_REL).parent.mkdir(parents=True)
    (tmp_path / "scripts/use_cases/mt3000_ssid_gate.py").write_text(source)
    out = tmp_path / REAL_OUT_REL
    monkeypatch.chdir(tmp_path)
    spec = importlib.util.spec_from_file_location(f"gen_{id(tmp_path)}", GEN_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return out


def fake_consts(names=NAMES, poison: str | None = None) -> str:
    lines = []
    for n in names:
        body = f"#!/bin/sh\n# body for {n}\nexit 0\n"
        if poison and n == "_GATE_TEMPLATE":
            body = f'pre"#post\n{body}'
        lines.append(f'{n} = r"""{body}"""')
    return "\n".join(lines)


class TestSandbox:
    def test_generated_shape(self, tmp_path, monkeypatch):
        out = load_gen(monkeypatch, tmp_path, fake_consts())
        text = out.read_text()
        assert "GENERATED from scripts/use_cases/mt3000_ssid_gate.py" in text
        assert "DO NOT EDIT BY HAND" in text
        for rs in ("INSTALL_TEMPLATE", "BOOT_SAFE_BLOCK"):
            assert f"pub(super) const {rs}: &str" in text
        assert 'r#"#!/bin/sh' in text
        assert "body for _BOOT_SAFE_BLOCK" in text

    def test_missing_constant_aborts(self, tmp_path, monkeypatch):
        with pytest.raises(AssertionError, match="missing constants"):
            load_gen(monkeypatch, tmp_path, fake_consts(names=NAMES[:1]))
        assert not (tmp_path / REAL_OUT_REL).exists()

    def test_raw_string_hash_guard(self, tmp_path, monkeypatch):
        with pytest.raises(AssertionError, match='"#'):
            load_gen(monkeypatch, tmp_path, fake_consts(poison='"#'))


class TestRepoParity:
    def test_generator_reproduces_checked_in_artifact(self, tmp_path, monkeypatch):
        real_src = (REPO / "scripts/use_cases/mt3000_ssid_gate.py").read_text()
        out = load_gen(monkeypatch, tmp_path, real_src)
        checked_in = (REPO / REAL_OUT_REL).read_text()
        assert out.read_text() == checked_in, (
            "gen_ssid_gate_bodies output DRIFTED from the checked-in "
            "ssid_gate_bodies.rs — regenerate from the repo root"
        )

    def test_idempotent(self, tmp_path, monkeypatch):
        real_src = (REPO / "scripts/use_cases/mt3000_ssid_gate.py").read_text()
        out1 = load_gen(monkeypatch, tmp_path / "a", real_src)
        out2 = load_gen(monkeypatch, tmp_path / "b", real_src)
        assert out1.read_text() == out2.read_text()
