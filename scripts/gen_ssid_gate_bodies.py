"""Generate crates/conwrt-core/src/plan/ssid_gate_bodies.rs from
scripts/use_cases/mt3000_ssid_gate.py — byte-exact script constants (the
net_roles_bodies / plan_cellular_bodies pattern: never transcribe by hand).

Run from the conwrt repo root after editing mt3000_ssid_gate.py:
  python3 scripts/gen_ssid_gate_bodies.py
"""
import ast
import pathlib

SRC = pathlib.Path("scripts/use_cases/mt3000_ssid_gate.py")
OUT = pathlib.Path("crates/conwrt-core/src/plan/ssid_gate_bodies.rs")

NAMES = [
    ("_GATE_TEMPLATE", "INSTALL_TEMPLATE"),
    ("_BOOT_SAFE_BLOCK", "BOOT_SAFE_BLOCK"),
]

src = SRC.read_text()
tree = ast.parse(src)
consts = {}
for node in ast.walk(tree):
    if isinstance(node, ast.Assign):
        for t in node.targets:
            if isinstance(t, ast.Name) and t.id in dict(NAMES):
                consts[t.id] = ast.literal_eval(node.value)

missing = [py for py, _ in NAMES if py not in consts]
assert not missing, f"missing constants: {missing}"


def rust_raw_literal(s: str) -> str:
    # r#"..."# handles everything except a literal `"#` sequence
    assert '"#' not in s, 'constant contains "# — needs a longer hash raw string'
    return 'r#"' + s + '"#'


lines = [
    "// GENERATED from scripts/use_cases/mt3000_ssid_gate.py by",
    "// scripts/gen_ssid_gate_bodies.py — DO NOT EDIT BY HAND; byte parity",
    "// with 1.x is asserted by the fixture corpus.",
    "",
]
for py, rs in NAMES:
    body = consts[py]
    lines.append(f"/// 1.x `{py}` (byte-exact).")
    lines.append(f"pub(super) const {rs}: &str = {rust_raw_literal(body)};")
    lines.append("")

OUT.write_text("\n".join(lines))
print(f"wrote {OUT} ({OUT.stat().st_size} bytes, {len(consts)} constants)")
