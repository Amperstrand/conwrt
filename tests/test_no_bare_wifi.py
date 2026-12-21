"""No generated device script may run a bare ``wifi``.

Measured on an 802.11s node (D-Link COVR-X1860, OpenWrt 25.12.6 with
wifi-scripts 1.0-r1, netifd 2026.02.26 and mesh11sd 7.3.1; conwrt-bench
``ee78ac0``, 2026-12-09):

* ``wifi`` and ``wifi up`` are ``network.wireless down`` -> ``network reload``
  -> ``network.wireless up``: every vif is destroyed and re-created. The mesh
  netdev comes back through ``mld_start`` after the last handler exit and is
  not re-attached to br-lan, so ``lan`` is left without an address.
* mesh11sd reads the restarted rx counter as a stalled radio and resets the
  node about 19 s after the trigger (management back after 4-6 minutes).
  ``reboot_on_error=0`` does not help: the node then stays up and broken.
* ``wifi reload`` (``network reload`` only) re-runs a radio's setup when its
  config changed and tears nothing down; ``wifi reconf`` forces that re-setup
  and measured clean three times.

So device scripts use ``wifi reload``. These tests scan the shell text the
planners emit - Python constants, Rust string literals and the packaged shell
files - and fail on a bare ``wifi`` / ``wifi up`` in command position: at the
start of a line, behind a shell operator, an opening parenthesis or
``then`` / ``do`` / ``exec``; with or without a ``/sbin/`` path; followed by
the end of the line, an operator or a redirection. A plain string is a hit
only when it reads as shell (a "uci ", "ubus " or similar marker in the same
string), because ``"wifi"`` is also a capability token; a Rust
``command: "wifi"`` literal is a hit anywhere. Not caught: ``sh -c "wifi"``,
a bare ``"wifi"`` with no shell marker next to it, and a command split over
implicitly concatenated strings. Each scan also counts the ``wifi reload``
lines it saw, so "no offender" is never the result of a scan that read
nothing.
"""
from __future__ import annotations

import ast
import os
import re
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".venv", ".git", "target", "build", "node_modules", "__pycache__", "tests", ".target-rustvm"}
RUST_ROOTS = ("apps", "crates", "providers")
BARE = {"wifi", "wifi up"}
SHELL_MARKERS = ("uci ", "ubus ", "/etc/init.d/", ">/dev/null", "ip link", "ip addr", "nft ", "opkg ", "apk ")

COMMAND = re.compile(
    r"(?:(?<=^)|(?<=[;&|(])|(?<![\w-])(?:then|do|exec)\s+)[ \t]*"
    r"(?:/sbin/|/usr/sbin/)?wifi(?:\s+up)?"
    r"(?=\s*(?:$|[;&|)]|(?:\d*>>?|<&)\S*))",
    re.MULTILINE,
)
RUST_COMMAND_FIELD = re.compile(r"command:\s*\"(?:wifi|wifi up)\"")
SAFE = re.compile(r"\bwifi reload\b")
RUST_RAW = re.compile(r'b?r(#*)"')
RUST_CHAR = re.compile(r"'(\\.|[^'\\])'")


def _files() -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            yield Path(dirpath) / name


def _rel(path: Path) -> str:
    return str(path.relative_to(ROOT))


def _is_shell(value: str) -> bool:
    return any(marker in value for marker in SHELL_MARKERS)


def _docstrings(tree: ast.AST) -> set[int]:
    found = set()
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if isinstance(body, list) and body and isinstance(body[0], ast.Expr):
            first = body[0].value
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                found.add(id(first))
    return found


def _python_strings(path: Path) -> Iterator[tuple[int, str, bool]]:
    """(line, text, is a command) for every string constant that is not a docstring."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except SyntaxError as error:
        version = f"{sys.version_info.major}.{sys.version_info.minor}"
        raise AssertionError(
            f"{_rel(path)} does not parse on Python {version} (line {error.lineno}: {error.msg}); "
            "the scan cannot read it - fix the file, or add its directory to SKIP_DIRS on purpose"
        ) from error
    docs = _docstrings(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
            yield node.lineno, node.value, False
        elif isinstance(node, ast.Call):
            for kw in node.keywords:
                value = getattr(kw.value, "value", None)
                if kw.arg == "command" and isinstance(value, str):
                    yield node.lineno, value, True
        elif isinstance(node, (ast.List, ast.Set, ast.Tuple)):
            values = [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            if any(v.strip() in BARE for v in values) and any(_is_shell(v) for v in values):
                for v in values:
                    yield node.lineno, v, True


def _scan_python(path: Path, offenders: list[str], safe: list[str]) -> None:
    for lineno, value, is_command in _python_strings(path):
        if SAFE.search(value):
            safe.append(f"{_rel(path)}:{lineno}")
        if COMMAND.search(value) and (is_command or _is_shell(value)):
            offenders.append(f"{_rel(path)}:{lineno}")


def _rust_string_bodies(text: str) -> Iterator[tuple[int, str]]:
    """(line, body) of every Rust string literal; comments, char literals and lifetimes skipped."""
    size = len(text)
    i, line = 0, 1
    while i < size:
        char = text[i]
        if char == "\n":
            line += 1
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = size if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = size if end < 0 else end + 2
            line += text.count("\n", i, end)
            i = end
        elif char in 'br"' and (raw := RUST_RAW.match(text, i)):
            start = raw.end()
            end = text.find(f'"{raw.group(1)}', start)
            end = size if end < 0 else end
            yield line, text[start:end]
            line += text.count("\n", i, end)
            i = end + 1 + len(raw.group(1))
        elif text.startswith('b"', i) or char == '"':
            start = i + (2 if char == "b" else 1)
            end = start
            while end < size and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            yield line, text[start:end].replace('\\"', '"').replace("\\\\", "\\")
            line += text.count("\n", i, end)
            i = end + 1
        elif char == "'":
            literal = RUST_CHAR.match(text, i)
            i = literal.end() if literal else i + 1
        else:
            i += 1


def _text(path: Path) -> str | None:
    """UTF-8 text of a file, or None when the file is binary."""
    data = path.read_bytes()
    if b"\0" in data[:8192]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _scan_rust(path: Path, offenders: list[str], safe: list[str]) -> None:
    text = _text(path)
    if text is None:
        return
    for line, code in enumerate(text.splitlines(), 1):
        if RUST_COMMAND_FIELD.search(code.split("//", 1)[0]):
            offenders.append(f"{_rel(path)}:{line}")
    for line, body in _rust_string_bodies(text):
        if SAFE.search(body):
            safe.append(f"{_rel(path)}:{line}")
        if _is_shell(body) and COMMAND.search(body):
            offenders.append(f"{_rel(path)}:{line}")


def _is_rust_source(path: Path) -> bool:
    parts = path.relative_to(ROOT).parts
    return path.suffix == ".rs" and parts[0] in RUST_ROOTS and "src" in parts


def _is_shell_file(path: Path) -> bool:
    parts = path.relative_to(ROOT).parts
    packaged = len(parts) >= 4 and parts[0] == "roles" and parts[2:4] == ("packaging", "files")
    return path.suffix in {".sh", ".init"} or (packaged and not path.suffix)


def _scan_shell(path: Path, offenders: list[str], safe: list[str]) -> None:
    text = _text(path)
    if text is None:
        return
    for lineno, line in enumerate(text.splitlines(), 1):
        if SAFE.search(line):
            safe.append(f"{_rel(path)}:{lineno}")
        if COMMAND.search(line):
            offenders.append(f"{_rel(path)}:{lineno}")


def _scan(kind: str) -> tuple[list[str], list[str]]:
    offenders: list[str] = []
    safe: list[str] = []
    for path in _files():
        if kind == "py" and path.suffix == ".py":
            _scan_python(path, offenders, safe)
        elif kind == "rs" and _is_rust_source(path):
            _scan_rust(path, offenders, safe)
        elif kind == "sh" and _is_shell_file(path):
            _scan_shell(path, offenders, safe)
    return list(dict.fromkeys(offenders)), list(dict.fromkeys(safe))


@pytest.mark.parametrize(
    "text",
    [
        "    wifi >/dev/null 2>&1 || true\n",
        "        wifi reload >/dev/null 2>&1 || wifi >/dev/null 2>&1 || true\n",
        "uci commit wireless && wifi",
        "( wifi up; true )",
        "  || wifi\n",
        "wifi 2>/dev/null\n",
        "wifi 2>&1 >/dev/null\n",
        "if [ -f x ]; then wifi; fi\n",
        "for i in a; do wifi up; done\n",
        "/sbin/wifi >/dev/null 2>&1\n",
        "exec wifi\n",
    ],
)
def test_detector_flags_a_bare_wifi(text):
    assert COMMAND.search(text)


@pytest.mark.parametrize(
    "text",
    [
        "wifi reload >/dev/null 2>&1 || true",
        "wifi reconf",
        "wifi status",
        "wifi down",
        "if wifi reload; then echo ok; fi\n",
        "  # wifi\n",
        "wifi radio",
        "wifi_network=3",
        "$WIFI",
        "wifinet2",
        "/sbin/wifi is the script these tests are about\n",
        "the node's wifi\n",
        "todo wifi\n",
    ],
)
def test_detector_ignores_other_uses(text):
    assert not COMMAND.search(text)


def test_python_scan_names_a_file_it_cannot_parse(tmp_path, monkeypatch):
    broken = tmp_path / "broken.py"
    broken.write_text('SCRIPT = "uci commit wireless; wifi"\ndef broken(:\n')
    monkeypatch.setattr(sys.modules[__name__], "ROOT", tmp_path)
    with pytest.raises(AssertionError, match=r"broken\.py does not parse on Python \d+\.\d+ \(line 2"):
        _scan_python(broken, [], [])


def test_python_planners_emit_no_bare_wifi():
    offenders, safe = _scan("py")
    assert not offenders, "bare `wifi` in Python planner strings: " + ", ".join(offenders)
    assert len(safe) >= 3, "the scan saw no `wifi reload` - it read the wrong tree"


def test_rust_planners_emit_no_bare_wifi():
    offenders, safe = _scan("rs")
    assert not offenders, "bare `wifi` in Rust planner literals: " + ", ".join(offenders)
    assert len(safe) >= 1, "the scan saw no `wifi reload` - it read the wrong tree"


def test_packaged_shell_emits_no_bare_wifi():
    offenders, safe = _scan("sh")
    assert not offenders, "bare `wifi` in packaged shell: " + ", ".join(offenders)
    assert len(safe) >= 1, "the scan saw no `wifi reload` - it read the wrong tree"


RUST_SNIPPET = r'''// comment "wifi
const CAP: &str = "wifi";
fn f(c: char) { if c == '"' { } }
const SCRIPT: &str = "uci commit wireless; wifi";
const RAW: &str = r#"    wifi >/dev/null 2>&1 || true
"#;
'''


def test_rust_lexer_reads_string_bodies():
    bodies = [body for _, body in _rust_string_bodies(RUST_SNIPPET)]
    assert bodies == [
        "wifi",
        "uci commit wireless; wifi",
        "    wifi >/dev/null 2>&1 || true\n",
    ]
