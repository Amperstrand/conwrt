"""Every call of ``scp_cmd`` puts the unit on one of its two sides.

``scp_cmd(ip, src, dst)`` in ``scripts/ssh_utils.py`` takes an address it does
not use: each caller writes the unit into ``src`` or ``dst`` itself
(``root@<ip>:/path``). A caller that passes two plain paths gets
``scp -O ... /a/fw.bin /tmp/fw.bin``, a copy from one place on the host to
another. It exits 0, and the caller goes on as if the upload had happened.
The OEM install did exactly that (conwrt#1086): stage 2 told the unit to
flash a file nothing had put there.

These tests read the call sites, they do not run them. A call passes when at
least one side is a string (a literal or an f-string) that scp reads as
``[user@]unit:path``: its ``colon()`` rule is reproduced here. Any other side
(a bare variable, a concatenation, a call) counts as local, so two of them
fail: write the unit into the call, or extend this scan on purpose.

``scp_cmd`` must also stay where the scan can see it. Used as a value (an
alias, a ``partial``, a callback) it is called later under another name, where
no scan of ``scp_cmd(...)`` finds it, so that use fails too.

The scan also names the files that use ``scp_cmd``. A file that is new there
is a red test until it is added to ``FILES``: a new copy is looked at, not
waved through.

Not caught: text built or changed at run time (``exec``, a command list
edited after the call), a unit read from a value that is empty or contains a
slash, ``getattr(module, "scp_cmd")``, and an scp that does not go through
``scp_cmd``.
"""
from __future__ import annotations

import ast
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "scripts"
SKIP_DIRS = {"__pycache__"}
FILES = {
    "conwrt/extreme.py",
    "conwrt/flash_utils.py",
    "conwrt/handlers_edgeos.py",
    "flash/oem_handlers.py",
    "profile/apply.py",
    "sticker_creds.py",
}
VALUE = "X"
COPY_ON_HOST = "copies on the host"
AS_A_VALUE = "scp_cmd used as a value"


def _is_scp_cmd(node: ast.AST) -> bool:
    """A ``scp_cmd`` name, bare or through a module."""
    return (isinstance(node, ast.Name) and node.id == "scp_cmd") or (
        isinstance(node, ast.Attribute) and node.attr == "scp_cmd"
    )


def _scp_cmd_calls(tree: ast.AST) -> Iterator[ast.Call]:
    """Every call of scp_cmd in the tree."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _is_scp_cmd(node.func):
            yield node


def _scp_cmd_values(tree: ast.AST) -> Iterator[ast.expr]:
    """Every scp_cmd that is used as a value instead of called."""
    called = {id(call.func) for call in _scp_cmd_calls(tree)}
    for node in ast.walk(tree):
        if isinstance(node, ast.expr) and _is_scp_cmd(node) and id(node) not in called:
            yield node


def _sides(call: ast.Call) -> tuple[ast.expr | None, ast.expr | None]:
    """The src and dst of a scp_cmd call; the address in between is skipped."""
    positional = list(call.args[1:3])
    named = {keyword.arg: keyword.value for keyword in call.keywords if keyword.arg}
    return (named.get("src", positional[0] if positional else None),
            named.get("dst", positional[1] if len(positional) > 1 else None))


def _text(node: ast.expr | None) -> str | None:
    """The string a side becomes, each interpolated value replaced by VALUE.

    None when the side is not a string expression, so it cannot be read.
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(
            VALUE if isinstance(part, ast.FormattedValue) else part.value for part in node.values
        )
    return None


def _scp_reads_a_unit(text: str) -> bool:
    """scp's own test for a remote operand: ``colon()`` in OpenSSH's misc.c.

    Read at V_9_6_P1 and re-checked against the scp 9.6p1 binary with a fake
    ssh over 2,500 operands. A leading colon is part of a file name. A ``[``,
    at the start or right behind an ``@``, puts the scan in bracket mode:
    from there only ``]:`` ends the unit. ``root@[fd00::1:/x`` never closes
    the bracket, so scp reads it as a local file name, creates it, exits 0.
    """
    if text.startswith(":"):
        return False
    bracket = text.startswith("[")
    for i, char in enumerate(text):
        if char == "@" and text[i + 1 : i + 2] == "[":
            bracket = True
        if char == "]" and text[i + 1 : i + 2] == ":" and bracket:
            return True
        if char == ":" and not bracket:
            return True
        if char == "/":
            return False
    return False


def _names_a_unit(node: ast.expr | None) -> bool:
    """Whether a side is a string that scp reads as ``[user@]unit:path``."""
    text = _text(node)
    return text is not None and _scp_reads_a_unit(text)


def _copies_on_the_host(source: str, where: str) -> list[str]:
    """``where:line`` for each scp_cmd call in the source that names no unit."""
    flagged = []
    for call in _scp_cmd_calls(ast.parse(source)):
        src, dst = _sides(call)
        if not (_names_a_unit(src) or _names_a_unit(dst)):
            flagged.append(f"{where}:{call.lineno}")
    return flagged


def _passed_as_a_value(source: str, where: str) -> list[str]:
    """``where:line`` for each scp_cmd in the source that is used as a value."""
    return [f"{where}:{node.lineno}" for node in _scp_cmd_values(ast.parse(source))]


def _parse(path: Path) -> ast.AST:
    """The module's tree; bytes in, so a BOM or a coding cookie is honoured."""
    try:
        return ast.parse(path.read_bytes(), filename=str(path))
    except (SyntaxError, ValueError) as error:
        version = f"{sys.version_info.major}.{sys.version_info.minor}"
        raise AssertionError(
            f"{path.relative_to(ROOT)} does not parse on Python {version} ({error}); the scan "
            "cannot read it - fix the file, or add its directory to SKIP_DIRS on purpose"
        ) from error


def _scan() -> tuple[list[str], set[str]]:
    """(offenders as ``file:line: what``, files that use scp_cmd) over scripts/."""
    offenders: list[str] = []
    files: set[str] = set()
    for path in sorted(ROOT.rglob("*.py")):
        if SKIP_DIRS & set(path.parts) or not path.is_file():
            continue
        tree = _parse(path)
        where = str(path.relative_to(ROOT))
        for call in _scp_cmd_calls(tree):
            files.add(where)
            src, dst = _sides(call)
            if not (_names_a_unit(src) or _names_a_unit(dst)):
                offenders.append(f"{where}:{call.lineno}: {COPY_ON_HOST}")
        for node in _scp_cmd_values(tree):
            files.add(where)
            offenders.append(f"{where}:{node.lineno}: {AS_A_VALUE}")
    return offenders, files


@pytest.mark.parametrize(
    "source",
    [
        'scp_cmd(ip, "/a/fw.bin", "/tmp/fw.bin")',
        'scp_cmd(ip, image_path, "/tmp/loader.bin")',
        'scp_cmd(ip, "/a/fw.bin", f"/tmp/{name}")',
        'scp_cmd(ip, f"/tmp/{overlay_name}", "/tmp/overlay.tar.gz")',
        "scp_cmd(ip, src, dst)",
        'scp_cmd(ip, "/a:b/fw.bin", "/tmp/fw.bin")',
        'scp_cmd(ip, "./a:b", "/tmp/fw.bin")',
        'scp_cmd(ip, src="/a/fw.bin", dst="/tmp/fw.bin")',
        'scp_cmd(ip, "/a/fw.bin")',
        'scp_cmd(ip, "/a/fw.bin", "/tmp/fw.bin", key="/tmp/key")',
        'ssh_utils.scp_cmd(ip, "/a/fw.bin", "/tmp/fw.bin")',
        'scp_cmd(ip, "/a/fw.bin" + ".gz", "/tmp/fw.bin")',
        "scp_cmd(ip, str(path), str(remote))",
        "scp_cmd(ip, *paths)",
        'scp_cmd(ip, "/a/fw.bin", ":/tmp/fw.bin")',
        'scp_cmd(ip, "/a/fw.bin", f"root@[{ip}:{name}")',
        'scp_cmd(ip, "/a/fw.bin", "[a:/x")',
        'scp_cmd(ip, "/a/fw.bin", "[root@b:/x")',
    ],
)
def test_a_call_that_names_no_unit_is_flagged(source):
    assert _copies_on_the_host(source, "x.py") == ["x.py:1"]


@pytest.mark.parametrize(
    "source",
    [
        'scp_cmd(ip, "/a/fw.bin", f"root@{ip}:/tmp/fw.bin")',
        'scp_cmd(ip, f"root@{ip}:/tmp/fw.bin", "/a/fw.bin")',
        'scp_cmd(ip, path, f"root@{ip}:{remote}")',
        'scp_cmd(ip, f"root@{ip}:{remote}", path)',
        'scp_cmd(ip, f"root@{ip}:/a:b/{name}", local)',
        'scp_cmd(ip, "/a:b/fw.bin", f"root@{ip}:/tmp/fw.bin")',
        'scp_cmd(ip, "/a/fw.bin", f"root@[{ip}]:/tmp/fw.bin")',
        'scp_cmd(ip, "/a/fw.bin", f"root@[{ip}]:/a:b/{name}")',
        'scp_cmd(ip, "/a/fw.bin", "[::1]:/x")',
        'scp_cmd(ip, "/a/fw.bin", "[a[b]c]:/x")',
        'scp_cmd(ip, f"root@[{ip}]:/a:b/{name}", "/a:b/fw.bin")',
        'scp_cmd(ip, "/a/fw.bin", f"root@{user}@{ip}:/tmp/fw.bin")',
        'scp_cmd(ip, "/a/fw.bin", "root@192.0.2.1:/tmp/fw.bin")',
        'scp_cmd(ip, "/a/fw.bin", f"root@{ip}:{remote}", key="/tmp/key", connect_timeout=5)',
        'scp_cmd(ip, src="/a/fw.bin", dst=f"root@{ip}:/x")',
    ],
)
def test_a_call_that_names_the_unit_passes(source):
    assert _copies_on_the_host(source, "x.py") == []


@pytest.mark.parametrize(
    "source",
    [
        "copy = functools.partial(scp_cmd, ip)",
        "scp = scp_cmd",
        'runner(scp_cmd, ip, "/a/fw.bin", "/tmp/fw.bin")',
        "bound = ssh_utils.scp_cmd",
        'pool.submit(scp_cmd, ip, "/a/fw.bin", "/tmp/fw.bin")',
    ],
)
def test_scp_cmd_used_as_a_value_is_flagged(source):
    assert _passed_as_a_value(source, "x.py") == ["x.py:1"]


def test_an_import_and_a_call_do_not_pass_scp_cmd_as_a_value():
    source = 'from ssh_utils import scp_cmd\nscp_cmd(ip, "/a/fw.bin", f"root@{ip}:/x")\n'
    assert _passed_as_a_value(source, "x.py") == []
    assert _copies_on_the_host(source, "x.py") == []


def test_nothing_but_a_call_is_looked_at():
    source = (
        "def scp_cmd(ip, src, dst): ...\n"
        "HINT = \"scp_cmd(ip, '/a', '/b')\"\n"
        "scp_cmd_other(ip, '/a', '/b')\n"
        "scp_cmdx(ip, '/a', '/b')\n"
    )
    assert list(_scp_cmd_calls(ast.parse(source))) == []
    assert list(_scp_cmd_values(ast.parse(source))) == []


def test_an_offender_is_named_by_the_line_its_call_starts_on():
    source = 'scp_cmd(\n    ip,\n    "/a/fw.bin",\n    "/tmp/fw.bin",\n)\n'
    assert _copies_on_the_host(source, "x.py") == ["x.py:1"]


def test_the_scan_reads_a_tree(tmp_path, monkeypatch):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "good.py").write_text('scp_cmd(ip, path, f"root@{ip}:/x")\n')
    (tmp_path / "a" / "bad.py").write_text('x = 1\nscp_cmd(ip, path, "/x")\n')
    (tmp_path / "a" / "alias.py").write_text("scp = scp_cmd\n")
    (tmp_path / "a" / "latin.py").write_bytes(
        b"# -*- coding: latin-1 -*-\n# caf\xe9\nscp_cmd(ip, path, \"/x\")\n"
    )
    (tmp_path / "a" / "bom.py").write_bytes(b'\xef\xbb\xbfscp_cmd(ip, path, f"root@{ip}:/x")\n')
    (tmp_path / "a" / "none.py").write_text("y = 2\n")
    (tmp_path / "a" / "dir.py").mkdir()
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "c.py").write_text("scp_cmd(ip, '/a', '/b')")
    monkeypatch.setattr(sys.modules[__name__], "ROOT", tmp_path)
    assert _scan() == (
        [f"a/alias.py:1: {AS_A_VALUE}", f"a/bad.py:2: {COPY_ON_HOST}", f"a/latin.py:3: {COPY_ON_HOST}"],
        {"a/alias.py", "a/bad.py", "a/bom.py", "a/good.py", "a/latin.py"},
    )


@pytest.mark.parametrize(
    "broken",
    [
        "scp_cmd(ip, '/a', '/b')\ndef broken(:\n",
        "\x00",
    ],
)
def test_the_scan_names_a_file_it_cannot_parse(tmp_path, monkeypatch, broken):
    (tmp_path / "broken.py").write_bytes(broken.encode("utf-8"))
    monkeypatch.setattr(sys.modules[__name__], "ROOT", tmp_path)
    with pytest.raises(AssertionError, match=r"broken\.py does not parse on Python \d+\.\d+"):
        _scan()


def test_every_scp_cmd_call_names_the_unit():
    offenders, files = _scan()
    assert files == FILES, (
        f"files that use scp_cmd: added {sorted(files - FILES)}, gone {sorted(FILES - files)} "
        "- read each new call, then update FILES"
    )
    assert not offenders, "scp_cmd: " + ", ".join(offenders)
