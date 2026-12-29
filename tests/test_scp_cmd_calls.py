"""Every scp names the unit, and ``scp`` is written in one place (conwrt#1099).

``scp_cmd(ip, local, remote)`` in ``scripts/ssh_utils.py`` builds the remote
operand from the address it is given, so a caller cannot leave the unit out.
That closes conwrt#1086, where the OEM install handed scp two plain paths:
``scp -O ... /a/fw.bin /tmp/fw.bin`` copies a file from one place on the host
to another, exits 0, and the caller went on to tell the unit to flash a file
nothing had put there. These tests hold the whole class:

1. the helper refuses, before anything runs, every argument scp would read
   as something else: an address that is empty or a path, a blank path, a
   path written like ``[user@]unit:path``, a file starting with ``-``, no
   file or several for a download. Each of those exits 0 after copying
   somewhere else. A v6 address is bracketed, and every option keeps its
   place;
2. ``scp_cmd`` is called, never used as a value (an alias, a ``partial``, a
   callback is called later under another name). An alias imported at a
   module's top level is followed;
3. no module under ``scripts/`` writes ``"scp"`` or ``"sftp"`` itself: every
   list, tuple or set literal, and every ``append``/``insert``, is flagged
   unless it is the helper's one statement (``ALLOWED_RAW_SCP`` is empty);
4. neither path handed to ``scp_cmd`` is written like an operand;
5. every line of a tracked shell script that says ``scp`` outside a comment
   is in the reviewed ``SHELL_SCP_LINES``, as ``(path, text)`` — except a
   line that is one ``echo``/``printf``, which writes the word and cannot run
   it (conwrt#1470). A new line, or an edited one, is red until it is read
   and added.

The argv each site hands to ``subprocess.run`` is pinned in
``tests/test_scp_site_argv.py``.

Not caught. A second agent tried to get past each rule, twice (2026-12-13);
what still gets through:

- a command list changed after ``scp_cmd`` returns (``cmd[-1] = "/tmp/x"``),
  text built at run time, ``getattr(module, "scp_cmd")``, ``eval``;
- ``scp_cmd`` reached through a wrapper (``copy = lambda *a: scp_cmd(*a)``)
  or a dict lookup (``ssh_utils.__dict__["scp_cmd"]``), so no call is seen;
  an alias imported inside a function, or re-exported under another name,
  is not followed. An address that is a strange word (``a b``, ``[::1``) is
  passed on, and ssh then fails to reach it: loud, not a copy on this host;
- ``options=`` is the site's own: a dangling option there is the site's bug;
- a name bound to ``"scp"`` outside a list (``TOOL = "scp"``; ``{"cmd":
  "scp"}``), the word assembled (``"s" + "cp"``), a shell command in a
  string (``shell=True``, ``os.system``, ``shlex.split``), a Python file
  without a ``.py`` name. Any statement listed in ``ALLOWED_RAW_SCP`` keeps
  its text wherever it is moved or wrapped. A file that is really called
  ``scp`` or ``sftp`` is
  flagged like the command, and has to be listed with a word why;
- a path built as an operand by interpolation alone (``f"{operand}"``),
  concatenation, ``%``, ``.format()``, ``str()`` or ``Path()``, or through
  ``*args``/``**kwargs``. The helper refuses such a path when it is run;
- in a shell script: a word broken up (``s\\cp``, ``"s"cp``), a command held
  in a variable (``$SCP_CMD``), a line that starts inside a quoted string or
  a ``$( )`` that spans lines, and a script that is not tracked. A message
  that is one ``echo``/``printf`` is not reviewed at all — it cannot run its
  arguments — while the same word inside a string handed to ``sh -c``,
  ``eval`` or ``ssh`` is, because that line is not one of those two.
"""
from __future__ import annotations

import ast
import re
import subprocess
import sys
import tokenize
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[1]
ROOT = REPO / "scripts"
sys.path.insert(0, str(ROOT))

import ssh_utils
from ssh_utils import DROPBEAR_SSH_OPTIONS, scp_cmd, scp_operand, scp_user_at

SKIP_DIRS = {"__pycache__"}
HELPER = "ssh_utils.py"
AS_A_VALUE = "scp_cmd used as a value"
OPERAND_IN_PATH = "path handed to scp_cmd is written as an operand"
VALUE = "X"
UNIT = "192.0.2.10"
V6 = "fe80::7ac5:7dff:fe13:919c%enp2s0.999"
# The one statement under scripts/ that may write "scp": the helper's own.
THE_SCP_LINE = 'return [*prefix, "scp", *options, *([operand, *here] if from_remote else [*here, operand])]'
# Every Python site under scripts/ goes through ssh_utils.scp_cmd (conwrt#1099).
ALLOWED_RAW_SCP: set[tuple[str, str]] = set()
# Statement used only by TestRule3ScpIsWrittenOnce's self-test of whole-statement
# and count matching when an allowlist entry is present.
_EXAMPLE_ALLOWED_RAW_SCP = (
    "x.py",
    'scp = subprocess.run( ["scp", "-O", *_SSH_OPTS, artifact, f"{scp_target}:/tmp/{remote_name}"], '
    "capture_output=True, text=True, timeout=timeout, check=False)",
)
SHELL_SCP_LINES = {
    ("conwrt-flash.sh",
     "run scp -O \"${SSH_OPTS[@]}\" \"$FIRMWARE\" \"$SSH_USER@$ROUTER_IP:$REMOTE_IPK\""),
    ("recipes/asus/lyra-map-ac2200/flash-openwrt.sh",
     "SCP_CMD=\"scp -O $SSH_OPTS\""),
    ("recipes/asus/lyra-map-ac2200/flash-openwrt.sh",
     "SCP_CMD=\"sshpass -p '${PASSWORD}' scp -O $SSH_OPTS\""),
    ("recipes/asus/lyra-map-ac2200/flash-openwrt.sh",
     "die \"File not found on device after SCP. Stock firmware /tmp may be full.\""),
    ("recipes/asus/lyra-map-ac2200/flash-openwrt.sh",
     "eval \"$SCP_CMD\" \"$INITRAMFS\" \"${USERNAME}@${TARGET_IP}:/tmp/${INITRAMFS_BASENAME}\" || die \"SCP failed\""),
    ("recipes/asus/lyra-map-ac2200/flash-openwrt.sh",
     "eval \"$SCP_CMD\" \"$INITRAMFS\" \"${USERNAME}@${TARGET_IP}:/tmp/initramfs.itb\" || die \"SCP failed (short name too)\""),
    ("recipes/asus/lyra-map-ac2200/flash-openwrt.sh",
     "scp -O $SSH_OPTS \"$SYSUPGRADE\" \"root@${OPENWRT_IP}:/tmp/${SYSUPGRADE_BASENAME}\" || die \"SCP sysupgrade failed\""),
    ("recipes/asus/lyra-map-ac2200/flash-openwrt.sh",
     "warn \"SCP reported success but file not found on device — retrying with short filename...\""),
    ("recipes/linksys-mx4200/flash-openwrt.sh",
     "scp -O -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \"$FIRMWARE_FILE\" \"root@${TARGET_IP}:/tmp/openwrt-factory.bin\" || die \"SCP transfer failed\""),
    ("scripts/conwrt-lite/conwrt-lite.sh",
     "echo \"scp bundle failed\" >&2; return 1;"),
    ("scripts/conwrt-lite/conwrt-lite.sh",
     "echo \"scp image failed\" >&2; return 1;"),
    ("scripts/conwrt-lite/conwrt-lite.sh",
     "echo \"scp tftp binary failed\" >&2; return 1;"),
    ("scripts/conwrt-lite/conwrt-lite.sh",
     "scp $_CONWRT_SSH_OPTS -O \"$_bundle\" \"${_remote}:/tmp/conwrt-lite.tar.gz\" || {"),
    ("scripts/conwrt-lite/conwrt-lite.sh",
     "scp $_CONWRT_SSH_OPTS -O \"$_image\" \"${_remote}:/tmp/${_image_name}\" || {"),
    ("scripts/conwrt-lite/conwrt-lite.sh",
     "scp $_CONWRT_SSH_OPTS -O \"$_tftp_bin\" \"${_remote}:/tmp/${_tftp_name}\" || {"),
    ("scripts/conwrt-lite/lib/flash.sh",
     "echo \"scp cfg1 failed\" >&2; return 1;"),
    ("scripts/conwrt-lite/lib/flash.sh",
     "echo \"scp kmod failed\" >&2; return 1;"),
    ("scripts/conwrt-lite/lib/flash.sh",
     "scp $_CONWRT_SSH_OPTS -O \"$_cfg1_bin\" \"root@${_device_ip}:/tmp/$_cfg1_name\" || {"),
    ("scripts/conwrt-lite/lib/flash.sh",
     "scp $_CONWRT_SSH_OPTS -O \"$_image_path\" \"root@${_device_ip}:/tmp/$_image_name\" || {"),
    ("scripts/conwrt-lite/lib/flash.sh",
     "scp $_CONWRT_SSH_OPTS -O \"$_kmod_ipk\" \"root@${_device_ip}:/tmp/$_kmod_name\" || {"),
    ("scripts/conwrt-lite/lib/flash.sh",
     "scp $_CONWRT_SSH_OPTS -O \"$_overlay_path\" \"root@${_device_ip}:/tmp/$_overlay_name\" || {"),
    ("scripts/conwrt-lite/lib/stock_ssh.sh",
     "echo \"scp cfg1 binary failed\" >&2; return 1;"),
    ("scripts/conwrt-lite/lib/stock_ssh.sh",
     "sshpass -p \"$_CONWRT_STOCK_PASSWORD\" scp $_CONWRT_STOCK_SSH_OPTS -O \"$_cfg1_bin\" \"admin@${_ip}:/tmp/$_bin_name\" || {"),
    ("scripts/conwrt-openwrt-install.sh",
     "scp -O -r \"$SCRIPT_DIR/\" \"$REMOTE:$INSTALL_DIR/scripts/\""),
    ("scripts/conwrt-openwrt-install.sh",
     "scp -O -r \"$SCRIPT_DIR/../models/\" \"$REMOTE:$INSTALL_DIR/models/\""),
    ("scripts/gs1900-bench-arm.sh",
     "scp -O -q \"$FIT_PATH\" \"$SWITCH:$STAGE_DST\" || die \"scp of FIT failed (dropbear needs -O)\""),
    ("scripts/mac-lifeline-guard.sh",
     "if scp -O -q \"$FIT_LOCAL\" \"$SWITCH:$FIT_REMOTE\"; then"),
    ("scripts/mac-lifeline-guard.sh",
     "log \"RESTAGE FAILED — md5 $GOT2 after scp; manual intervention\""),
    ("scripts/mac-lifeline-guard.sh",
     "log \"scp failed — check Mac image copy at $FIT_LOCAL\""),
}


# --------------------------------------------------------------- scp's rule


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


READS_AS_UNIT = [
    "root@192.0.2.1:/tmp/fw.bin",
    "root@192.0.2.1:/a:b/name",
    "root@[fe80::1]:/tmp/fw.bin",
    "root@[fe80::1]:/a:b/name",
    "root@[fe80::7ac5:7dff:fe13:919c%enp2s0.999]:/x",
    "[::1]:/x",
    "[a[b]c]:/x",
    "root@192.0.2.1:/a:b/name",
    "exporter.example:~/labgrid.yaml",
]
READS_AS_A_FILE_ON_THIS_HOST = [
    "/tmp/fw.bin",
    "/a/fw.bin",
    "./a:b",
    ":/tmp/fw.bin",
    "root@[fd00::1:/x",
    "[a:/x",
    "[root@b:/x",
    "root@/tmp/fw.bin:/x",
]


# ------------------------------------------------------------ 1. the helper


class TestTheHelper:
    def test_the_operand_comes_from_the_address(self):
        assert scp_operand(UNIT, "/tmp/fw.bin") == f"root@{UNIT}:/tmp/fw.bin"
        assert scp_cmd(UNIT, "/a/fw.bin", "/tmp/fw.bin")[-1] == f"root@{UNIT}:/tmp/fw.bin"

    @pytest.mark.parametrize("address", [V6, "fe80::1", f"root@{V6}", f"[{V6}]", "[fe80::1]"])
    def test_a_v6_address_is_bracketed_and_read_as_a_unit(self, address):
        operand = scp_operand(address, "/tmp/fw.bin")
        assert operand.endswith(f"]:/tmp/fw.bin") and operand.count("[") == operand.count("]") == 1
        assert _scp_reads_a_unit(operand), operand

    @pytest.mark.parametrize("address", [UNIT, V6, "unit.example"])
    def test_the_login_can_be_another_user_or_none(self, address):
        assert scp_operand(address, "/x", user="admin") == scp_user_at(address, "admin") + ":/x"
        bare = scp_operand(address, "/x", user=None)
        assert bare == f"{ssh_utils._scp_host(address)}:/x" and "@" not in bare
        assert _scp_reads_a_unit(bare), bare

    @pytest.mark.parametrize(
        "address", ["", "   ", None, "/tmp/fw.bin", "a/b", "../unit", "[", "[unit", "[/unit"]
    )
    def test_an_address_scp_would_not_read_as_a_unit_is_refused(self, address):
        """Before anything runs: ``scp -O a b`` with two local names exits 0.

        ``[/unit`` is the worst one: scp opens bracket mode at the ``[`` and
        meets ``/`` before any ``]:``, so it would read a file on this host.
        """
        with pytest.raises(ValueError, match="scp"):
            scp_operand(address, "/tmp/fw.bin")
        with pytest.raises(ValueError, match="scp"):
            scp_cmd(address, "/a/fw.bin", "/tmp/fw.bin")

    def test_nothing_to_copy_and_no_path_on_the_unit_are_refused(self):
        """``scp root@unit:/x`` alone downloads the unit's file to this host."""
        with pytest.raises(ValueError, match="nothing is given"):
            scp_cmd(UNIT, [], "/tmp/fw.bin")
        with pytest.raises(ValueError, match="not a string"):
            scp_cmd(UNIT, "/a/fw.bin", None)
        with pytest.raises(TypeError, match="one path or a list of paths"):
            scp_cmd(UNIT, None, "/tmp/fw.bin")
        with pytest.raises(TypeError, match="not a string"):
            scp_cmd(UNIT, [b"/a/fw.bin"], "/tmp/fw.bin")

    @pytest.mark.parametrize(
        "local, remote, from_remote, why",
        [
            (["/a/src", "/a/dir"], "/tmp/r", True, "one path on this host"),
            ("root@192.0.2.20:/a", "/tmp/x", False, "would not touch this host"),
            ("a:b.bin", "/tmp/x", True, "would not touch this host"),
            ("-q", "/tmp/x", False, "as an option"),
            (["/a/fw.bin", "-i"], "/tmp/x", False, "as an option"),
            ("", "/tmp/x", True, "is blank"),
        ],
    )
    def test_a_file_that_scp_would_read_as_something_else_is_refused(self, local, remote, from_remote, why):
        """Each would have made another copy, or none, and exited 0."""
        with pytest.raises(ValueError, match=why):
            scp_cmd(UNIT, local, remote, from_remote=from_remote)

    @pytest.mark.parametrize("path", ["   ", f"root@{UNIT}:/x", "unit.example:/x", "[fe80::1]:/x", "a:b.bin"])
    def test_a_path_on_the_unit_must_be_a_path(self, path):
        """A blank one copies into the home directory. One written like an
        operand puts the file on the unit under that literal name."""
        with pytest.raises(ValueError):
            scp_cmd(UNIT, "/a/fw.bin", path)

    def test_a_name_with_a_colon_takes_a_slash_in_front(self):
        assert scp_cmd(UNIT, "/a/fw.bin", "./a:b.bin", options=["-q"]) == [
            "scp", "-q", "/a/fw.bin", f"root@{UNIT}:./a:b.bin",
        ]

    def test_an_address_that_would_be_an_option_is_refused(self):
        with pytest.raises(ValueError, match="as an option"):
            scp_cmd("-", "/a/fw.bin", "/x", user=None)

    def test_a_file_this_host_may_have_under_a_strange_name_is_found(self):
        """/tmp/a:b and ./a:b are files here: scp reads the slash first."""
        assert scp_cmd(UNIT, "/tmp/a:b/fw.bin", "./a:b.bin", options=["-q"]) == [
            "scp", "-q", "/tmp/a:b/fw.bin", f"root@{UNIT}:./a:b.bin",
        ]

    def test_a_path_object_is_a_path(self):
        assert scp_cmd(UNIT, Path("/a/fw.bin"), Path("/tmp/x"), options=["-q"]) == [
            "scp", "-q", "/a/fw.bin", f"root@{UNIT}:/tmp/x",
        ]

    @pytest.mark.parametrize("text", READS_AS_UNIT + READS_AS_A_FILE_ON_THIS_HOST)
    def test_the_helpers_own_copy_of_the_rule_matches_the_one_checked_against_scp(self, text):
        assert ssh_utils._scp_reads_a_unit(text) == _scp_reads_a_unit(text), text

    def test_what_the_helper_writes_is_always_read_as_a_unit(self):
        """The control for the refusals: nothing that passes is read as a file."""
        for address in [UNIT, V6, "fe80::1", f"admin@{V6}", "[fe80::1]", "unit.example"]:
            for user in ["root", "admin", None]:
                assert _scp_reads_a_unit(scp_operand(address, "/a:b/name", user))

    def test_the_default_options_keep_their_order(self):
        assert scp_cmd(UNIT, "/a/fw.bin", "/tmp/fw.bin") == [
            "scp", "-O", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
            "/a/fw.bin", f"root@{UNIT}:/tmp/fw.bin",
        ]

    def test_every_knob_keeps_its_place(self):
        assert scp_cmd(UNIT, "/a/fw.bin", "/tmp/fw.bin", key="/tmp/key", connect_timeout=15,
                       dropbear_target=True, port=2322) == [
            "scp", "-O", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", *DROPBEAR_SSH_OPTIONS,
            "-P", "2322", "-i", "/tmp/key", "/a/fw.bin", f"root@{UNIT}:/tmp/fw.bin",
        ]

    def test_a_site_keeps_its_own_options_prefix_login_and_direction(self):
        assert scp_cmd(UNIT, "/local", "/remote", from_remote=True, user="admin",
                       prefix=["sshpass", "-p", "pw"], options=["-q"]) == [
            "sshpass", "-p", "pw", "scp", "-q", f"admin@{UNIT}:/remote", "/local",
        ]
        assert scp_cmd(UNIT, ["/a", "/b"], "/dir/") == [
            "scp", "-O", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "/a", "/b", f"root@{UNIT}:/dir/",
        ]


# ---------------------------------------------------------- the source scan


COPY_TOOLS = ("scp", "sftp")


def _scp_cmd_names(tree: ast.AST) -> set[str]:
    """scp_cmd, and every name a module imports it as at its top level.

    An alias imported inside a function is not followed: a name so bound
    is not the same name elsewhere in the module.
    """
    names = {"scp_cmd"}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            names.update(a.asname for a in node.names if a.name == "scp_cmd" and a.asname)
        elif isinstance(node, ast.Import):
            names.update(a.asname for a in node.names if a.name.endswith(".scp_cmd") and a.asname)
    return names


def _is_scp_cmd(node: ast.AST, names: set[str]) -> bool:
    """A scp_cmd name, bare or through a module."""
    return (isinstance(node, ast.Name) and node.id in names) or (
        isinstance(node, ast.Attribute) and node.attr == "scp_cmd"
    )


def _scp_cmd_calls(tree: ast.AST, names: set[str]) -> Iterator[ast.Call]:
    """Every call of scp_cmd in the tree."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _is_scp_cmd(node.func, names):
            yield node


def _scp_cmd_values(tree: ast.AST, names: set[str]) -> Iterator[ast.expr]:
    """Every scp_cmd that is used as a value instead of called."""
    called = {id(call.func) for call in _scp_cmd_calls(tree, names)}
    for node in ast.walk(tree):
        if isinstance(node, ast.expr) and _is_scp_cmd(node, names) and id(node) not in called:
            yield node


def _is_scp_text(node: ast.AST) -> bool:
    """``"scp"`` or ``"sftp"``, bare or as an absolute path.

    An f-string without a placeholder is that constant too.
    """
    if isinstance(node, ast.JoinedStr) and not any(isinstance(p, ast.FormattedValue) for p in node.values):
        node = ast.Constant(value="".join(part.value for part in node.values))
    return (
        isinstance(node, ast.Constant) and isinstance(node.value, str)
        and node.value.rsplit("/", 1)[-1] in COPY_TOOLS
    )


def _raw_scp_sites(tree: ast.AST) -> Iterator[ast.expr]:
    """Every ``"scp"`` written by hand: in a list, tuple or set, or appended."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            yield from (element for element in node.elts if _is_scp_text(element))
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr in ("append", "insert")):
            yield from (argument for argument in node.args if _is_scp_text(argument))


def _holds(statement: ast.stmt, node: ast.AST) -> bool:
    """Whether the statement's lines span the node's."""
    return ((statement.lineno, statement.col_offset) <= (node.lineno, node.col_offset)
            and (node.end_lineno, node.end_col_offset) <= (statement.end_lineno, statement.end_col_offset))


def _site_text(tree: ast.AST, lines: list[str], node: ast.expr) -> str:
    """The smallest statement around the site, its whitespace collapsed.

    The whole statement, so re-indenting it is not a change, while a second
    line with the same first line is another site, and a changed line after
    the first is a change.
    """
    holders = [statement for statement in ast.walk(tree)
               if isinstance(statement, ast.stmt) and _holds(statement, node)]
    if not holders:  # a decorator's argument: above every statement's line
        return lines[node.lineno - 1].strip()
    best = min(holders, key=_span)
    return " ".join(" ".join(lines[best.lineno - 1: best.end_lineno]).split())


def _span(statement: ast.stmt) -> tuple[int, int]:
    return ((statement.end_lineno or 0) - statement.lineno, statement.end_col_offset or 0)


def _paths_of(call: ast.Call) -> list[ast.expr | None]:
    """The two paths a scp_cmd call is given: positional, or by name."""
    positional = list(call.args[1:3])
    named = {keyword.arg: keyword.value for keyword in call.keywords if keyword.arg}
    return [named.get("local", positional[0] if positional else None),
            named.get("remote", positional[1] if len(positional) > 1 else None)]


def _text(node: ast.expr | None) -> str | None:
    """The string a path becomes, each interpolated value replaced by VALUE.

    None when the path is not a string expression, so it cannot be read.
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(
            VALUE if isinstance(part, ast.FormattedValue) else part.value for part in node.values
        )
    return None


def _writes_an_operand(node: ast.expr | None) -> bool:
    """A path written as ``[user@]unit:path``.

    With the unit added in front it would name a file on the unit that is
    itself called ``root@<unit>:...``, or a second unit. It is told from a
    file name on the unit by what stands before the colon: a login, an
    interpolated value, an address, brackets. ``log_12:30:00.txt`` has none
    of these and is a file name.
    """
    text = _text(node)
    if text is None or not _scp_reads_a_unit(text):
        return False
    host = text.split(":", 1)[0]
    return (
        "@" in text or host == VALUE or host.startswith("[")
        or ("." in host and all(char.isdigit() or char == "." for char in host))
    )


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


def _scan_tree(tree: ast.AST, where: str, lines: list[str]) -> SimpleNamespace:
    """One module: scp_cmd used as a value (``where:line``), every raw
    ``"scp"`` (``where``, the line's text), and scp_cmd calls given an operand."""
    as_a_value: list[str] = []
    raw: list[tuple[str, str]] = []
    operand: list[str] = []
    names = _scp_cmd_names(tree)
    as_a_value += [f"{where}:{node.lineno}: {AS_A_VALUE}" for node in _scp_cmd_values(tree, names)]
    raw += [(where, _site_text(tree, lines, node)) for node in _raw_scp_sites(tree)]
    for call in _scp_cmd_calls(tree, names):
        if any(_writes_an_operand(side) for side in _paths_of(call)):
            operand.append(f"{where}:{call.lineno}: {OPERAND_IN_PATH}")
    return SimpleNamespace(as_a_value=as_a_value, raw=raw, operand=operand)


def _python_from(source: str, where: str = "x.py") -> SimpleNamespace:
    """The scan over one snippet."""
    return _scan_tree(ast.parse(source), where, source.splitlines())


def _scan_python(root: Path | None = None) -> SimpleNamespace:
    """The scan over every module under ``scripts/``."""
    root = root or ROOT
    whole = SimpleNamespace(as_a_value=[], raw=[], operand=[])
    for path in sorted(root.rglob("*.py")):
        if SKIP_DIRS & set(path.parts) or not path.is_file():
            continue
        where = str(path.relative_to(root)).replace("\\", "/")
        with tokenize.open(path) as source:  # honours a coding cookie, as the parse does
            lines = source.read().splitlines()
        one = _scan_tree(_parse(path), where, lines)
        whole.as_a_value += one.as_a_value
        whole.raw += one.raw
        whole.operand += one.operand
    return whole


# -------------------------------------------------------- 5. shell scripts

# The word in any case, alone: "scp", "/usr/bin/scp", "SCP failed"; not "scp_cmd".
SCP_TOKEN = re.compile(r"(?<![A-Za-z0-9_])scp(?![A-Za-z0-9_])", re.IGNORECASE)

# The shell builtins that write their arguments and cannot run them. A line
# that is one of these is a message, whatever it names (conwrt#1470).
WRITING_BUILTINS = ("echo", "printf")


def _writes_the_word_only(command: str) -> bool:
    """The whole line is one ``echo``/``printf``, so nothing on it runs.

    conwrt#1470: an operator-facing message that names a transfer is not a
    transfer, and making a shell script's prose a review entry is a tax on
    every new message. Read from the line's first word — only these two
    builtins are known to write their arguments. One unquoted separator,
    pipe, bracket, backtick or ``$(`` after it means another command is on
    the line, and the line is a review entry again, because the word on it
    may be what runs.
    """
    word = re.match(r"\s*([^\s;&|()`]+)", command)
    if not word or word.group(1) not in WRITING_BUILTINS:
        return False
    rest = command[word.end():]
    quote = ""
    i = 0
    while i < len(rest):
        char = rest[i]
        if quote:
            if quote == '"' and char == "\\":
                i += 2
                continue
            if char == quote:
                quote = ""
            elif quote == '"' and char == "$" and rest[i + 1 : i + 2] == "(":
                return False  # a command substitution inside the message
            i += 1
            continue
        if char in "\"'":
            quote = char
        elif char == "\\":
            i += 2
            continue
        elif char in "`;|()":
            return False
        elif char == "&":
            # >&2, <&0 and &> are redirects, not a second command
            if rest[i - 1 : i] in (">", "<") or rest[i + 1 : i + 2] == ">":
                i += 1
                continue
            return False
        elif char == "$" and rest[i + 1 : i + 2] == "(":
            return False
        i += 1
    return True


def _scp_lines(text: str) -> list[str]:
    """Every line of a shell script that says ``scp`` outside a comment.

    A backslash-newline is deleted, as the shell deletes it, so a word cut
    in two by one is found whole. A comment is dropped
    line by line: the shell does not continue a comment over a backslash, so
    what follows one is a command of its own. What comes back is the
    command with its whitespace collapsed, so re-indenting it is not a
    change, and any other edit is.

    A line that is one ``echo``/``printf`` is left out: it writes the word
    and cannot run it (conwrt#1470).
    """
    found = []

    def note(command: str) -> None:
        if SCP_TOKEN.search(command) and not _writes_the_word_only(command):
            found.append(" ".join(command.split()))

    carried = ""
    for line in text.splitlines():
        if carried and line.strip().startswith("#"):
            # A comment ends the continued command where it stands.
            note(carried)
            carried = ""
        if line.strip().startswith("#") and not carried:
            continue
        raw = line.rstrip("\r\n")
        backslashes = len(raw) - len(raw.rstrip("\\"))
        if backslashes % 2:  # an odd number: the last one continues the line
            carried += raw[:-1]
            continue
        note(carried + raw)
        carried = ""
    note(carried)
    return found


def _shell_scp_lines() -> set[tuple[str, str]]:
    """``(path, text)`` of every scp line in the tracked shell scripts."""
    listed = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z", "--", "*.sh"],
                            capture_output=True, text=True, check=True).stdout
    found = set()
    for name in listed.split("\0"):
        if name:
            text = (REPO / name).read_bytes().decode("utf-8", "replace")
            found.update((name, line) for line in _scp_lines(text))
    return found


# ------------------------------------------------------------------ the tests


class TestRule2ScpCmdIsCalled:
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
    def test_used_as_a_value_is_flagged(self, source):
        assert _python_from(source).as_a_value == [f"x.py:1: {AS_A_VALUE}"]

    @pytest.mark.parametrize(
        "source, uses",
        [
            ("from ssh_utils import scp_cmd as copy\ncopy = copy\n", 2),
            ("import ssh_utils.scp_cmd as put\nrunner = put\n", 1),
            ("from ssh_utils import scp_cmd as copy\ncopy = functools.partial(copy, ip)\n", 2),
        ],
    )
    def test_under_an_import_alias_it_is_still_scp_cmd(self, source, uses):
        # Once per use as a value: both sides of ``copy = copy``.
        assert _python_from(source).as_a_value == [f"x.py:2: {AS_A_VALUE}"] * uses

    @pytest.mark.parametrize(
        "source",
        [
            'from ssh_utils import scp_cmd\nscp_cmd(ip, "/a/fw.bin", "/tmp/fw.bin")\n',
            'scp_cmd(ip, "/a/fw.bin", "/tmp/fw.bin", key="/tmp/key", from_remote=True)\n',
            "def scp_cmd(ip, local, remote): ...\n",
            "scp_cmd_other(ip, '/a', '/b')\nscp_cmdx(ip, '/a', '/b')\n",
            'HINT = "scp_cmd(ip, /a, /b)"\n',
            "ssh_utils.scp_cmd(ip, '/a', '/b')\n",
            "from ssh_utils import scp_cmd as copy\ncopy(ip, '/a', '/b')\n",
            "from ssh_utils import run_ssh as copy\ncopy = copy\n",
            "from conwrt.extreme import other_scp_cmd as copy\ncopy = copy\n",
        ],
    )
    def test_a_call_an_import_and_a_lookalike_pass(self, source):
        assert _python_from(source).as_a_value == []

    def test_an_offender_is_named_by_the_line_it_is_on(self):
        assert _python_from("x = 1\n\nalias = ssh_utils.scp_cmd\n").as_a_value == [
            f"x.py:3: {AS_A_VALUE}"
        ]

    def test_an_alias_imported_inside_a_function_is_not_followed(self):
        """So the same name elsewhere in the module is left alone. Known gap:
        the alias is followed only at a module's top level."""
        source = (
            "import copy\n"
            "def f():\n"
            "    from ssh_utils import scp_cmd as copy\n"
            "    return copy\n"
            "x = copy.deepcopy(y)\n"
        )
        assert _python_from(source).as_a_value == []

    def test_scp_cmd_is_never_a_value(self):
        assert _scan_python().as_a_value == []


class TestRule3ScpIsWrittenOnce:
    @pytest.mark.parametrize(
        "source",
        [
            '["scp", "-O", a, b]',
            '("scp", "-O")',
            '{"scp", "ssh"}',
            '[sshpass, "-p", pw, "scp", "-O", a, b]',
            'cmd = ["-q"]\ncmd += ["scp"]\n',
            "cmd.append('scp')",
            "cmd.insert(0, 'scp')",
            'cmd = ["-O"] + ["scp", "-O"]',
            "argv = [\n    'scp',\n]\n",
            '["/usr/bin/scp", "-O", a, b]',
            '["sftp", "-P", "22", a, b]',
            'cmd.append("/usr/bin/sftp")',
            'cmd = [f"scp", "-O", a, b]',
            'run = subprocess.run\nrun(["ssh", "sftp"])\n',
        ],
    )
    def test_written_by_hand_is_flagged(self, source):
        assert len(_python_from(source).raw) == 1

    @pytest.mark.parametrize(
        "source",
        [
            'run_ssh(ip, "ls")\n',
            'log("scp -O is used (stock firmware has no sftp-server)")\n',
            'if cmd[0] == "scp":\n    return\n',
            'TOOLS = ("ssh", "rsync")\n',
            'cmd = ["scp ", "-O", a, b]\n',
            'cmd = [b"scp", b"-O", a, b]\n',
            "cmd.append('-O')\nother.append(scp)\n",
            'scp_cmd(ip, "/a/fw.bin", "/tmp/fw.bin")\n',
        ],
    )
    def test_what_is_not_a_command_is_not_flagged(self, source):
        assert _python_from(source).raw == []

    def test_a_site_is_reported_as_its_whole_statement(self):
        source = 'def f():\n    argv = [sshpass, "scp", "-O", a]\n'
        assert _python_from(source).raw == [("x.py", 'argv = [sshpass, "scp", "-O", a]')]

    def test_a_statement_split_over_lines_is_one_entry(self):
        source = (
            "scp = subprocess.run(\n"
            '    ["scp", "-O", *_SSH_OPTS, artifact,\n'
            '     "root@192.0.2.1:/tmp/x"],\n'
            "    capture_output=True, check=False)\n"
        )
        assert _python_from(source).raw == [(
            "x.py",
            'scp = subprocess.run( ["scp", "-O", *_SSH_OPTS, artifact, "root@192.0.2.1:/tmp/x"], '
            "capture_output=True, check=False)",
        )]

    def test_only_the_helper_writes_scp(self):
        seen = _scan_python()
        assert Counter(text for where, text in seen.raw if where == HELPER) == Counter({THE_SCP_LINE: 1})
        assert ALLOWED_RAW_SCP == set(), "no raw scp site under scripts/ should remain allowlisted"
        rest = Counter((where, text) for where, text in seen.raw if where != HELPER)
        assert rest == Counter(), (
            f"scp written by hand under scripts/: {sorted(rest.elements())} - "
            "build the command with ssh_utils.scp_cmd(ip, local, remote, ...)"
        )

    def test_a_copy_of_the_allowed_statement_is_a_second_site_and_is_still_red(self):
        where, allowed = _EXAMPLE_ALLOWED_RAW_SCP
        allowlist = Counter({_EXAMPLE_ALLOWED_RAW_SCP: 1})
        # The control: the allowed statement, alone, is the one allowed site.
        assert Counter(_python_from(allowed + "\n", where).raw) == allowlist
        # Word for word twice is two sites, not one.
        assert Counter(_python_from(allowed + "\n" + allowed + "\n", where).raw) != allowlist
        # The same first line, another destination on the second.
        edited = allowed.replace('f"{scp_target}:/tmp/{remote_name}"', '"/tmp/elsewhere"')
        assert edited != allowed
        assert Counter(_python_from(edited + "\n", where).raw) != allowlist


class TestRule4PathsArePaths:
    @pytest.mark.parametrize(
        "source",
        [
            'scp_cmd(ip, "/a/fw.bin", f"root@{ip}:/x")',
            'scp_cmd(ip, "/a/fw.bin", "root@192.0.2.1:/x")',
            'scp_cmd(ip, f"root@{ip}:/x", "/a/fw.bin")',
            'scp_cmd(ip, local=f"root@{ip}:/x", remote="/a")',
            'scp_cmd(ip, "/a", remote="root@[fe80::1]:/x", from_remote=True)',
            'scp_cmd(ip, "/a", "192.0.2.1:/x")',
            'scp_cmd(ip, "/a", "[fe80::1]:/x")',
            'scp_cmd(ip, "/a", f"{ip}:/x")',
            # A name with a colon built from two values looks the same as
            # f"{ip}:/x". It is flagged; the helper takes ./ in front.
            'scp_cmd(ip, "/a/fw.bin", f"{mac}:{tag}.bin")',
            'from ssh_utils import scp_cmd as copy\ncopy(ip, "/a", f"root@{ip}:/x")',
        ],
    )
    def test_a_path_written_as_an_operand_is_flagged(self, source):
        line = source.count("\n") + 1
        assert _python_from(source).operand == [f"x.py:{line}: {OPERAND_IN_PATH}"]

    @pytest.mark.parametrize(
        "source",
        [
            'scp_cmd(ip, "/a/fw.bin", "/tmp/fw.bin")',
            'scp_cmd(ip, "/a/fw.bin", f"/tmp/{name}")',
            "scp_cmd(ip, local, remote)",
            'scp_cmd(ip, "/tmp/root@host/fw.bin", "/a", from_remote=True)',
            'scp_cmd(ip, "a@b/fw.bin", "/tmp/fw.bin")',
            'scp_cmd(ip, ["/a", "/b"], "/dir/", options=["-q"])',
            'scp_cmd(ip, "fw.bin", "~/x", from_remote=True)',
            'scp_cmd(ip, "/a:/b/fw.bin", "/tmp/fw.bin")',
            'scp_cmd(ip, "/a/fw.bin", "a:b.bin")',
            'scp_cmd(ip, "/a/fw.bin", "log_12:30:00.txt")',
            'scp_cmd(ip, "/a/fw.bin", "00:11:22:33:44:55.bin")',
            'scp_cmd(ip, "/a/fw.bin", "unit.example:/x")',
        ],
    )
    def test_a_path_passes(self, source):
        assert _python_from(source).operand == []

    def test_no_path_handed_to_scp_cmd_is_an_operand(self):
        assert _scan_python().operand == []


class TestRule5ShellScripts:
    @pytest.mark.parametrize(
        "text, expected",
        [
            ("scp -O a root@192.0.2.10:/x\n", ["scp -O a root@192.0.2.10:/x"]),
            ('    sshpass -p "$PW" scp -O a root@192.0.2.10:/x  \n',
             ['sshpass -p "$PW" scp -O a root@192.0.2.10:/x']),
            ("run scp -O a b", ["run scp -O a b"]),
            ("SCP_CMD=\"sshpass -p '${PASSWORD}' scp -O $SSH_OPTS\"\n",
             ["SCP_CMD=\"sshpass -p '${PASSWORD}' scp -O $SSH_OPTS\""]),
            ('eval "$SCP_CMD" "$INITRAMFS" "${USERNAME}@${TARGET_IP}:/tmp/itb" || die "SCP failed"\n',
             ['eval "$SCP_CMD" "$INITRAMFS" "${USERNAME}@${TARGET_IP}:/tmp/itb" || die "SCP failed"']),
            ("sudo scp a b\n", ["sudo scp a b"]),
            ("timeout 30 scp a b\n", ["timeout 30 scp a b"]),
            ("/usr/bin/scp a b\n", ["/usr/bin/scp a b"]),
            ('echo "scp bundle failed" >&2; return 1;\n', ['echo "scp bundle failed" >&2; return 1;']),
            ("if scp -O -q a b; then\n", ["if scp -O -q a b; then"]),
            # The shell does not continue a comment over a backslash: the
            # next line is a command of its own.
            ("# see the unit \\\nscp -O a b\n", ["scp -O a b"]),
            ("# see the unit \\\r\nscp -O a b\r\n", ["scp -O a b"]),
            ("scp -O a \\\r\n  b\r\n", ["scp -O a b"]),
            # The shell deletes the backslash-newline: this is one word.
            ("s\\\ncp -O a b\n", ["scp -O a b"]),
            ('"s\\\ncp" -O a b\n', ['"scp" -O a b']),
        ],
    )
    def test_every_line_that_says_scp_is_found(self, text, expected):
        assert _scp_lines(text) == expected

    @pytest.mark.parametrize(
        "text, expected",
        [
            # A backslash before a space is not a continuation: the next
            # line is a command of its own.
            ("echo hi \\   \nscp -O a b\n", ["scp -O a b"]),
            ("echo hi \\\t\nscp -O a b\n", ["scp -O a b"]),
            # An even number of backslashes is literal: not a continuation.
            ("echo hi \\\\\nscp -O a b\n", ["scp -O a b"]),
            # An odd number of three: the last one continues the line.
            # Still a review entry after the join: only an echo/printf
            # line is a message (conwrt#1470), and this one is not.
            ("run hi \\\\\\\nscp -O a b\n", ["run hi \\\\scp -O a b"]),
        ],
    )
    def test_the_join_follows_the_shell(self, text, expected):
        assert _scp_lines(text) == expected

    @pytest.mark.parametrize(
        "text",
        [
            "# scp -O is used (stock firmware has no sftp-server)\n",
            "  #   scp nr7101-esim-gates.sh root@<router>:/tmp/\n",
            "#!/bin/sh\n",
            'sshpass -p "$PW" ssh root@192.0.2.10 ls\n',
            "$SCP_CMD -O a b\n",
            "scp_cmd=run -O\n",
            "",
        ],
    )
    def test_what_is_not_an_scp_line_is_left_alone(self, text):
        assert _scp_lines(text) == []

    @pytest.mark.parametrize(
        "text",
        [
            # conwrt#1470: the word in a message is not a command. A whole
            # line that is one echo/printf cannot run its arguments.
            "printf 'so the same -o HostKeyAlias must ride every later ssh/scp to this seat\\n' >&2\n",
            "printf 'scp -O is needed (no sftp-server)\\n'\n",
            'echo " scp -O dist/$PKG_FILENAME root@192.168.1.1:/tmp/"\n',
            'echo "scp upload failed" >&2\n',
            'echo "scp done" >& /tmp/log\n',
            "echo scp failed\n",
        ],
    )
    def test_a_line_that_only_writes_the_word_is_not_a_review_entry(self, text):
        """conwrt#1470: a printf/echo message cost a review entry per line."""
        assert _scp_lines(text) == []

    @pytest.mark.parametrize(
        "text",
        [
            # The same first word, but another command on the line: the line
            # stays in the review, because the scp on it may be what runs.
            'echo "x" && scp -O a b\n',
            'echo "x"; scp -O a b\n',
            "printf 'scp -O a b' | sh\n",
            'echo "$(scp -O a b)"\n',
            "echo `scp -O a b`\n",
            'printf "%s" "$(scp -O a b)"\n',
            # Not a writing builtin: a function this script defines may run
            # what it is given, so the mention is still reviewed.
            'log "scp failed — check Mac image copy at $FIT_LOCAL"\n',
            'die "File not found on device after SCP. Stock firmware /tmp may be full."\n',
            'warn "SCP reported success but file not found on device"\n',
        ],
    )
    def test_a_word_that_may_run_is_still_a_review_entry(self, text):
        """The exclusion is the whole line being one ``echo``/``printf``.

        That is the two builtins that write their arguments and cannot run
        them. One ``;``, ``&&``, ``||``, ``|``, ``(``, backtick or ``$(``
        and the line is a review entry again.
        """
        assert _scp_lines(text) != []

    def test_a_continued_line_is_one_line_with_its_whitespace_collapsed(self):
        text = '  scp -O "$A" \\\n     "root@$B:/x"  ||  die "SCP failed"\n'
        assert _scp_lines(text) == ['scp -O "$A" "root@$B:/x" || die "SCP failed"']

    def test_an_edited_line_is_not_the_reviewed_one(self):
        reviewed = {("a/flash.sh", "scp -O a root@192.0.2.10:/x")}
        line, = _scp_lines("scp -O a root@192.0.2.11:/x\n")
        assert ("a/flash.sh", line) not in reviewed

    def test_the_scan_reads_the_tracked_scripts_from_git(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sys.modules[__name__], "REPO", tmp_path)
        (tmp_path / "recipes" / "x").mkdir(parents=True)
        (tmp_path / "recipes" / "x" / "flash.sh").write_text(
            "#!/bin/sh\n# scp -O is used\n"
            'scp -O "$FIRMWARE" \\\n  "root@192.0.2.10:/tmp/fw.bin" || die "SCP failed"\n'
            'log "scp done"\n'
        )
        (tmp_path / "recipes" / "x" / "untracked.sh").write_text("scp -O a b\n")
        subprocess.run(["git", "-C", str(tmp_path), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(tmp_path), "add", "recipes/x/flash.sh"], check=True)
        assert _shell_scp_lines() == {
            ("recipes/x/flash.sh",
             'scp -O "$FIRMWARE" "root@192.0.2.10:/tmp/fw.bin" || die "SCP failed"'),
            ("recipes/x/flash.sh", 'log "scp done"'),
        }

    def test_every_shell_scp_line_was_read(self):
        found = _shell_scp_lines()
        assert found == SHELL_SCP_LINES, (
            f"shell scp lines: new {sorted(found - SHELL_SCP_LINES)}, "
            f"gone {sorted(SHELL_SCP_LINES - found)} - read each new line, then list it here"
        )


def test_the_scan_reads_a_tree(tmp_path, monkeypatch):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "good.py").write_text('scp_cmd(ip, path, "/tmp/x")\n')
    (tmp_path / "a" / "raw.py").write_text('x = 1\nrun(["scp", "-O", a, b])\n')
    (tmp_path / "a" / "alias.py").write_text("scp = scp_cmd\n")
    (tmp_path / "a" / "latin.py").write_bytes(
        b"# -*- coding: latin-1 -*-\n# caf\xe9\nscp_cmd(ip, f\"root@{ip}:/x\", \"/a\")\n"
    )
    (tmp_path / "a" / "bom.py").write_bytes(b'\xef\xbb\xbfscp_cmd(ip, "/a", "/x")\n')
    (tmp_path / "a" / "none.py").write_text("y = 2\n")
    (tmp_path / "dir.py").mkdir()
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "c.py").write_text('run(["scp"])')
    monkeypatch.setattr(sys.modules[__name__], "ROOT", tmp_path)
    seen = _scan_python()
    assert seen.as_a_value == [f"a/alias.py:1: {AS_A_VALUE}"]
    assert seen.raw == [("a/raw.py", 'run(["scp", "-O", a, b])')]
    assert seen.operand == [f"a/latin.py:3: {OPERAND_IN_PATH}"]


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
        _scan_python()
