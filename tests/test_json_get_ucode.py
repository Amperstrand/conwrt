"""json_get(), the VPN providers' on-device JSON reader, run for real (roadmap U1; ADR-0017).

The helper is a string in scripts/use_cases/vpn_providers/base.py (JSON_HELPER_SH) that
every provider script embeds. Its jq-less branch — the one a router takes when jq
cannot be installed — returned an empty string for every string value: its
``sed 's/[,"].*//'`` cut from the opening quote of the value. On 25.12 it is ``json()``
in ucode, which every image has. The text was verified on a real unit running 25.12.6 —
below the supported minimum, 25.12.7, so on the older of the two interpreters 25.12
ships (docs/ucode/BENCH-BASELINE-2026-12-25.md, section 5) — and at the floor, on a unit
running 25.12.7, for six cases (section 6); it is held to here character for character.
Every expectation below is the bytes the 25.12.6 unit printed, except where a docstring
says the case was measured on the host only.

The function is read from the source with a regex and ``ast.literal_eval`` — base.py is
not imported, so nothing in it runs — then defined in /bin/sh and fed JSON on stdin, in
a PATH sandbox where jq does not exist.

What needs no interpreter: the text itself; the Rust planner's copy of it, read from
its source; and that every golden that embeds the helper embeds this one.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shlex
import subprocess
from pathlib import Path

import pytest

from ucode_interpreter import Interpreter

REPO = Path(__file__).resolve().parents[1]
BASE = REPO / "scripts" / "use_cases" / "vpn_providers" / "base.py"
PLANNERS = REPO / "crates" / "conwrt-core" / "src" / "plan" / "planners.rs"
GOLDEN_DIRS = (
    REPO / "tests" / "fixtures" / "parity" / "golden",  # the Python render
    REPO / "crates" / "conwrt-core" / "tests" / "goldens",  # the Rust render
)
SPIKE_FIXTURES = REPO / "spikes" / "ucode" / "fixtures"

# The function as it must reach the router, raw: `\n` here is the two characters the
# interpreter's printf() and print() turn into a newline. Do not edit this to match
# base.py: a change to the helper is agreed first (it was verified on hardware), then
# both move.
#
# `v === false` and `v === true` are strict on purpose. ucode's `==` coerces: with it,
# on both interpreters 25.12 ships (85922056 and b885dd0f), `{"k": 1}` printed `true`
# and `0`, `"0"`, `"00"` and `"0.0"` printed nothing, where the jq branch printed `1`,
# `0`, `0`, `00` and `0.0`.
JSON_GET = r"""json_get() {
    # $1 = key name; reads JSON from stdin; prints the value, nothing for null/false/missing.
    # ucode ships in every 25.x image and json() is a real parser.
    ucode -e 'let d = json(require("fs").readfile("/dev/stdin")); let v = d[ARGV[0]]; if (v == null || v === false) exit(0); let t = type(v); if (t == "object" || t == "array") printf("%J\n", v); else if (v === true) print("true\n"); else print(v, "\n");' "$1"
}
"""


def helper_sh() -> str:
    """JSON_HELPER_SH's value, read from the source: a regex finds the literal, the parser
    evaluates it. base.py is not imported, so nothing there runs."""
    match = re.search(r'^JSON_HELPER_SH = (""".*?""")$', BASE.read_text(), re.S | re.M)
    assert match, "JSON_HELPER_SH not found in base.py"
    return ast.literal_eval(match.group(1))


def function_sh() -> str:
    """Only the function: the jq install block above it is not json_get()'s to test."""
    helper = helper_sh()
    return helper[helper.index("json_get() {") :]


# --- the text, without an interpreter ------------------------------------------------


def test_the_function_is_the_text_verified_on_the_unit() -> None:
    assert function_sh() == JSON_GET


def test_jq_is_still_installed_for_the_server_selection_filters() -> None:
    """The install block stays: surfshark, mullvad and ivpn pick a server with jq filters.
    This pins the reason, so that dropping the block is a deliberate act."""
    helper = helper_sh()
    assert "command -v jq" in helper and "apk add jq" in helper and "opkg install jq" in helper
    assert helper.index("command -v jq") < helper.index("json_get() {"), "the install block comes first"
    users = [
        path.name
        for path in sorted((REPO / "scripts" / "use_cases" / "vpn_providers").glob("*.py"))
        if re.search(r"\| jq -r ", path.read_text())
    ]
    assert users == ["ivpn.py", "mullvad.py", "surfshark.py"], users


RUST_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
# The body of the concat!(…) call: string literals, commas and whitespace, and nothing
# else. It cannot end inside a literal, which matters here: the helper contains
# `exit(0);`, and a search for the first `);` stopped right there and returned half the
# helper without a word.
RUST_CONCAT = re.compile(r'VPN_JSON_HELPER_SH: &str = concat!\(\s*((?:"(?:[^"\\]|\\.)*"\s*,?\s*)+)\);', re.S)


def _rust_unescape(literal: str) -> str:
    """The escapes this literal uses, and no others: a new one is not read silently."""
    out: list[str] = []
    i = 0
    while i < len(literal):
        if literal[i] != "\\":
            out.append(literal[i])
            i += 1
            continue
        escape = literal[i + 1]
        assert escape in ('"', "\\", "n"), f"escape \\{escape} in VPN_JSON_HELPER_SH is not one this reader knows"
        out.append({'"': '"', "\\": "\\", "n": "\n"}[escape])
        i += 2
    return "".join(out)


def rust_helper_sh() -> str:
    """VPN_JSON_HELPER_SH's value, read from the Rust source: the concat! literals, unescaped."""
    match = RUST_CONCAT.search(PLANNERS.read_text())
    assert match, "VPN_JSON_HELPER_SH not found in planners.rs"
    return "".join(_rust_unescape(literal) for literal in RUST_STRING.findall(match.group(1)))


def test_the_rust_planner_embeds_the_same_helper() -> None:
    """Two copies, one text. The Rust one carries one newline more: the Python providers
    write a blank line after the helper themselves, the planner's concat! does not."""
    assert rust_helper_sh() == helper_sh() + "\n"


def _goldens_with_the_helper() -> list[Path]:
    return sorted(
        path for directory in GOLDEN_DIRS for path in directory.glob("vpn*.sh") if "json_get() {" in path.read_text()
    )


def test_every_golden_that_embeds_the_helper_embeds_this_one() -> None:
    """A render is compared with its golden byte for byte on the Rust side, so a changed
    helper with stale goldens is a red Rust CI and nothing else. Five use cases embed
    the helper, in both golden sets."""
    helper = helper_sh()
    goldens = _goldens_with_the_helper()
    assert len(goldens) >= 10, [str(path.relative_to(REPO)) for path in goldens]
    for path in goldens:
        text = path.read_text()
        assert text.count("json_get() {") == 1, path
        assert helper in text, f"{path.relative_to(REPO)} embeds another copy of the helper: regenerate the goldens"


# --- the function, for real ------------------------------------------------------------


def json_get(ucode_env: Interpreter, tmp_path: Path, document: str, key: str) -> subprocess.CompletedProcess[str]:
    """Define the function in /bin/sh and call it, with `document` on stdin. The PATH holds
    the interpreter and nothing else: no jq, so this is the branch a router without jq takes."""
    only = tmp_path / "bin"
    only.mkdir(exist_ok=True)
    if not (only / "ucode").exists():
        (only / "ucode").symlink_to(ucode_env[0])
    script = function_sh() + f"\njson_get {shlex.quote(key)}\n"
    return subprocess.run(
        ["/bin/sh", "-c", script],
        input=document,
        capture_output=True,
        text=True,
        env={**os.environ, "PATH": str(only)},
        timeout=30,
        check=False,
    )


# (label, document, key, stdout). The unit's 15 cases are c01–c15 in
# docs/ucode/BENCH-BASELINE-2026-12-25.md; the three that read the spike's fixtures
# are the parametrisation further down.
CASES = [
    ("string", '{"token": "wg-lease"}', "token", "wg-lease\n"),
    ("missing-key", '{"token": "x"}', "nope", ""),  # c14
    ("nested-repeats-the-key-top-level-wins", '{"name": "outer", "nested": {"name": "inner"}}', "name", "outer\n"),
    ("comma-quotes-non-ascii", '{"city": "Stockholm, \\"SE\\" — café"}', "city", 'Stockholm, "SE" — café\n'),
    ("null", '{"k": null}', "k", ""),  # c04
    ("false", '{"k": false}', "k", ""),  # c05
    ("true", '{"k": true}', "k", "true\n"),  # c06
    ("number", '{"port": 51820}', "port", "51820\n"),
    # Strict equality is what makes these five the unit's bytes: with `==` the first
    # printed `true` and the other four printed nothing.
    ("number-one", '{"k": 1}', "k", "1\n"),  # c07
    ("number-zero", '{"k": 0}', "k", "0\n"),  # c08
    ("string-zero", '{"k": "0"}', "k", "0\n"),  # c09
    ("string-double-zero", '{"k": "00"}', "k", "00\n"),  # c10
    ("string-zero-point-zero", '{"k": "0.0"}', "k", "0.0\n"),  # c11
    ("quotes-comma-non-ascii", '{"k": "a, \\"b\\" é"}', "k", 'a, "b" é\n'),  # c12
    # Not one of the unit's 15; measured on the host on the pinned interpreter. An
    # empty string is a value, and it prints as an empty line — as `jq -r` printed it.
    ("empty-string", '{"k": ""}', "k", "\n"),
]


@pytest.mark.parametrize("label, document, key, expected", CASES, ids=[case[0] for case in CASES])
def test_json_get_prints_the_top_level_value(
    ucode_env: Interpreter, tmp_path: Path, label: str, document: str, key: str, expected: str
) -> None:
    """The contract of the old jq branch, for a top-level key: the raw string, and nothing
    for null, false or a key that is not there."""
    result = json_get(ucode_env, tmp_path, document, key)
    assert (result.returncode, result.stderr) == (0, ""), label
    assert result.stdout == expected, label


@pytest.mark.parametrize(
    "document, expected",
    [({"k": {"a": 1}}, '{ "a": 1 }\n'), ({"k": [1, 2]}, "[ 1, 2 ]\n")],
    ids=["object", "array"],
)
def test_json_get_prints_a_compound_value_as_one_json_line(
    ucode_env: Interpreter, tmp_path: Path, document: dict, expected: str
) -> None:
    """A compound value comes back as one line of JSON, so that `$(...)` carries it whole.

    ucode's `%J` puts a space after the colon and the comma; `jq -r` (and `jq -c`) did not.
    The expectation is the unit's bytes (case c13), not the compact form. No caller
    passes an object or array today; the array is measured on the host only."""
    result = json_get(ucode_env, tmp_path, json.dumps(document), "k")
    assert (result.returncode, result.stderr) == (0, "")
    assert result.stdout == expected, result.stdout
    assert json.loads(result.stdout) == document["k"]


@pytest.mark.parametrize(
    "fixture, key",
    [("api_simple.json", "name"), ("api_nested.json", "name"), ("api_nested.json", "city")],
)
def test_the_spikes_api_fixtures_return_their_top_level_values(
    ucode_env: Interpreter, tmp_path: Path, fixture: str, key: str
) -> None:
    """The roadmap's "done when" for U1. `city` is nested in api_nested.json: a top-level
    reader returns nothing for it, which is the contract — not the old branch's garbage."""
    document = (SPIKE_FIXTURES / fixture).read_text()
    truth = json.loads(document).get(key)
    result = json_get(ucode_env, tmp_path, document, key)
    assert (result.returncode, result.stderr) == (0, ""), fixture
    assert result.stdout == ("" if truth is None else f"{truth}\n"), fixture


def test_a_document_that_is_not_json_prints_nothing(ucode_env: Interpreter, tmp_path: Path) -> None:
    """What an API error page does. The old branch scraped `null}` and `false}` out of
    such input; this prints nothing — no partial value — and exits 254, the code of an
    uncaught ucode exception, with the parser's message on stderr (unit case c15)."""
    for document in ("<html>503</html>", "", "{not json"):
        result = json_get(ucode_env, tmp_path, document, "token")
        assert result.stdout == "", document
        assert result.returncode == 254, (document, result.returncode)
        assert "Syntax error" in result.stderr, document
