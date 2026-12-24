#!/usr/bin/env python3
"""The ledger of scripts/dev-session.sh: data/active-sessions.jsonl, one JSON
object per lane.

`start` writes compact rows. A row that comes back from a hand edit is spaced
(`json.dumps` defaults), and up to #988 the tool matched rows by their
spacing: a spaced row was never dropped, and the next lane read a session
that no longer existed. Rows are matched by their content here, and every
other line of the file is left exactly as it is.

usage: dev_session_ledger.py drop LEDGER key value
            removes every row whose key holds the value; prints how many went
        dev_session_ledger.py dropgone LEDGER session
            removes that session's rows whose worktree directory is not there
            (a lane restarted after its worktree went without a stop);
            prints how many went
        dev_session_ledger.py dropabsent LEDGER directory value [value ...]
            removes every row whose `worktree` holds one of the values, only
            while the directory is not there (a sweep drops rows after it
            listed the worktrees; a lane started again in between keeps its
            row); prints how many went
       dev_session_ledger.py note LEDGER session key=value [key=value ...]
           rewrites the one row of that session, compact; an empty value
           removes the key; prints the row
        dev_session_ledger.py find LEDGER key value
            prints every row whose key holds the value, compact, one per
            line: exit 0 for at least one, 3 for none, 4 when some lines of
            the ledger are not rows (they are said on stderr; the rows found
            are still printed), 1 when the ledger cannot be read
        dev_session_ledger.py get LEDGER key value field
            prints the field of the one row whose key holds the value: exit 0,
            3 when no row does, 2 when more than one does, 1 when the ledger
            cannot be read
"""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


class LedgerError(Exception):
    """The ledger does not have what was asked for. Nothing was written."""


class UsageError(Exception):
    """The arguments do not say what to do. Nothing was written."""


def _lines(path: Path) -> list[tuple[str, dict | None]]:
    """Each line with the row it holds, or None where the line is not a JSON object."""
    out: list[tuple[str, dict | None]] = []
    # utf-8-sig: a byte-order mark a hand edit left is not part of the first row.
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            row = None
        out.append((line, row if isinstance(row, dict) else None))
    return out


def _write(path: Path, lines: list[str]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    tmp.replace(path)


def drop(path: Path, key: str, value: str) -> int:
    """Removes every row whose key holds the value. Returns how many rows went.

    A missing ledger has nothing to drop."""
    if not path.exists():
        return 0
    lines = _lines(path)
    kept = [line for line, row in lines if not (row is not None and row.get(key) == value)]
    if len(kept) != len(lines):
        _write(path, kept)
    return len(lines) - len(kept)


def drop_gone(path: Path, session: str) -> int:
    """Removes the session's rows whose worktree directory is not there.
    Returns how many rows went. A missing ledger has nothing to drop."""
    if not path.exists():
        return 0
    lines = _lines(path)

    def stale(row: dict | None) -> bool:
        if row is None or row.get("session") != session:
            return False
        worktree = row.get("worktree")
        return not isinstance(worktree, str) or not os.path.isdir(worktree)

    kept = [line for line, row in lines if not stale(row)]
    if len(kept) != len(lines):
        _write(path, kept)
    return len(lines) - len(kept)


def drop_absent(path: Path, directory: str, values: list[str]) -> int:
    """Removes every row whose `worktree` holds one of the values — only
    while `directory` is not there. Returns how many rows went.

    The sweep lists the worktrees before it drops their rows. A lane that
    starts again under the same name in between has its directory back and
    its fresh row written by then, and that row is not the stale one
    (#1372). The caller holds the lock the fresh row is written under, so
    the look and the drop cannot interleave with that write. A missing
    ledger has nothing to drop."""
    if not path.exists():
        return 0
    if os.path.isdir(directory):
        return 0
    lines = _lines(path)
    # a tuple, not a set: a value that came back from a hand edit as a list
    # compares false with `==`, and cannot be hashed
    wanted = tuple(values)
    kept = [
        line
        for line, row in lines
        if not (row is not None and row.get("worktree") in wanted)
    ]
    if len(kept) != len(lines):
        _write(path, kept)
    return len(lines) - len(kept)


def get(path: Path, key: str, value: str, field: str) -> tuple[int, str]:
    """One field of the one row whose key holds the value: (exit, text).

    Exit 0 and the field (empty where the row has none) for exactly one row,
    3 for none, 2 for several: which of them is meant is not the tool's to
    guess. A missing ledger has no rows."""
    if not path.exists():
        return 3, ""
    rows = [row for _, row in _lines(path) if row is not None and row.get(key) == value]
    if not rows:
        return 3, ""
    if len(rows) > 1:
        raise LedgerError(f"{len(rows)} ledger rows for {key} '{value}': expected one")
    found = rows[0].get(field)
    return 0, "" if found is None else str(found)


def _names_issue(have: object, want: str) -> bool:
    """Whether a row's `issue` names the issue number `want` (digits, as the
    shell writes them). `5`, `#5` and `05` are one issue, as text or — after a
    hand edit — as a number. Anything else does not name an issue."""
    if isinstance(have, bool) or not isinstance(have, (str, int)):
        return False
    text = str(have).strip().lstrip("#")
    return text.isdigit() and (text.lstrip("0") or "0") == want


def find(path: Path, key: str, value: str) -> tuple[list[dict], int]:
    """Every row whose key holds the value, in the order of the ledger, and how
    many non-blank lines of the ledger are not rows.

    `get` wants the one row and refuses to choose between several; `claims`
    wants all of them (#1346). A claim in a line that is not a row — a torn
    write, a zero-filled tail after a power loss — would not be seen, so those
    are counted and the caller is told. A missing ledger has no rows."""
    if not path.exists():
        return [], 0
    rows: list[dict] = []
    unparsed = 0
    for line, row in _lines(path):
        if row is None:
            if line.strip():
                unparsed += 1
        elif row.get(key) == value or (key == "issue" and _names_issue(row.get(key), value)):
            rows.append(row)
    return rows, unparsed


def note(path: Path, session: str, changes: list[tuple[str, str]]) -> dict:
    """Rewrites the one row of a session, compact, in its place. An empty value removes the key."""
    if not path.exists():
        raise LedgerError(f"no ledger at {path}")
    lines = _lines(path)
    mine = [i for i, (_, row) in enumerate(lines) if row is not None and row.get("session") == session]
    if len(mine) != 1:
        raise LedgerError(f"{len(mine)} ledger rows for session '{session}': expected one")
    row = dict(lines[mine[0]][1] or {})
    for key, value in changes:
        if value:
            row[key] = value
        else:
            row.pop(key, None)
    row["updated"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines[mine[0]] = (json.dumps(row, ensure_ascii=False, separators=(",", ":")), row)
    _write(path, [line for line, _ in lines])
    return row


def main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[0] == "drop":
        print(drop(Path(argv[1]), argv[2], argv[3]))
        return 0
    if len(argv) == 3 and argv[0] == "dropgone":
        print(drop_gone(Path(argv[1]), argv[2]))
        return 0
    if len(argv) >= 4 and argv[0] == "dropabsent":
        print(drop_absent(Path(argv[1]), argv[2], argv[3:]))
        return 0
    if len(argv) == 4 and argv[0] == "find":
        rows, unparsed = find(Path(argv[1]), argv[2], argv[3])
        for row in rows:
            print(json.dumps(row, ensure_ascii=False, separators=(",", ":")))
        if unparsed:
            print(f"dev_session_ledger: {unparsed} line(s) of the ledger are not rows; they were not read", file=sys.stderr)
            return 4
        return 0 if rows else 3
    if len(argv) == 5 and argv[0] == "get":
        try:
            code, text = get(Path(argv[1]), argv[2], argv[3], argv[4])
        except LedgerError as e:
            print(f"dev_session_ledger: {e}", file=sys.stderr)
            return 2
        print(text)
        return code
    if len(argv) >= 3 and argv[0] == "note":
        changes: list[tuple[str, str]] = []
        for arg in argv[3:]:
            key, sep, value = arg.partition("=")
            if not sep or key == "session" or not KEY.fullmatch(key):
                raise UsageError(f"not a key=value, or the session itself: '{arg}'")
            changes.append((key, value))
        if not changes:
            raise UsageError("note needs at least one key=value")
        print(json.dumps(note(Path(argv[1]), argv[2], changes), ensure_ascii=False, separators=(",", ":")))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except UsageError as e:
        print(f"dev_session_ledger: {e}", file=sys.stderr)
        sys.exit(2)
    except LedgerError as e:
        print(f"dev_session_ledger: {e}", file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError) as e:
        # ValueError is also UnicodeDecodeError: bytes that are not text.
        print(f"dev_session_ledger: cannot read or write the ledger: {e}", file=sys.stderr)
        sys.exit(1)
