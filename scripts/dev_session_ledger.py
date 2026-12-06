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
       dev_session_ledger.py note LEDGER session key=value [key=value ...]
           rewrites the one row of that session, compact; an empty value
           removes the key; prints the row
       dev_session_ledger.py get LEDGER key value field
           prints the field of the one row whose key holds the value: exit 0,
           3 when no row does, 2 when more than one does, 1 when the ledger
           cannot be read
"""
from __future__ import annotations

import json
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
    for line in path.read_text().splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            row = None
        out.append((line, row if isinstance(row, dict) else None))
    return out


def _write(path: Path, lines: list[str]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text("".join(line + "\n" for line in lines))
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
