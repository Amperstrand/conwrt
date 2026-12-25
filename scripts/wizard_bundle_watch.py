#!/usr/bin/env python3
"""Is the committed wizard bundle behind OpenWrt? — the scheduled ask (#1391).

The bundle (``docs/wizard-bundle.json``) is the repository's record of what
each track resolved to when it was last baked: the CLI and the ASU request
fall back to it when the release listing cannot be read, and the unit tier
is frozen to it. Nothing said when OpenWrt published a newer release — the
freshness check compares the bundle to the code, not to upstream.

This asks upstream once:

1. for every track the bundle offers, the newest stable release in
   downloads.openwrt.org's listing against the one the bundle records;
2. whether upstream has a release family no offered track resolves into (a
   decision, not a regeneration).

With ``--file`` a finding becomes an issue. One open issue says the bundle is
behind; its body is the finding. One issue per new family. An issue this
watch filed is the only thing it rewrites or closes — it knows its own by
the author, never changes an issue's state but to close it, and a finding a
person closed is not filed again while it is the same finding. The watch
reads that from its own record of the finding, the last line of the issue
it filed; the table above it is for people. With the bundle current again
the "behind" issue is closed, its body saying so. An issue renamed by hand
no longer carries the marker and is no longer the watch's.

The issues are also the watch's only memory. With ``--file``, a listing that
names less than an open issue of the watch already recorded — a page read in
part, a mirror that lags — is a window that was not looked at: nothing is
filed, and nothing is closed as resolved. The issues belong to the default
branch's bundle: the workflow files nothing from a dispatch off another
branch. The GitHub Pages site bakes live on every push; a stale committed
bundle is what this is for.

Exit codes: 0 = current · 10 = a finding (without ``--file``: the finding is
the exit code) · 2 = the window is UNCHECKED, not clean, and nothing is
filed: the bundle is not one or is at odds with itself, the listing could not
be read, names no release for an offered track, names an OLDER release than
the bundle records, or names less than an open issue of the watch does
(releases are never withdrawn, so each is a listing read in part) · 3 = a
finding that could not be filed, an answer from GitHub that could not be
trusted, or a command line that says none of this. With ``--file`` a filed
finding exits 0: the issue is the signal, and a green job means "looked, and
said". ``--json`` prints one document — the report, the exit code and what
was filed, also when the run stops early — on every exit path.

``--selftest`` proves the filing path once, end to end, on one throwaway
issue it creates, updates, closes and reads back — an untested path is a
rumor, and the weekly run only writes on the day it must.

Usage:
  python3 scripts/wizard_bundle_watch.py [--bundle PATH] [--releases-file PATH] [--json]
  python3 scripts/wizard_bundle_watch.py --file          (the scheduled workflow)
  python3 scripts/wizard_bundle_watch.py --selftest      (workflow_dispatch, once)
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, NoReturn

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import profile.target as target  # noqa: E402

EXIT_CURRENT = 0
EXIT_UNCHECKED = 2
EXIT_NOT_FILED = 3
EXIT_FINDING = 10

# Every issue this watch files starts with this — and it only ever rewrites
# or closes an issue that starts with it AND was filed by the job's own author.
MARKER = "wizard-bundle-watch:"
BOT = "github-actions[bot]"
BEHIND_TITLE = f"{MARKER} the committed wizard bundle is behind OpenWrt"
FAMILY_PREFIX = f"{MARKER} new OpenWrt release family "
FAMILY_TITLE = FAMILY_PREFIX + "{family} — no offered track resolves into it"
SELFTEST_TITLE = f"{MARKER} selftest — the filing path, proven once (closed by the same run)"
NO_LONGER_NEWS = "No longer news at "  # how the watch's own family closes begin
API = "https://api.github.com"
SEARCH_PAGE = 100

Transport = Callable[[str, str, dict[str, Any] | None], Any]


def _family(release: str) -> tuple[int, int]:
    return int(release.split(".")[0]), int(release.split(".")[1])


def _numbers(release: str) -> tuple[int, ...]:
    return tuple(int(x) for x in release.split("."))


def _family_text(release: str) -> str:
    """The family a release belongs to, as a family issue's title names it: "24.10"."""
    return ".".join(release.split(".")[:2])


def _family_name(title: str) -> str | None:
    """The family a family issue's title names, as its title writes it — or None when it names none."""
    name = title[len(FAMILY_PREFIX):].split(" ", 1)[0]
    parts = name.split(".")
    return name if len(parts) == 2 and all(part.isdigit() for part in parts) else None


def _offered(bundle: dict[str, Any]) -> tuple[list[str], list[str]]:
    """The tracks the bundle offers, and the options that are not tracks.

    An option that is a full release names what it renders; there is no track
    to follow, so it is reported and not watched.
    """
    versions = bundle.get("versions")
    if versions is None:
        versions = []
    if not isinstance(versions, list):
        raise ValueError('"versions" is not a list')
    offered, other = [], []
    for version in versions:
        text = str(version)
        if target.track_parts(text) is not None:
            offered.append(text)
        else:
            other.append(text)
    return offered, other


@dataclass(frozen=True)
class Track:
    track: str
    recorded: str  # the release the bundle records; "" when it records none
    upstream: str  # the release upstream lists; "" when it lists none

    @property
    def moved(self) -> bool:
        """Upstream names a NEWER release than the bundle records."""
        return bool(self.recorded and self.upstream) and _numbers(self.upstream) > _numbers(self.recorded)

    @property
    def regressed(self) -> bool:
        """Upstream names an OLDER release than the bundle records.

        Releases are never withdrawn, so this is a listing read in part — the
        newest names come last — and not news about the track.
        """
        return bool(self.recorded and self.upstream) and _numbers(self.upstream) < _numbers(self.recorded)

    @property
    def seen(self) -> bool:
        return bool(self.recorded and self.upstream)


@dataclass(frozen=True)
class Report:
    generated_at: str
    tracks: tuple[Track, ...]
    new_families: tuple[str, ...]  # the newest release of each family no offered track resolves into, ahead of the record
    recorded: tuple[str, ...]  # the releases the bundle publishes
    models: dict[str, int]  # offered track -> models that start on it
    not_tracks: tuple[str, ...]  # offered options that are not tracks
    families: tuple[str, ...]  # every family the listing holds a stable release of ("24.10")

    @property
    def unchecked(self) -> bool:
        """A window with no track to look at was not looked at."""
        return not self.tracks or any(t.regressed or not t.seen for t in self.tracks)

    @property
    def behind(self) -> tuple[Track, ...]:
        return tuple(t for t in self.tracks if t.moved)

    @property
    def finding(self) -> bool:
        return bool(self.behind or self.new_families)


def watch(bundle: Any, releases: list[str], recorded: list[str]) -> Report:
    """Compare the bundle's record with upstream's listing. Pure.

    *releases* is what upstream lists (a listing that could not be read is
    an empty list). *recorded* is what the bundle publishes
    (`target.bundle_releases`). A bundle of the wrong shape is a ValueError,
    never a report.
    """
    if not isinstance(bundle, dict):
        raise ValueError(f"the bundle is a JSON {type(bundle).__name__}, not an object")
    offered, other = _offered(bundle)
    models = bundle.get("models")
    if models is None:
        models = []
    if not isinstance(models, list) or any(not isinstance(m, dict) for m in models):
        raise ValueError('"models" is not a list of objects')
    rendered = bundle.get("rendered")
    if rendered is None:
        rendered = {}
    if not isinstance(rendered, dict) or any(
        not isinstance(flows, dict) or any(not isinstance(options, dict) for options in flows.values())
        for flows in rendered.values()
    ):
        raise ValueError('"rendered" is not an object of objects')

    # A bundle at odds with itself: a model starting on an option, or a
    # render published under one, that `versions` does not offer. The watch
    # follows `versions` alone — a track only the renders name would be
    # followed by nobody, and reported "current" of the one track looked at.
    every = set(offered) | set(other)
    unoffered = {
        f"model {m.get('id')!r} starts on {str(m.get('version_option') or '')!r}"
        for m in models
        if str(m.get("version_option") or "") not in {"", *every}
    } | {
        f"the render of {model_id}/{flow} is offered as {option!r}"
        for model_id, flows in rendered.items()
        for flow, options in flows.items()
        for option in options
        if option not in every
    }
    if unoffered:
        raise ValueError("the bundle is at odds with itself, `versions` does not offer: " + "; ".join(sorted(unoffered)))

    tracks = tuple(
        Track(track, target.newest_release(recorded, track), target.newest_release(releases, track))
        for track in offered
    )
    stable = sorted((r for r in releases if target.is_stable_release(r)), key=_numbers)
    listed: list[str] = []  # every family the listing holds a release of, in order
    for release in stable:
        if _family_text(release) not in listed:
            listed.append(_family_text(release))
    known = sorted({_family(r) for r in recorded if target.is_stable_release(r)})
    newest: dict[tuple[int, int], str] = {}
    if known:
        majors = {major for major, _ in known}
        for release in stable:
            major, minor = _family(release)
            # News is a family ahead of what the bundle records — a major beyond
            # every one it records, or a minor beyond the ones it records under
            # that major. Families behind it are history.
            ahead = major > max(majors) or (major in majors and minor > max(m for M, m in known if M == major))
            # ... that no offered track resolves into: one that does is that
            # track moving (a 25.13 under "25"), not a family nobody is on.
            covered = any(target.newest_release([release], track) == release for track in offered)
            if ahead and not covered:
                newest[_family(release)] = release  # the last of a family in order is its newest
    counts: dict[str, int] = {}
    for model in models:
        option = str(model.get("version_option") or "")
        if option in offered:
            counts[option] = counts.get(option, 0) + 1
    return Report(
        generated_at=str(bundle.get("generated_at") or ""),
        tracks=tracks,
        new_families=tuple(newest[f] for f in sorted(newest)),
        recorded=tuple(recorded),
        models=counts,
        not_tracks=tuple(other),
        families=tuple(listed),
    )


_NOT_A_RELEASE = re.compile(r"^\d+\.\d+\.\d+-(rc\d+|SNAPSHOT)$")  # what the page lists besides releases


def read_releases_file(path: Path) -> list[str]:
    """A saved listing: one release per line, blank lines and # comments aside.

    [] when the file cannot be read — the same "could not look" as upstream's.
    A release candidate is passed over, as upstream's listing passes over it.
    Any other word raises: a listing only partly understood is not a listing.
    """
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError:
        return []
    found = []
    for line in text.splitlines():
        word = line.split("#", 1)[0].strip()
        if word and _NOT_A_RELEASE.match(word):
            continue  # a release candidate or a snapshot: on the page too, and no release
        if word and not target.is_stable_release(word):
            raise ValueError(f"{path} holds a word that is not a stable release: {word!r}")
        if word:
            found.append(word)
    return sorted(set(found), key=lambda v: [int(x) for x in v.split(".")])


def format_report(report: Report) -> str:
    lines = [f"bundle baked {report.generated_at or '(no timestamp)'}"]
    for t in report.tracks:
        if t.moved:
            state = "moved"
        elif t.regressed:
            state = "unchecked: upstream names an OLDER release than the bundle — a cut listing?"
        elif not t.seen:
            state = "unchecked"
        else:
            state = "current"
        lines.append(f"{t.track}: bundle {t.recorded or '?'}, upstream {t.upstream or '?'} — {state}")
    for option in report.not_tracks:
        lines.append(f"{option!r}: an option that is not a track — not watched")
    if not report.unchecked:
        for release in report.new_families:
            lines.append(f"new family upstream: {release} — no offered track resolves into it")
    return "\n".join(lines)


def _issue_body_behind(report: Report, checked: str) -> str:
    rows = "\n".join(f"| {t.track} | {t.recorded} | {t.upstream} |" for t in report.behind)
    moved = ", ".join(f"`{t.track}`" for t in report.behind)
    counts = ", ".join(f"{report.models.get(t.track, 0)} on `{t.track}`" for t in report.behind)
    return (
        "The committed wizard bundle (`docs/wizard-bundle.json`, baked "
        f"{report.generated_at or '(no timestamp)'}) records an older release than OpenWrt publishes:\n\n"
        "| track | bundle | upstream |\n|---|---|---|\n"
        f"{rows}\n\n"
        f"Tracks that moved: {moved} ({counts} model(s) start on them).\n\n"
        "The fix is a regenerated bundle in a PR:\n\n"
        "```\npython3 scripts/generate_site.py\nmake check-pins\n```\n\n"
        "and `TestBundleFreshness` in `tests/integration/test_wizard_recipes.py` on the result. "
        "The GitHub Pages site bakes live on every push to master; the committed bundle is what "
        "`conwrt flow` and the ASU request fall back to when the listing cannot be read, and what "
        "the unit tier is frozen to.\n\n"
        f"Checked {checked} against {target.RELEASES_URL}. This issue is written by the scheduled "
        "watch (`wizard-bundle-watch.yml`), updated while the bundle is behind, and closed by it "
        "when the bundle is current again.\n\n"
        "To decline the finding: close this issue and say why in a comment. It is then not filed "
        "again while it is the same finding — the watch reads its own record of it, the last line of "
        "this issue; the table above is for people. A closed issue whose record and table are both "
        "gone declines every finding on these tracks. To switch the watch back on, reopen this "
        "issue: the next run brings its body up to date.\n\n"
        f"{_record(report)}"
    )


def _issue_body_family(report: Report, release: str, checked: str) -> str:
    return (
        f"OpenWrt publishes `{release}`, a release family no offered track resolves into "
        f"(the bundle offers {', '.join(t.track for t in report.tracks)}, baked "
        f"{report.generated_at or '(no timestamp)'}).\n\n"
        "Nothing is stale: no model is on this family, so no bundle regeneration follows from it. "
        "Whether models move to it is a decision per model (a new major is a new package manager "
        "generation as often as not) — this issue is the reminder to take it. It is closed by the "
        "watch once the bundle records the family, and closing it by hand is the decision; reopened "
        "by hand, it stays open."
    )


RESOLVED = "Resolved by the watch at "  # how the watch's own "behind" closes begin
RESOLVED_WHAT = ": the bundle names the newest release of every track it offers."
DUPLICATE = "Duplicate of #"  # … and its own closes of issues filed twice
DUPLICATE_WHAT = ": two runs filed at once."
# A close of the watch's own: a resolution begins the body (the finding
# stays below it), a duplicate's close IS the body. A person may BEGIN like
# it ("Duplicate of #99: same as the 24.10.9 ticket", or the watch's own
# words and then more) — and that is a person's close.
_OWN_CLOSE = re.compile(
    "^(?:" + re.escape(RESOLVED) + r"\d{4}-\d\d-\d\d \d\d:\d\d UTC" + re.escape(RESOLVED_WHAT)
    + "|(?:" + re.escape(DUPLICATE) + r"\d+" + re.escape(DUPLICATE_WHAT) + r")\Z)"
)


def _resolved_body(finding: str, checked: str) -> str:
    """What the watch writes when it closes its own issue.

    Not shaped like a finding: a closed issue that still reads like one was
    closed by a person.
    """
    return (
        f"{RESOLVED}{checked}{RESOLVED_WHAT}\n\n"
        "---\n\nThe finding, as it was filed:\n\n"
        f"{finding}"
    )


_STAMP = re.compile(r"^Checked .*? against ", re.M)
_ROW = re.compile(r"^[ \t]*\|[ \t]*(\d[\d.]*)[ \t]*\|[ \t]*(\S+)[ \t]*\|[ \t]*(\S+)[ \t]*\|[ \t]*$", re.M)
# A line that begins like a data row — a digit, in bold or quoted or not —
# whatever stands after it: a table an editor reshaped is still a table.
_ROWISH = re.compile(r"^[ \t]*(?:>[ \t]*)?\|[ \t]*(?:\*\*)?\d[^\n|]*\|[^\n]*\|[ \t\u00a0]*$", re.M)

# The finding as the watch records it: the last line of every body it
# writes, an HTML comment — invisible in the rendered issue, and not what
# an editor of the table touches. The table is for people; this is for the
# watch.
_RECORD_HEAD = "<!-- wizard-bundle-watch finding: "
_RECORD = re.compile(r"^<!-- wizard-bundle-watch finding: ([^>\n]*) -->$", re.M)


def _record(report: Report) -> str:
    return _RECORD_HEAD + "; ".join(f"{t.track}={t.upstream}" for t in report.behind) + " -->"


def _finding(body: str) -> dict[str, str] | None:
    """The record a body holds — track -> the upstream release it named — or None.

    None when the body holds no record, or one that does not read as this:
    the table is read instead.
    """
    found = _RECORD.search(body.replace("\r\n", "\n"))
    if found is None:
        return None
    rows: dict[str, str] = {}
    for item in found.group(1).split(";"):
        track, _, release = item.strip().partition("=")
        if target.track_parts(track) is None or not target.is_stable_release(release):
            return None
        rows[track] = release
    return rows


def _unstamped(body: str) -> str:
    """A body with the time of checking taken out, so two readings of one finding compare equal."""
    return _STAMP.sub("Checked <when> against ", body.replace("\r\n", "\n"))


def _pairs(body: str, tracks: set[str]) -> set[tuple[str, str]]:
    """The finding itself: (track, upstream release) of the offered tracks.

    From the record when the body holds one, else from the table
    `| track | bundle | upstream |`, cell by cell: a layout an editor
    re-aligned says the same thing. Rows about other tracks are somebody's
    notes, not the finding. The bundle's own release is no part of it — a
    decision is about where to go, not about where one stood.
    """
    found = _finding(body)
    if found is not None:
        return {(track, release) for track, release in found.items() if track in tracks}
    return {(cells[0], cells[2]) for cells in _ROW.findall(body.replace("\r\n", "\n")) if cells[0] in tracks}


def _declined(issue: dict[str, Any], body: str, tracks: set[str]) -> bool:
    """A closed issue that says this finding was closed by a person.

    The watch's own closes (resolved, a duplicate) are not decisions. What
    is left closed with THIS finding in it was closed by a person, and that
    is the decision; rows naming other releases are an older finding, and
    the new one is filed. A body that holds nothing about these tracks
    declines every finding on them only when nothing row-shaped is left in
    it at all: a finding edited away was not declined as it stands — and a
    decline made under other offered tracks does not reach these.
    """
    closed_body = str(issue.get("body") or "").replace("\r\n", "\n")
    if _OWN_CLOSE.match(closed_body):
        return False
    pairs = _pairs(closed_body, tracks)
    if pairs:
        return pairs == _pairs(body, tracks)
    return _finding(closed_body) is None and not _ROWISH.search(closed_body)


def _created(answer: Any) -> tuple[int | None, str | None]:
    """(number, author) of the issue a create answered with — the number is None when there is none."""
    number = answer.get("number") if isinstance(answer, dict) else None
    if not isinstance(number, int) or isinstance(number, bool):
        return None, None
    user = answer.get("user")
    return number, user.get("login") if isinstance(user, dict) else None


def _mine(found: Any) -> list[dict[str, Any]]:
    """The watch's own issues in a search answer — or a reason not to trust the answer.

    An answer that is not a complete page of well-formed issues raises: read
    as "nothing is open", it would file a duplicate (empty is not success).
    """
    if not isinstance(found, dict) or not isinstance(found.get("items"), list):
        raise ValueError(f"the search answer is not a search result: {str(found)[:200]!r}")
    if found.get("incomplete_results"):
        raise ValueError("the search answer is incomplete: the search timed out before finding every issue")
    total = found.get("total_count")
    if not isinstance(total, int) or total > len(found["items"]):
        raise ValueError(f"the search answer is incomplete: {total} hits, {len(found['items'])} shown")
    mine = []
    for item in found["items"]:
        if (not isinstance(item, dict) or not isinstance(item.get("title"), str)
                or not isinstance(item.get("number"), int) or item.get("state") not in ("open", "closed")):
            raise ValueError(f"a search hit is not an issue: {str(item)[:200]!r}")
        author = item.get("user")
        if item["title"].startswith(MARKER) and isinstance(author, dict) and author.get("login") == BOT:
            mine.append(item)
    return sorted(mine, key=lambda i: i["number"])


class Stale(ValueError):
    """A listing that names less than an open issue of the watch already recorded: not the listing."""


def file_findings(
    report: Report, repo: str, checked: str, transport: Transport | None = None, done: list[str] | None = None
) -> list[str]:
    """Create, update or close the watch's issues to match *report*. Returns what it did.

    Only issues that carry the marker AND were filed by the job's author are
    looked at. An unchecked report is refused: a window that was not seen
    files nothing — and so is a listing that names less than the watch's own
    open issues do (`Stale`), before anything is written. Each line of what
    was done is appended to *done* as it happens, so a run that fails
    half-way still names what it did. Every write is read back in its answer.
    """
    if report.unchecked:
        raise ValueError("an unchecked window files nothing")
    transport = transport or _github
    query = urllib.parse.quote(f"repo:{repo} is:issue in:title {MARKER.rstrip(':')}")
    mine = _mine(transport("GET", f"/search/issues?q={query}&per_page={SEARCH_PAGE}", None))
    tracks = {t.track for t in report.tracks}
    done = [] if done is None else done

    # --- the issues are the memory --------------------------------------------
    # Before the first write: the listing must name at least what the watch's
    # own OPEN issues say it has seen. One that names less was not the
    # listing — read in part, served from a mirror that lags — and taken for
    # it every track reads "current", and the open finding would be closed
    # as resolved. A closed issue is no memory: it may be a decision.
    listed = {t.track: t.upstream for t in report.tracks}
    for issue in mine:
        if issue["state"] != "open":
            continue
        if issue["title"] == BEHIND_TITLE:
            for track, release in sorted(_pairs(str(issue.get("body") or ""), tracks)):
                if target.is_stable_release(release) and _numbers(release) > _numbers(listed[track]):
                    raise Stale(f"issue #{issue['number']} recorded {track} at {release}, the listing names {listed[track]}")
        elif issue["title"].startswith(FAMILY_PREFIX):
            name = _family_name(issue["title"])
            if name is not None and name not in report.families:
                raise Stale(f"issue #{issue['number']} recorded the family {name}, the listing holds no release of it")

    def create(title: str, body: str) -> None:
        number, login = _created(transport("POST", f"/repos/{repo}/issues", {"title": title, "body": body}))
        if number is None:
            raise ValueError("the new issue came back without a number: nothing to update or close later")
        if login != BOT:
            # Filed, but by an author the search will not recognise as the
            # watch's: closed now and read back, or it would sit open for
            # good, untracked. Whatever happens to it, the run fails.
            not_bot = f"the job files as {login!r}, not {BOT!r}: the watch would not know its own issues"
            try:
                orphan: Any = transport("PATCH", f"/repos/{repo}/issues/{number}", {"state": "closed", "body": (
                    f"Filed by a token whose author is {login!r}. The watch knows its own issues as "
                    f"{BOT!r} and would never have updated or closed this one; closed by the same run "
                    "that filed it. `--selftest` on workflow_dispatch proves the author before a weekly run needs it."
                )})
            except Exception as e:  # the issue is the signal: leaving it untracked must be said
                orphan = e
            try:
                read: Any = transport("GET", f"/repos/{repo}/issues/{number}", None)
            except Exception as e:
                read = e
            cause = next((a for a in (orphan, read) if isinstance(a, Exception)), None)
            raise ValueError(
                f"{not_bot}; issue #{number} is NOT tracked and {_state_of(orphan, read)} "
                f"(the close request {_said(orphan)}; the read-back {_said(read)})"
            ) from cause
        done.append(f"filed: {title} #{number}")

    def close(number: int, body: str, what: str) -> None:
        answer = transport("PATCH", f"/repos/{repo}/issues/{number}", {"state": "closed", "body": body})
        if not isinstance(answer, dict) or answer.get("state") != "closed":
            raise ValueError(f"issue #{number} did not read back closed: {str(answer)[:200]!r}")
        done.append(f"{what} #{number}")

    # --- the bundle is behind -------------------------------------------------
    # Oldest first: GitHub's search answers in its own order, and with two open
    # the one filed first is the one that is kept.
    behind = sorted((i for i in mine if i["title"] == BEHIND_TITLE), key=lambda i: i["number"])
    open_behind = [i for i in behind if i["state"] == "open"]
    for extra in open_behind[1:]:
        close(extra["number"], f"{DUPLICATE}{open_behind[0]['number']}{DUPLICATE_WHAT}", "closed a duplicate:")
    current = open_behind[0] if open_behind else None

    if report.behind:
        body = _issue_body_behind(report, checked)
        if current is not None:
            # The body only. A state is never written here: an issue a person
            # closed a moment ago stays closed (the search runs behind).
            if _unstamped(str(current.get("body") or "")) != _unstamped(body):
                transport("PATCH", f"/repos/{repo}/issues/{current['number']}", {"body": body})
                done.append(f"updated: {BEHIND_TITLE}")
        else:
            declined = [i for i in behind if i["state"] == "closed" and _declined(i, body, tracks)]
            if declined:
                done.append(f"not filed again: #{declined[-1]['number']} was closed with this finding")
            else:
                create(BEHIND_TITLE, body)
    elif current is not None:
        close(current["number"], _resolved_body(str(current.get("body") or ""), checked), "closed:")

    # --- a family no offered track resolves into ------------------------------
    # An issue the watch closed ("no longer news") does not stand in the way
    # of filing the family again; one a person closed is the decision.
    filed: dict[str, dict[str, Any]] = {}  # family name -> the issue standing for it, the oldest
    for issue in mine:
        if not issue["title"].startswith(FAMILY_PREFIX):
            continue
        name = _family_name(issue["title"])
        if name is None:
            # Titled like the watch's family issues, naming no family: not a
            # decision and not news. Said, and left alone.
            done.append(f"left alone: #{issue['number']} is titled like a family issue but names no family")
        elif issue["state"] == "open" or not str(issue.get("body") or "").startswith(NO_LONGER_NEWS):
            filed.setdefault(name, issue)
    for release in report.new_families:
        if _family_text(release) not in filed:
            create(FAMILY_TITLE.format(family=_family_text(release)), _issue_body_family(report, release, checked))
    recorded = sorted({_family_text(r) for r in report.recorded if target.is_stable_release(r)})
    still_news = {_family_text(r) for r in report.new_families}
    resolves = {_family_text(t.upstream): t.track for t in report.tracks if t.upstream}
    top = max(recorded, key=_numbers) if recorded else ""
    for name, issue in filed.items():
        # Recorded, or passed over for a newer family: either way it is not
        # news any more. A family this run still reports is news, whatever
        # the record says about it — and so is one above the whole record.
        if issue["state"] != "open" or name in still_news or not top or _numbers(name) > _numbers(top):
            continue
        if str(issue.get("body") or "").startswith(NO_LONGER_NEWS):
            # Closed by the watch, and reopened by a person: a decision the
            # watch does not overrule. Said, and left open.
            done.append(f"left open: #{issue['number']} was reopened")
            continue
        if name in recorded:
            why = f"the bundle now records a release of family {name}"
        elif name in resolves:
            why = f"the offered track {resolves[name]!r} now resolves into it"
        else:
            newer = min((r for r in report.recorded if target.is_stable_release(r) and _family(r) > _family(name)),
                        key=_numbers)
            why = f"the bundle records a newer family, {_family_text(newer)}: this one is history"
        close(issue["number"], f"{NO_LONGER_NEWS}{checked}: {why}.", "closed:")
    return done


def _said(answer: Any) -> str:
    """What one answer says of an issue's state, in its own words."""
    if isinstance(answer, Exception):
        return f"was not answered ({answer})"
    state = answer.get("state") if isinstance(answer, dict) else None
    if state in ("open", "closed"):
        return f"said {state}"
    return f"said nothing of a state ({repr(answer)[:80]})"


def _state_of(*answers: Any) -> str:
    """What the answers say of an issue's state, in words they can all support.

    "is closed" only when every answer says closed; "OPEN" when none does;
    "may be OPEN" when they disagree, or one says nothing of a state.
    """
    states = [answer.get("state") if isinstance(answer, dict) else None for answer in answers]
    if states and all(state == "closed" for state in states):
        return "is closed"
    return "may be OPEN" if "closed" in states else "OPEN"


def _github(method: str, path: str, body: dict[str, Any] | None) -> Any:
    """One call to the REST API with the job's token — the only place the wire is touched."""
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if not token:
        raise urllib.error.URLError("GH_TOKEN is not set")
    request = urllib.request.Request(
        API + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "conwrt-wizard-bundle-watch",
        },
        method=method,
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        text = response.read().decode()
    return json.loads(text) if text.strip() else None


def selftest(repo: str, transport: Transport | None = None) -> str:
    """Prove the calls the watch files with, end to end, on one throwaway issue.

    Creates it, checks it was filed by the author the watch knows as its own,
    updates its body, closes it, and reads the state back. Returns the issue's
    URL. The issue is closed whatever happens after it exists.
    """
    transport = transport or _github
    made = transport("POST", f"/repos/{repo}/issues", {
        "title": SELFTEST_TITLE,
        "body": "Created by `scripts/wizard_bundle_watch.py --selftest` (workflow_dispatch).",
    })
    number = made.get("number") if isinstance(made, dict) else None
    if not isinstance(number, int) or isinstance(number, bool):
        raise ValueError(f"the new issue came back without a number: {str(made)[:200]!r}")
    failure: Exception | None = None
    try:
        login = made.get("user").get("login") if isinstance(made.get("user"), dict) else None
        if login != BOT:
            raise ValueError(f"the job files as {login!r}, not {BOT!r}: the watch would not know its own issues")
        transport("PATCH", f"/repos/{repo}/issues/{number}", {
            "body": f"Created and updated by `scripts/wizard_bundle_watch.py --selftest` (issue #{number}).",
        })
    except Exception as e:  # the issue exists: closed first, and said after
        failure = e
    try:
        close: Any = transport("PATCH", f"/repos/{repo}/issues/{number}", {"state": "closed"})
    except Exception as e:
        close = e
    try:
        read: Any = transport("GET", f"/repos/{repo}/issues/{number}", None)
    except Exception as e:
        read = e
    url = str(made.get("html_url") or "") if isinstance(made, dict) else ""
    where = f"the selftest issue #{number}" + (f" {url}" if url else "")
    if _state_of(close, read) != "is closed":
        raise ValueError(
            f"{failure or 'the filing path is not proven'}; {where} did not read back closed and may be OPEN "
            f"(the close request {_said(close)}; the read-back {_said(read)})"
        ) from failure
    if failure is not None:
        raise ValueError(f"{failure}; {where} was closed") from failure
    return str(made.get("html_url") or f"#{number}")


def read_releases(path: Path | None) -> list[str]:
    return read_releases_file(path) if path is not None else target.openwrt_releases()


class _Parser(argparse.ArgumentParser):
    """The watch's parser.

    A flag is never completed from its first letters — `--fil` accepted as
    `--file` would file with whatever token the environment holds — and a
    usage error is exit 3, "nothing was filed": not exit 2, which says "the
    listing could not be read".
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, allow_abbrev=False, **kwargs)

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(EXIT_NOT_FILED, f"{self.prog}: error: {message}\n")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--bundle", default=str(target.WIZARD_BUNDLE), help="the committed bundle to check")
    parser.add_argument("--releases-file", type=Path, default=None,
                        help="a saved listing of releases (one per line) instead of upstream's")
    parser.add_argument("--json", action="store_true",
                        help="the report, the exit code and what was filed, as one JSON document")
    parser.add_argument("--file", action="store_true",
                        help="turn a finding into an issue (GH_TOKEN, GH_REPO); a filed finding exits 0")
    parser.add_argument("--selftest", action="store_true",
                        help="prove the filing path once on one throwaway issue (GH_TOKEN, GH_REPO)")
    args = parser.parse_args(argv)
    repo = os.environ.get("GH_REPO") or os.environ.get("GITHUB_REPOSITORY") or ""
    document: dict[str, Any] = {
        "generated_at": "", "tracks": [], "new_families": [], "not_tracks": [],
        "unchecked": True, "exit": EXIT_UNCHECKED, "actions": [], "error": "",
    }
    report: Report | None = None
    stale = ""

    def finish(code: int, error: str = "") -> int:
        """Say the run once — one document with ``--json``, the report and its lines without — and exit."""
        document["exit"], document["error"] = code, error
        if report is not None:
            document["generated_at"] = report.generated_at
            document["tracks"] = [dataclasses.asdict(t) for t in report.tracks]
            document["not_tracks"] = list(report.not_tracks)
            document["unchecked"] = bool(report.unchecked or stale)
            document["new_families"] = [] if document["unchecked"] else list(report.new_families)
        if args.json:
            print(json.dumps(document, indent=2))  # one document, and nothing else on stdout
        elif report is not None:
            print(format_report(report))
            for line in document["actions"]:
                print(line)
            if stale:
                print(error)
        if error:
            print(f"wizard-bundle-watch: {error}", file=sys.stderr)
        return code

    if args.selftest:
        document["unchecked"] = None  # no window was looked at
        if not repo:
            return finish(EXIT_NOT_FILED, "GH_REPO is not set — nothing to prove against")
        try:
            document["selftest"] = f"filed as {BOT}, updated, closed and read back {selftest(repo)}"
        except Exception as e:
            return finish(EXIT_NOT_FILED, f"the filing path FAILED: {e}")
        if not args.json:
            print(f"selftest: {document['selftest']}")
        return finish(EXIT_CURRENT)

    bundle_path = Path(args.bundle)
    try:
        bundle = json.loads(bundle_path.read_text())
    except (OSError, ValueError, RecursionError) as e:
        return finish(EXIT_UNCHECKED, f"{bundle_path} could not be read: {e}")
    try:
        releases = read_releases(args.releases_file)
    except ValueError as e:  # undecodable, or a word that is not a release
        return finish(EXIT_UNCHECKED, f"the listing could not be read: {e}")
    try:
        report = watch(bundle, releases, target.bundle_releases(bundle_path))
    except ValueError as e:
        return finish(EXIT_UNCHECKED, f"{bundle_path} is not a bundle: {e}")
    checked = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    if report.unchecked:
        return finish(EXIT_UNCHECKED, "UNCHECKED — the listing could not be read, names no release for an offered "
                                      "track, names an older one than the bundle, or the bundle offers no track; this is "
                                      "not an all-clear, and nothing was filed")
    if not report.finding and not args.file:
        return finish(EXIT_CURRENT)
    if not args.file:
        return finish(EXIT_FINDING)
    if not repo:
        return finish(EXIT_NOT_FILED, "GH_REPO is not set — nothing filed")
    try:
        file_findings(report, repo, checked, done=document["actions"])
    except Stale as e:
        stale = str(e)
        return finish(EXIT_UNCHECKED, f"UNCHECKED — the listing names less than an open issue of this watch already "
                                       f"recorded ({e}): a window read in part is not a window that was looked at; "
                                       "nothing was filed and nothing was closed (to let a run pass regardless, close "
                                       "that issue)")
    except Exception as e:  # the issue is the signal: not filing it is the failure
        return finish(EXIT_NOT_FILED, f"could not file: {e}")
    return finish(EXIT_CURRENT)


if __name__ == "__main__":
    raise SystemExit(main())
