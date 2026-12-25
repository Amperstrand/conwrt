"""The wizard bundle watch — scripts/wizard_bundle_watch.py (#1391).

A watch that cannot say "unchecked" reports a clean window it never saw, and
a watch that files an issue on a failed read files a false alarm. These hold
both lines, and the issue loop: one issue per finding, updated while it
holds, closed by the watch when it no longer does — and nothing else touched:
not a person's issue, not a finding a person closed, not an answer from
GitHub that cannot be trusted.

A closed world: the bundle and the listing are scratch files, and nothing
here says what OpenWrt publishes today or which tracks the committed bundle
offers — those are the committed bundle's own tests' business.
"""
from __future__ import annotations

import ast
import contextlib
import importlib
import json
import sys
import urllib.error
from pathlib import Path
from typing import Any

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import profile.target as target  # noqa: E402

watch = importlib.import_module("wizard_bundle_watch")

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "wizard-bundle-watch.yml"
SCRIPT = ROOT / "scripts" / "wizard_bundle_watch.py"
# What the scratch bundle records under each track it offers. Old releases on
# purpose: they are fixture values, not a claim about upstream.
RECORDS = {"24": "24.10.4", "25": "25.12.6"}
RECORDED = list(RECORDS.values())  # what the bundle publishes — and a listing that leaves it current
ON_24, ON_25 = RECORDS["24"], RECORDS["25"]


def _newer(release: str, patch: int = 1) -> str:
    major, minor, number = release.split(".")
    return f"{major}.{minor}.{int(number) + patch}"


def _older(release: str) -> str:
    major, minor, number = release.split(".")
    return f"{major}.{minor}.{int(number) - 1}"


def _family_after(release: str) -> str:
    return f"{int(release.split('.')[0]) + 1}.01.0"


def _minor_after(release: str) -> str:
    major, minor, _ = release.split(".")
    return f"{major}.{int(minor) + 1}.0"


def _family(release: str) -> str:
    return ".".join(release.split(".")[:2])


def _spaced_out(body: str) -> str:
    """An editor re-aligned the table: two spaces around every cell."""
    return "\n".join(
        line.replace("| ", "|  ").replace(" |", "  |") if line.startswith("| ") and not line.startswith("|--") else line
        for line in body.split("\n")
    )


def _trailing_space(body: str) -> str:
    return body.replace("|\n\nTracks that moved", "| \n\nTracks that moved")


def _tabs(body: str) -> str:
    return "\n".join(line.replace("| ", "|\t").replace(" |", "\t|") if line.startswith("| ") else line for line in body.split("\n"))


def _indented(body: str) -> str:
    """An editor indented the table under a list item."""
    return "\n".join("  " + line if line.startswith("| ") and not line.startswith("|--") else line for line in body.split("\n"))


REARRAYED = [_spaced_out, _trailing_space, _tabs, _indented]
NOT_SET = object()  # a knob not turned (a knob may be set to None, "answered nothing")


def _bundle(tmp_path: Path, versions: tuple[str, ...] = ("24", "25"), extra: dict[str, str] | None = None) -> Path:
    """A bundle shaped like the committed one: one render per option, its
    header naming what RECORDS holds under that track (or *extra*[option])."""
    rendered: dict[str, dict[str, dict[str, dict[str, str]]]] = {"a-model": {"a-flow": {}}}
    for option in versions:
        release = (extra or {}).get(option) or RECORDS.get(option)
        assert release, f"the test must say what a scratch bundle records under {option!r}"
        rendered["a-model"]["a-flow"][option] = {
            "shell": f"#!/bin/sh\n# conwrt flow: a-flow on a-model\n# OpenWrt {release} · an_arch · apk\n"
        }
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps({
        "versions": list(versions),
        "generated_at": "2026-01-01 00:00 UTC",
        "models": [
            {"id": "a-model", "version": versions[0] if versions else "snapshot", "version_option": versions[0] if versions else ""},
            {"id": "b-model", "version": "snapshot", "version_option": ""},
        ],
        "rendered": rendered,
    }))
    return path


def _listing(tmp_path: Path, releases: list[str]) -> Path:
    path = tmp_path / "releases.txt"
    path.write_text("\n".join(releases) + "\n")
    return path


def _main_into(tmp_path: Path, argv: list[str]) -> tuple[int, str, str]:
    out, err = tmp_path / "out.txt", tmp_path / "err.txt"
    with out.open("w") as o, err.open("w") as e, contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
        code = watch.main(argv)
    return code, out.read_text(), err.read_text()


def _run(
    tmp_path: Path,
    releases: list[str],
    *more: str,
    versions: tuple[str, ...] = ("24", "25"),
    extra: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    return _main_into(tmp_path, [
        "--bundle", str(_bundle(tmp_path, versions, extra)),
        "--releases-file", str(_listing(tmp_path, releases)),
        *more,
    ])


class FakeGitHub:
    """The REST calls the watch makes, recorded; the issues it would answer with.

    A search answers with every issue the fake holds — a person's too, like
    the real search does — and the watch is expected to pick its own.
    """

    def __init__(self, *issues: dict[str, Any]):
        self.calls: list[tuple[str, str, dict[str, Any] | None]] = []
        self.issues: list[dict[str, Any]] = [dict(i) for i in issues]
        self.search_answer: Any = None  # set: the search answers this instead
        self.answer_state: str | None = None  # set: every issue answer claims this state
        self.create_login: str | None = None  # set: a new issue is filed by this author instead
        self.create_answer: Any = None  # set: a create answers this instead
        self.fail_patch = False  # set: every PATCH fails on the wire
        self.fail_create_prefix: str | None = None  # set: creating an issue whose title starts so fails on the wire
        self.orphan_patch: tuple[Any, bool] | None = None  # set: (the first PATCH's answer, whether the store applies it)
        self.orphan_read: Any = NOT_SET  # set: the first read of an issue answers this (an Exception is raised)

    @staticmethod
    def issue(title: str, number: int = 100, state: str = "open", login: str = watch.BOT, body: str = "old") -> dict[str, Any]:
        return {"number": number, "title": title, "state": state, "body": body, "user": {"login": login}}

    def with_state(self, issue: dict[str, Any]) -> dict[str, Any]:
        answer = dict(issue)
        if self.answer_state:
            answer["state"] = self.answer_state
        return answer

    def _apply(self, path: str, body: dict[str, Any]) -> None:
        number = int(path.rsplit("/", 1)[-1])
        issue = next(i for i in self.issues if i["number"] == number)
        issue.update({k: v for k, v in body.items() if k in ("title", "body", "state")})

    def __call__(self, method: str, path: str, body: dict[str, Any] | None) -> Any:
        self.calls.append((method, path, body))
        if method == "PATCH" and self.orphan_patch is not None:
            answer, applied = self.orphan_patch
            self.orphan_patch = None
            if isinstance(answer, Exception):
                raise answer
            if applied:
                self._apply(path, body)
            return answer
        if method == "GET" and "/issues/" in path and self.orphan_read is not NOT_SET:
            answer, self.orphan_read = self.orphan_read, NOT_SET
            if isinstance(answer, Exception):
                raise answer
            return answer
        if method == "GET" and path.startswith("/search/issues"):
            if self.search_answer is not None:
                return self.search_answer
            return {"total_count": len(self.issues), "items": [dict(i) for i in self.issues]}
        if method == "POST" and path.endswith("/comments"):
            return {}
        if method == "POST" and path.endswith("/issues"):
            if self.create_answer is not None:
                return self.create_answer
            assert body is not None
            if self.fail_create_prefix is not None and str(body["title"]).startswith(self.fail_create_prefix):
                raise urllib.error.HTTPError(path, 502, "Bad Gateway", {}, None)
            number = 500 + sum(1 for m, p, _ in self.calls[:-1] if m == "POST" and p.endswith("/issues"))
            made = self.issue(str(body["title"]), number, "open", self.create_login or watch.BOT, str(body["body"]))
            made["html_url"] = f"https://github.com/owner/repo/issues/{number}"
            self.issues.append(made)
            return self.with_state(made)
        if "/issues/" in path:
            number = int(path.rsplit("/", 1)[-1])
            issue = next(i for i in self.issues if i["number"] == number)
            if method == "PATCH":
                if self.fail_patch:
                    raise urllib.error.HTTPError(path, 500, "Server Error", {}, None)
                assert body is not None
                self._apply(path, body)
            return self.with_state(issue)
        return {}

    def sent(self, method: str, suffix: str) -> list[tuple[str, dict[str, Any]]]:
        return [(p, b) for m, p, b in self.calls if m == method and p.endswith(suffix) and b is not None]

    def creates(self) -> list[tuple[str, str]]:
        return [(str(b["title"]), str(b["body"])) for _, b in self.sent("POST", "/issues")]

    def patches(self) -> list[tuple[str, dict[str, Any]]]:
        return self.sent("PATCH", "")

    def writes(self) -> list[tuple[str, str]]:
        """Every call that is not a read."""
        return [(m, p) for m, p, _ in self.calls if m != "GET"]


@pytest.fixture
def github(monkeypatch) -> FakeGitHub:
    fake = FakeGitHub()
    monkeypatch.setattr(watch, "_github", fake)
    monkeypatch.setenv("GH_REPO", "owner/repo")
    monkeypatch.setenv("GH_TOKEN", "not-a-token")
    return fake


class TestTheWindow:
    def test_a_current_bundle_is_current(self, tmp_path: Path):
        code, out, err = _run(tmp_path, RECORDED)
        assert code == 0
        assert f"24: bundle {ON_24}, upstream {ON_24} — current" in out
        assert f"25: bundle {ON_25}, upstream {ON_25} — current" in out
        assert "new family" not in out
        assert err == ""

    def test_a_track_that_moved_names_both_releases(self, tmp_path: Path):
        code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24)])
        assert code == watch.EXIT_FINDING
        assert f"24: bundle {ON_24}, upstream {_newer(ON_24)} — moved" in out
        assert f"25: bundle {ON_25}, upstream {ON_25} — current" in out

    def test_a_release_candidate_is_not_a_release(self, tmp_path: Path):
        code, out, _ = _run(tmp_path, [*RECORDED, f"{_newer(ON_25)}-rc1"])
        assert code == 0
        assert f"25: bundle {ON_25}, upstream {ON_25} — current" in out

    def test_a_family_no_model_is_on_is_a_finding(self, tmp_path: Path):
        newer_family = _family_after(ON_25)
        code, out, _ = _run(tmp_path, [*RECORDED, newer_family])
        assert code == watch.EXIT_FINDING
        assert f"new family upstream: {newer_family} — no offered track resolves into it" in out
        assert f"25: bundle {ON_25}, upstream {ON_25} — current" in out

    def test_an_older_family_is_not_news(self, tmp_path: Path):
        older = f"{int(ON_24.split('.')[0]) - 1}.05.5"
        code, out, _ = _run(tmp_path, [*RECORDED, older])
        assert code == 0
        assert "new family" not in out

    def test_a_new_minor_of_an_offered_major_is_that_track_moving(self, tmp_path: Path):
        """25.13 under "25" is the 25 track moving — not a family nobody is on."""
        code, out, _ = _run(tmp_path, [*RECORDED, _minor_after(ON_25)])
        assert code == watch.EXIT_FINDING
        assert f"25: bundle {ON_25}, upstream {_minor_after(ON_25)} — moved" in out
        assert "new family" not in out

    def test_a_new_minor_of_a_narrow_track_is_a_family(self, tmp_path: Path):
        """Models pinned to "24.10" do not move to 24.11 by themselves: that is news."""
        code, out, _ = _run(tmp_path, [*RECORDED, _minor_after(ON_24)], versions=("24.10", "25"), extra={"24.10": ON_24})
        assert code == watch.EXIT_FINDING
        assert f"new family upstream: {_minor_after(ON_24)} — no offered track resolves into it" in out
        assert f"24.10: bundle {ON_24}, upstream {ON_24} — current" in out

    def test_a_missing_listing_file_is_unchecked_not_clean(self, tmp_path: Path):
        code, out, err = _main_into(tmp_path, ["--bundle", str(_bundle(tmp_path)), "--releases-file", str(tmp_path / "absent.txt")])
        assert code == watch.EXIT_UNCHECKED
        assert "UNCHECKED" in err
        assert "current" not in out

    def test_a_track_upstream_no_longer_lists_is_unchecked(self, tmp_path: Path):
        without_25 = [r for r in RECORDED if not r.startswith("25.")]
        code, out, err = _run(tmp_path, without_25)
        assert code == watch.EXIT_UNCHECKED
        assert f"25: bundle {ON_25}, upstream ? — unchecked" in out
        assert "UNCHECKED" in err

    def test_a_listing_that_names_an_older_release_is_unchecked_not_news(self, tmp_path: Path):
        """Releases are never withdrawn: upstream older than the bundle is a cut listing."""
        code, out, err = _run(tmp_path, [ON_24, _older(ON_25)])
        assert code == watch.EXIT_UNCHECKED
        assert f"25: bundle {ON_25}, upstream {_older(ON_25)} — unchecked" in out
        assert "OLDER" in out and "UNCHECKED" in err

    def test_a_bundle_that_offers_no_track_is_unchecked(self, tmp_path: Path):
        """Nothing to look at is not "looked, and current" — against a listing that moved."""
        code, out, err = _run(tmp_path, [*RECORDED, _newer(ON_24), _newer(ON_25)], versions=())
        assert code == watch.EXIT_UNCHECKED
        assert "current" not in out and "UNCHECKED" in err

    def test_an_option_that_is_a_full_release_is_reported_and_not_watched(self, tmp_path: Path):
        pinned = _newer(ON_24)
        code, out, err = _run(
            tmp_path, [*RECORDED, pinned, _newer(ON_24, 2), _newer(ON_25)],
            versions=("24", pinned, "25"), extra={pinned: pinned},
        )
        assert code == watch.EXIT_FINDING and err == ""
        assert f"{pinned!r}: an option that is not a track — not watched" in out
        assert f"24: bundle {pinned}, upstream {_newer(ON_24, 2)} — moved" in out
        assert f"25: bundle {ON_25}, upstream {_newer(ON_25)} — moved" in out

    @pytest.mark.parametrize("shape", ["[]", "null", '{"models": "a-model"}', '{"versions": "24"}', '{"versions": [24], "models": [7]}'])
    def test_a_bundle_of_the_wrong_shape_is_unchecked_not_a_crash(self, tmp_path: Path, shape: str):
        path = tmp_path / "wrong.json"
        path.write_text(shape)
        code, out, err = _main_into(tmp_path, ["--bundle", str(path), "--releases-file", str(_listing(tmp_path, [*RECORDED, _newer(ON_24)]))])
        assert code == watch.EXIT_UNCHECKED
        assert "is not a bundle" in err and "Traceback" not in err
        assert "current" not in out

    def test_an_unchecked_window_prints_no_new_family(self, tmp_path: Path):
        code, out, _ = _run(tmp_path, [ON_24, _family_after(ON_25)])
        assert code == watch.EXIT_UNCHECKED
        assert "new family" not in out

    def test_an_unchecked_window_json_names_no_new_family(self, tmp_path: Path):
        code, out, err = _run(tmp_path, [ON_24, _family_after(ON_25)], "--json")
        report = json.loads(out)  # one document, nothing else on stdout
        assert report["unchecked"] is True
        assert report["exit"] == code == watch.EXIT_UNCHECKED
        assert report["actions"] == []
        assert "UNCHECKED" in report["error"] and report["error"] in err
        assert report["new_families"] == []
        assert report["tracks"][1] == {"track": "25", "recorded": ON_25, "upstream": ""}

    def test_a_bundle_that_cannot_be_read_is_unchecked_not_a_crash(self, tmp_path: Path):
        code, out, err = _main_into(tmp_path, [
            "--bundle", str(tmp_path / "no-such-bundle.json"), "--releases-file", str(_listing(tmp_path, RECORDED)),
        ])
        assert code == watch.EXIT_UNCHECKED
        assert "could not be read" in err and "Traceback" not in err
        assert "current" not in out

    def test_the_exit_codes_are_what_the_workflow_and_humans_read(self):
        assert (watch.EXIT_CURRENT, watch.EXIT_UNCHECKED, watch.EXIT_NOT_FILED, watch.EXIT_FINDING) == (0, 2, 3, 10)

    def test_the_json_names_each_track_with_its_state(self, tmp_path: Path):
        code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24), _family_after(ON_25)], "--json")
        report = json.loads(out)
        assert report["tracks"] == [
            {"track": "24", "recorded": ON_24, "upstream": _newer(ON_24)},
            {"track": "25", "recorded": ON_25, "upstream": ON_25},
        ]
        assert report["unchecked"] is False
        assert report["new_families"] == [_family_after(ON_25)]
        assert report["exit"] == code == watch.EXIT_FINDING  # a finding, and --file was not given
        assert report["error"] == ""

    def test_the_json_names_what_was_filed(self, tmp_path: Path, github: FakeGitHub):
        code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24), _family_after(ON_25)], "--json", "--file")
        report = json.loads(out)
        assert report["exit"] == code == watch.EXIT_CURRENT
        assert [a.split(" #")[0] for a in report["actions"]] == [
            f"filed: {watch.BEHIND_TITLE}",
            f"filed: {watch.FAMILY_TITLE.format(family=_family(_family_after(ON_25)))}",
        ]

    @pytest.mark.parametrize("word", ["v25.12.7", "25.12.7/", "25.12", "December"])
    def test_a_listing_file_with_a_word_that_is_no_release_is_unchecked(self, tmp_path: Path, word: str):
        path = tmp_path / "releases.txt"
        path.write_text("\n".join([*RECORDED, _newer(ON_24), word]) + "\n")
        code, out, err = _main_into(tmp_path, ["--bundle", str(_bundle(tmp_path)), "--releases-file", str(path)])
        assert code == watch.EXIT_UNCHECKED
        assert "the listing could not be read" in err and repr(word) in err
        assert "current" not in out

    def test_a_listing_file_with_a_byte_order_mark_is_read(self, tmp_path: Path):
        path = tmp_path / "releases.txt"
        path.write_text("\ufeff" + "\n".join([_newer(ON_24), *RECORDED]) + "\n", encoding="utf-8")  # the moved one first
        code, out, _ = _main_into(tmp_path, ["--bundle", str(_bundle(tmp_path)), "--releases-file", str(path)])
        assert code == watch.EXIT_FINDING and f"24: bundle {ON_24}, upstream {_newer(ON_24)} — moved" in out

    def test_a_listing_file_that_is_a_directory_is_unchecked_not_a_crash(self, tmp_path: Path):
        code, out, err = _main_into(tmp_path, ["--bundle", str(_bundle(tmp_path)), "--releases-file", str(tmp_path)])
        assert code == watch.EXIT_UNCHECKED
        assert "the listing could not be read" in err and "Traceback" not in err
        assert "current" not in out


    def test_a_release_candidate_handed_to_watch_directly_is_no_news(self):
        """The reader passes one over; a caller handing one straight in is told the same."""
        bundle = {"versions": ["24", "25"], "rendered": {"a-model": {"a-flow": {
            track: {"shell": f"#!/bin/sh\n# OpenWrt {release} · an_arch · apk\n"} for track, release in RECORDS.items()}}}}
        report = watch.watch(bundle, [*RECORDED, f"{_newer(ON_25)}-rc1", f"{_newer(ON_25)}-SNAPSHOT"], RECORDED)
        assert report.finding is False
        assert [t.upstream for t in report.tracks] == RECORDED

    @pytest.mark.parametrize("model_option, rendered, said", [
        ("25", ["24"], "model 'a-model' starts on '25'"),
        ("24", ["24", "25"], "the render of a-model/a-flow is offered as '25'"),
    ], ids=["a model on a track nothing renders", "a render of a track nobody is offered"])
    def test_a_bundle_at_odds_with_itself_is_refused(self, tmp_path: Path, model_option, rendered, said):
        """`versions` says what the watch follows; a model or a render beyond it is a bundle that means two things."""
        path = tmp_path / "bundle.json"
        path.write_text(json.dumps({
            "versions": ["24"], "generated_at": "2026-01-01 00:00 UTC",
            "models": [{"id": "a-model", "version": model_option, "version_option": model_option}],
            "rendered": {"a-model": {"a-flow": {
                option: {"shell": f"#!/bin/sh\n# OpenWrt {RECORDS[option]} · an_arch · apk\n"} for option in rendered}}},
        }))
        code, out, err = _main_into(tmp_path, ["--bundle", str(path), "--releases-file", str(_listing(tmp_path, RECORDED))])
        assert code == watch.EXIT_UNCHECKED
        assert f"{path} is not a bundle: the bundle is at odds with itself, `versions` does not offer: {said}" in err
        assert "current" not in out and "Traceback" not in err

    def test_a_typo_in_a_flag_is_not_unchecked_and_no_flag_is_completed(self, monkeypatch, capsys):
        """`--fille` must not wear UNCHECKED's exit code; `--fil` must not be taken for `--file`.

        No token and no repository in the environment: taken for `--file`, the flag could reach for the wire.
        """
        for name in ("GH_REPO", "GITHUB_REPOSITORY", "GH_TOKEN", "GITHUB_TOKEN"):
            monkeypatch.delenv(name, raising=False)
        for flag in ("--fille", "--fil", "--f", "--file=no"):
            with pytest.raises(SystemExit) as stopped:
                watch.main([flag])
            assert stopped.value.code == watch.EXIT_NOT_FILED, flag
            assert "error:" in capsys.readouterr().err

    def test_the_json_is_one_document_on_every_exit_path(self, tmp_path: Path, monkeypatch):
        """A consumer reads stdout alone: every exit prints the document, with the exit code in it."""
        for name in ("GH_REPO", "GITHUB_REPOSITORY", "GH_TOKEN", "GITHUB_TOKEN"):
            monkeypatch.delenv(name, raising=False)
        deep = tmp_path / "deep.json"
        deep.write_text("[" * 100_000 + "]" * 100_000)
        (tmp_path / "raw.json").write_text("{not json")
        (tmp_path / "latin.txt").write_bytes(b"\xff\xfe")
        odd = tmp_path / "odd.json"
        odd.write_text(json.dumps({"versions": "24"}))
        bundle = _bundle(tmp_path)

        def listing(name: str, releases: list[str]) -> str:  # one file per case: they are all built before any runs
            path = tmp_path / f"{name}.txt"
            path.write_text("\n".join(releases) + "\n")
            return str(path)

        good = ["--bundle", str(bundle), "--releases-file", listing("behind", [*RECORDED, _newer(ON_24)])]
        current = ["--bundle", str(bundle), "--releases-file", listing("current", RECORDED)]
        cases = [
            (["--bundle", str(tmp_path / "nope.json"), "--releases-file", listing("current", RECORDED)], watch.EXIT_UNCHECKED),
            (["--bundle", str(tmp_path), "--releases-file", listing("current", RECORDED)], watch.EXIT_UNCHECKED),
            (["--bundle", str(tmp_path / "raw.json"), "--releases-file", listing("current", RECORDED)], watch.EXIT_UNCHECKED),
            (["--bundle", str(deep), "--releases-file", listing("current", RECORDED)], watch.EXIT_UNCHECKED),
            (["--bundle", str(odd), "--releases-file", listing("current", RECORDED)], watch.EXIT_UNCHECKED),
            (["--bundle", str(bundle), "--releases-file", str(tmp_path / "latin.txt")], watch.EXIT_UNCHECKED),
            (["--bundle", str(bundle), "--releases-file", str(tmp_path / "nowhere.txt")], watch.EXIT_UNCHECKED),
            (["--bundle", str(bundle), "--releases-file", listing("empty", [])], watch.EXIT_UNCHECKED),
            (["--bundle", str(bundle), "--releases-file", listing("older", [_older(r) for r in RECORDED])], watch.EXIT_UNCHECKED),
            (good, watch.EXIT_FINDING),
            ([*good, "--file"], watch.EXIT_NOT_FILED),  # no GH_REPO: nothing filed, and said so
            (current, watch.EXIT_CURRENT),
        ]
        for argv, expected in cases:
            code, out, err = _main_into(tmp_path, [*argv, "--json"])
            assert code == expected, argv
            document = json.loads(out)  # the whole of stdout, and nothing but it
            assert document["exit"] == code
            assert (document["error"] == "") == (code in (watch.EXIT_CURRENT, watch.EXIT_FINDING)), document
            assert (document["error"] == "") == (err == ""), "said on stderr when there is something to say, and not otherwise"
            assert set(document) == {"generated_at", "tracks", "new_families", "not_tracks", "unchecked", "exit", "actions", "error"}
            assert document["unchecked"] is (code == watch.EXIT_UNCHECKED)
            assert document["new_families"] == [] and document["actions"] == []

    def test_the_document_names_the_options_that_are_not_tracks(self, tmp_path: Path):
        code, out, _ = _run(tmp_path, RECORDED, "--json", versions=("24", "25", "25.12.6"), extra={"25.12.6": ON_25})
        assert code == 0
        assert json.loads(out)["not_tracks"] == ["25.12.6"]

    def test_the_selftest_is_a_document_too(self, tmp_path: Path, github: FakeGitHub):
        code, out, err = _main_into(tmp_path, ["--selftest", "--json"])
        document = json.loads(out)
        assert code == document["exit"] == 0 and err == ""
        assert document["selftest"] == f"filed as {watch.BOT}, updated, closed and read back https://github.com/owner/repo/issues/500"
        assert document["unchecked"] is None and document["tracks"] == [] and document["error"] == ""
        github.create_answer = {"message": "API rate limit exceeded for 1.2.3.4."}  # a create that is no issue
        code, out, err = _main_into(tmp_path, ["--selftest", "--json"])
        document = json.loads(out)
        assert code == document["exit"] == watch.EXIT_NOT_FILED
        assert document["error"].startswith("the filing path FAILED: the new issue came back without a number") and document["error"] in err


class TestTheIssueLoop:
    def test_a_moved_track_files_one_issue_naming_both_releases(self, tmp_path: Path, github: FakeGitHub):
        code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert code == 0
        assert [t for t, _ in github.creates()] == [watch.BEHIND_TITLE]
        body = github.creates()[0][1]
        assert f"| 24 | {ON_24} | {_newer(ON_24)} |" in body
        assert "Tracks that moved: `24` (1 on `24` model(s) start on them)." in body
        assert "python3 scripts/generate_site.py" in body
        assert "filed: " + watch.BEHIND_TITLE + " #500\n" in out

    def test_the_issue_is_updated_not_duplicated(self, tmp_path: Path, github: FakeGitHub):
        github.issues.append(FakeGitHub.issue(watch.BEHIND_TITLE))
        _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert github.creates() == []
        assert [(p, sorted(b)) for p, b in github.patches()] == [("/repos/owner/repo/issues/100", ["body"])]
        # The oracle the "nothing was written" assertions rest on sees a PATCH.
        assert github.writes() == [("PATCH", "/repos/owner/repo/issues/100")]

    def test_the_issue_is_closed_when_the_bundle_is_current_again(self, tmp_path: Path, github: FakeGitHub):
        github.issues.append(FakeGitHub.issue(watch.BEHIND_TITLE, body="the finding, as filed"))
        code, out, _ = _run(tmp_path, RECORDED, "--file")
        assert code == 0
        assert github.creates() == []
        assert [(p, sorted(b)) for p, b in github.patches()] == [("/repos/owner/repo/issues/100", ["body", "state"])]
        body = github.patches()[0][1]["body"]
        assert body.startswith("Resolved by the watch at ") and "the finding, as filed" in body

    def test_a_current_bundle_files_nothing(self, tmp_path: Path, github: FakeGitHub):
        _run(tmp_path, RECORDED, "--file")
        assert github.writes() == []

    def test_nothing_is_filed_on_an_unchecked_window(self, tmp_path: Path, github: FakeGitHub):
        code, _, _ = _run(tmp_path, [], "--file")
        assert code == watch.EXIT_UNCHECKED
        assert github.calls == []

    def test_a_new_family_files_its_own_issue_once(self, tmp_path: Path, github: FakeGitHub):
        family = _family_after(ON_25)
        _run(tmp_path, [*RECORDED, family], "--file")
        assert [t for t, _ in github.creates()] == [watch.FAMILY_TITLE.format(family=_family(family))]
        _run(tmp_path, [*RECORDED, family], "--file")
        assert len(github.creates()) == 1
        assert github.patches() == []

    def test_a_family_issue_stays_open_while_the_family_is_still_news(self, tmp_path: Path, github: FakeGitHub):
        family = _family_after(ON_25)
        github.issues.append(FakeGitHub.issue(watch.FAMILY_TITLE.format(family=_family(family))))
        _run(tmp_path, [*RECORDED, family], "--file")
        assert github.writes() == []

    def test_a_family_issue_is_closed_once_the_bundle_records_the_family(self, tmp_path: Path, github: FakeGitHub):
        family = _family_after(ON_25)
        github.issues.append(FakeGitHub.issue(watch.FAMILY_TITLE.format(family=_family(family))))
        code, _, _ = _run(tmp_path, [*RECORDED, family], "--file", versions=("24", "25", _family(family)), extra={_family(family): family})
        assert code == 0
        [(path, patch_body)] = github.patches()
        assert path == "/repos/owner/repo/issues/100" and patch_body["state"] == "closed"
        assert patch_body["body"].startswith("No longer news at ")
        assert f"the bundle now records a release of family {_family(family)}." in patch_body["body"]
        assert github.creates() == []

    def test_a_family_issue_a_person_closed_is_not_filed_again(self, tmp_path: Path, github: FakeGitHub):
        family = _family_after(ON_25)
        github.issues.append(FakeGitHub.issue(watch.FAMILY_TITLE.format(family=_family(family)), state="closed"))
        _run(tmp_path, [*RECORDED, family], "--file")
        assert github.writes() == []

    def test_a_family_issue_the_watch_closed_is_filed_again_after_a_rollback(self, tmp_path: Path, github: FakeGitHub):
        """On to 26, back off it: the family is news again."""
        family = _family_after(ON_25)
        title = watch.FAMILY_TITLE.format(family=_family(family))
        github.issues.append(FakeGitHub.issue(title, state="closed", body=f"{watch.NO_LONGER_NEWS}then: the bundle recorded it."))
        code, out, _ = _run(tmp_path, [*RECORDED, family], "--file")
        assert code == 0
        assert [t for t, _ in github.creates()] == [title]

    def test_a_family_the_models_skipped_is_closed_once_a_newer_one_is_recorded(self, tmp_path: Path, github: FakeGitHub):
        """26.01 was news; every model moved straight to 27.01. 26.01 is not news any more."""
        skipped, moved_to = _family_after(ON_25), f"{int(ON_25.split('.')[0]) + 2}.01.0"
        github.issues.append(FakeGitHub.issue(watch.FAMILY_TITLE.format(family=_family(skipped))))
        code, _, _ = _run(tmp_path, [*RECORDED, skipped, moved_to], "--file",
                          versions=("24", "25", _family(moved_to)), extra={_family(moved_to): moved_to})
        assert code == 0
        [(path, patch_body)] = github.patches()
        assert path == "/repos/owner/repo/issues/100" and patch_body["state"] == "closed"
        assert patch_body["body"].startswith(watch.NO_LONGER_NEWS)
        assert f"the bundle records a newer family, {_family(moved_to)}: this one is history." in patch_body["body"]
        assert "now records a release of family 25.12" not in patch_body["body"], "25.12 did not end it: 27.01 did"

    def test_a_stale_listing_closes_no_family_issue(self, tmp_path: Path, github: FakeGitHub):
        """Week two's page lacks the new family: that is not "the models moved on" — it is a page read in part."""
        family = _family_after(ON_25)
        github.issues.append(FakeGitHub.issue(watch.FAMILY_TITLE.format(family=_family(family))))
        code, _, err = _run(tmp_path, RECORDED, "--file")
        assert code == watch.EXIT_UNCHECKED
        assert "UNCHECKED" in err and f"recorded the family {_family(family)}" in err and "#100" in err
        assert github.writes() == []

    def test_the_search_is_for_this_repository_the_marker_and_every_state(self, tmp_path: Path, github: FakeGitHub):
        _run(tmp_path, RECORDED, "--file")
        method, path, body = github.calls[0]
        assert method == "GET" and body is None and path.startswith("/search/issues?")
        assert "repo%3Aowner/repo" in path, "scoped to the repository: an issue number means nothing else"
        assert "is%3Aissue" in path and "is%3Aopen" not in path, "closed issues too: a closed finding was declined"
        assert "in%3Atitle" in path and "wizard-bundle-watch" in path
        assert f"per_page={watch.SEARCH_PAGE}" in path and watch.SEARCH_PAGE >= 100

    def test_an_issue_the_watch_did_not_file_is_not_touched(self, tmp_path: Path, github: FakeGitHub):
        github.issues.extend([
            FakeGitHub.issue("something about the bundle, by a person", 100, login="a-person"),
            FakeGitHub.issue("releases: 24 moved", 101, login="a-person"),
            FakeGitHub.issue(f"{watch.MARKER} something else, filed by a person", 102, login="a-person"),
        ])
        _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert [p for _, p in github.writes()] == ["/repos/owner/repo/issues"]

    def test_an_issue_with_the_watch_title_filed_by_a_person_is_not_touched(self, tmp_path: Path, github: FakeGitHub):
        """The title is how a person quotes the watch; the author is how the watch knows its own."""
        github.issues.append(FakeGitHub.issue(watch.BEHIND_TITLE, 100, login="a-person", body="a person's notes"))
        _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert [t for t, _ in github.creates()] == [watch.BEHIND_TITLE]
        assert [p for _, p in github.writes()] == ["/repos/owner/repo/issues"]
        assert github.issues[0]["body"] == "a person's notes" and github.issues[0]["state"] == "open"

    def test_a_person_s_titled_issue_is_not_closed_either(self, tmp_path: Path, github: FakeGitHub):
        github.issues.append(FakeGitHub.issue(watch.BEHIND_TITLE, 100, login="a-person"))
        _run(tmp_path, RECORDED, "--file")
        assert github.writes() == [] and github.issues[0]["state"] == "open"

    @staticmethod
    def _finding_body(
        tmp_path: Path, upstream: str | None = None, tracks: tuple[str, str] = ("24", "25"), extra: dict[str, str] | None = None
    ) -> str:
        """What the watch files for a listing that moved a track — on a fake of its own, at a fixed time.

        *tracks*: (the track that moved, the one that did not), as the bundle offered them at the time.
        """
        moved, other = tracks
        recorded = [next(r for r in RECORDED if r.startswith(track + ".")) for track in tracks]
        fake = FakeGitHub()
        report = watch.watch(
            json.loads(_bundle(tmp_path, tracks, extra).read_text()), [*recorded, upstream or _newer(recorded[0])], recorded)
        watch.file_findings(report, "owner/repo", "2027-01-04 04:23 UTC", fake)
        return fake.creates()[0][1]

    def test_a_finding_a_person_closed_is_not_filed_again(self, tmp_path: Path, github: FakeGitHub):
        github.issues[:] = [FakeGitHub.issue(watch.BEHIND_TITLE, 100, state="closed", body=self._finding_body(tmp_path))]
        code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert code == 0
        assert out.endswith("not filed again: #100 was closed with this finding\n")
        assert github.writes() == []

    def test_a_changed_finding_is_filed_after_a_person_closed_the_old_one(self, tmp_path: Path, github: FakeGitHub):
        github.issues[:] = [FakeGitHub.issue(watch.BEHIND_TITLE, 100, state="closed", body=self._finding_body(tmp_path))]
        _run(tmp_path, [*RECORDED, _newer(ON_24, 2)], "--file")
        assert [t for t, _ in github.creates()] == [watch.BEHIND_TITLE]
        assert f"| 24 | {ON_24} | {_newer(ON_24, 2)} |" in github.creates()[0][1]

    @pytest.mark.parametrize("edited", [
        pytest.param(lambda body: body + "\n\nClosing: 24 does not move this quarter.", id="a reason written into the body"),
        pytest.param(lambda body: body.replace("\n", "\r\n"), id="saved from the web editor (CRLF)"),
        pytest.param(lambda body: "Won't fix.\n\n<!-- rows removed by hand -->", id="the finding edited away"),
        *[
            pytest.param(edit, id=name)
            for edit, name in zip(REARRAYED, ["row re-aligned by hand", "one trailing space after the row", "tabs for spaces",
                                              "the table indented under a list item"], strict=True)
        ],
        pytest.param(lambda body: body + f"\n\nFor later:\n\n| 24.10 | {ON_24} | {_newer(ON_24)} |\n", id="a note holding a table of another track"),
    ])
    def test_a_decline_is_read_through_a_person_s_edits(self, tmp_path: Path, github: FakeGitHub, edited):
        github.issues[:] = [
            FakeGitHub.issue(watch.BEHIND_TITLE, 100, state="closed", body=edited(self._finding_body(tmp_path))),
        ]
        code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert code == 0
        assert out.endswith("not filed again: #100 was closed with this finding\n")
        assert github.writes() == []

    @pytest.mark.parametrize("edit", REARRAYED, ids=["re-aligned", "trailing space", "tabs", "indented"])
    def test_whitespace_is_not_the_finding_so_an_edited_decline_holds_no_new_one(self, tmp_path: Path, github: FakeGitHub, edit):
        """The same decline, the table re-aligned — a different finding is still news."""
        github.issues[:] = [
            FakeGitHub.issue(watch.BEHIND_TITLE, 100, state="closed", body=edit(self._finding_body(tmp_path))),
        ]
        code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24, 2)], "--file")
        assert code == 0 and f"filed: {watch.BEHIND_TITLE} #500" in out
        assert f"| 24 | {ON_24} | {_newer(ON_24, 2)} |" in github.creates()[0][1]

    def test_a_crlf_saved_closed_issue_with_an_older_finding_is_no_decline(self, tmp_path: Path, github: FakeGitHub):
        closed = self._finding_body(tmp_path).replace("\n", "\r\n")  # 24 moved by one
        github.issues[:] = [FakeGitHub.issue(watch.BEHIND_TITLE, 100, state="closed", body=closed)]
        code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24, 2)], "--file")  # now by two
        assert code == 0 and f"filed: {watch.BEHIND_TITLE} #500" in out

    def test_an_open_issue_saved_from_the_web_editor_is_not_rewritten(self, tmp_path: Path, github: FakeGitHub):
        github.issues[:] = [FakeGitHub.issue(watch.BEHIND_TITLE, 100, body=self._finding_body(tmp_path).replace("\n", "\r\n"))]
        _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert github.writes() == [], "only the line endings differ"

    def test_the_watch_s_own_duplicate_close_is_not_read_as_a_decline(self, tmp_path: Path, github: FakeGitHub):
        """Two runs filed at once and the watch closed the extra: that close is nobody's decision."""
        moved = _newer(ON_24)
        github.issues.extend([FakeGitHub.issue(watch.BEHIND_TITLE, 100, body="x"), FakeGitHub.issue(watch.BEHIND_TITLE, 101, body="x")])
        _run(tmp_path, [*RECORDED, moved], "--file")  # behind: the duplicate goes
        # The bundle is regenerated — it records the release the listing names — and is current again.
        _run(tmp_path, [*RECORDED, moved], "--file", extra={"24": moved})
        assert github.issues[0]["body"].startswith(watch.RESOLVED) and github.issues[1]["body"] == f"{watch.DUPLICATE}100: two runs filed at once."
        _run(tmp_path, [*RECORDED, _newer(ON_24, 2)], "--file", extra={"24": moved})  # behind by more
        assert f"| 24 | {moved} | {_newer(ON_24, 2)} |" in github.creates()[0][1]

    def test_a_family_issue_stays_open_across_weeks_while_the_family_is_still_news(self, tmp_path: Path, github: FakeGitHub):
        """A new minor under a major that is not the newest recorded: news week after week."""
        family = _family(_minor_after(ON_24))
        github.issues[:] = [FakeGitHub.issue(watch.FAMILY_TITLE.format(family=family), 100, body="the reminder")]
        for _ in range(2):
            _, out, _ = _run(tmp_path, [*RECORDED, _minor_after(ON_24)], "--file", versions=("24.10", "25"), extra={"24.10": ON_24})
            assert f"new family upstream: {_minor_after(ON_24)}" in out
        assert github.writes() == []

    def test_a_family_with_two_releases_is_filed_naming_the_newest(self, tmp_path: Path, github: FakeGitHub):
        _, out, _ = _run(tmp_path, [*RECORDED, "26.01.0", "26.01.1"], "--file")
        assert "new family upstream: 26.01.1" in out
        assert "`26.01.1`" in github.creates()[0][1] and "26.01.0" not in github.creates()[0][1]

    def test_a_family_issue_a_person_closed_is_left_alone(self, tmp_path: Path, github: FakeGitHub):
        """A family the record has passed, whose issue a person closed: no second close, no new body."""
        title = watch.FAMILY_TITLE.format(family=_family(_minor_after(ON_24)))
        github.issues[:] = [FakeGitHub.issue(title, 100, state="closed", body="Won't do this year.")]
        _run(tmp_path, RECORDED, "--file")
        assert github.writes() == []
        assert github.issues[0]["body"] == "Won't do this year."

    def test_a_create_answering_without_an_author_is_a_failure(self, tmp_path: Path, github: FakeGitHub):
        github.create_answer = {"number": 500}  # no `user` at all
        code, _, err = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert code == watch.EXIT_NOT_FILED and "the job files as None" in err

    @pytest.mark.parametrize("answer", [{"number": True}, {"number": "500"}, {"message": "created"}])
    def test_a_create_answering_with_no_number_of_its_own_is_a_failure(self, tmp_path: Path, github: FakeGitHub, answer):
        github.create_answer = answer
        code, _, err = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert code == watch.EXIT_NOT_FILED and "without a number" in err
        assert github.writes() == [("POST", "/repos/owner/repo/issues")]

    def test_an_issue_filed_by_another_author_that_cannot_be_closed_is_said_so(self, tmp_path: Path, github: FakeGitHub):
        github.create_login = "conwrt-release-bot[bot]"
        github.fail_patch = True
        code, _, err = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert code == watch.EXIT_NOT_FILED
        assert "issue #500 is NOT tracked and OPEN" in err and "the close request was not answered" in err
        assert "the read-back said open" in err
        assert github.issues[-1]["state"] == "open"

    def test_an_issue_filed_by_another_author_whose_close_is_not_applied_is_said_so(self, tmp_path: Path, github: FakeGitHub):
        github.create_login = "conwrt-release-bot[bot]"
        github.answer_state = "open"  # every answer claims the issue is open
        code, _, err = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert code == watch.EXIT_NOT_FILED
        assert "issue #500 is NOT tracked and OPEN" in err, "said of what the answers said, both: open"
        assert "the close request said open; the read-back said open" in err
        assert github.issues[-1]["state"] == "closed"  # the answers lied; the run may only say what it heard

    def test_github_s_own_repository_variable_stands_in_for_gh_repo(self, tmp_path: Path, monkeypatch, github: FakeGitHub):
        monkeypatch.delenv("GH_REPO")
        monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
        code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert code == 0 and f"filed: {watch.BEHIND_TITLE} #500" in out

    def test_a_listing_file_may_carry_comments(self, tmp_path: Path, github: FakeGitHub):
        path = tmp_path / "releases.txt"
        path.write_text(f"{ON_24}  # what the bundle has\n{ON_25} # the same\n{_newer(ON_24)}\n")
        code, out, _ = _main_into(tmp_path, ["--bundle", str(_bundle(tmp_path)), "--releases-file", str(path), "--file"])
        assert code == 0 and f"filed: {watch.BEHIND_TITLE} #500" in out

    def test_an_issue_filed_by_another_author_is_a_failure_and_is_closed(self, tmp_path: Path, github: FakeGitHub):
        """A token whose author the search will not recognise must not leave untracked issues behind."""
        github.create_login = "conwrt-release-bot[bot]"
        for _ in range(2):  # every Monday the same
            code, _, err = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
            assert code == watch.EXIT_NOT_FILED
            assert "the job files as 'conwrt-release-bot[bot]', not 'github-actions[bot]'" in err
        created = [i for i in github.issues if i["number"] >= 500]
        assert [i["state"] for i in created] == ["closed", "closed"]
        assert "Filed by a token whose author is 'conwrt-release-bot[bot]'" in created[0]["body"]

    def test_a_create_that_answers_without_a_number_is_a_failure(self, tmp_path: Path, github: FakeGitHub):
        github.create_answer = {"message": "created, but no number"}
        code, _, err = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert code == watch.EXIT_NOT_FILED and "without a number" in err

    def test_the_issue_loop_refuses_an_unchecked_report_from_any_caller(self, github: FakeGitHub):
        report = watch.watch(json.loads('{"versions": ["24", "25"]}'), [], RECORDED)
        assert report.unchecked
        with pytest.raises(ValueError, match="an unchecked window files nothing"):
            watch.file_findings(report, "owner/repo", "2027-01-04 04:23 UTC", github)
        assert github.calls == []

    def test_the_watch_s_own_close_is_not_read_as_a_decline(self, tmp_path: Path, github: FakeGitHub):
        """Bundle behind, then current (the watch closes), then behind by the same distance again."""
        first = FakeGitHub()
        first.issues.append(FakeGitHub.issue(watch.BEHIND_TITLE, 100, body="the finding, as filed"))
        bundle = json.loads(_bundle(tmp_path).read_text())
        watch.file_findings(watch.watch(bundle, RECORDED, RECORDED), "owner/repo", "2027-01-04 04:23 UTC", first)
        assert first.issues[0]["state"] == "closed"
        github.issues[:] = first.issues
        _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert [t for t, _ in github.creates()] == [watch.BEHIND_TITLE]

    def test_the_same_finding_is_not_rewritten_weekly(self, tmp_path: Path, github: FakeGitHub):
        github.issues[:] = [FakeGitHub.issue(watch.BEHIND_TITLE, 100, body=self._finding_body(tmp_path))]
        _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert github.writes() == [], "only the time of checking changed"

    def test_an_update_writes_the_body_and_never_a_state(self, tmp_path: Path, github: FakeGitHub):
        """The search runs behind the truth: an issue a person closed a moment ago stays closed."""
        github.issues.append(FakeGitHub.issue(watch.BEHIND_TITLE, body="an older finding"))
        _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        [(path, patch_body)] = github.patches()
        assert path == "/repos/owner/repo/issues/100"
        assert patch_body["body"].startswith("The committed wizard bundle (`docs/wizard-bundle.json`")
        assert "state" not in patch_body

    def test_a_newest_first_search_answer_still_keeps_the_oldest(self, tmp_path: Path, github: FakeGitHub):
        """GitHub's search answers in its own order, not by number."""
        github.issues.extend([FakeGitHub.issue(watch.BEHIND_TITLE, 102), FakeGitHub.issue(watch.BEHIND_TITLE, 101)])
        _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        closed = [p for p, b in github.patches() if b.get("state") == "closed"]
        assert closed == ["/repos/owner/repo/issues/102"]
        assert github.patches()[0][1]["body"] == "Duplicate of #101: two runs filed at once."
        assert [i["number"] for i in github.issues if i["state"] == "open"] == [101]

    def test_two_issues_filed_at_once_leave_the_oldest(self, tmp_path: Path, github: FakeGitHub):
        github.issues.extend([FakeGitHub.issue(watch.BEHIND_TITLE, 100, body="x"), FakeGitHub.issue(watch.BEHIND_TITLE, 101, body="x")])
        _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert github.creates() == []
        assert [(p, b.get("state")) for p, b in github.patches()] == [
            ("/repos/owner/repo/issues/101", "closed"),  # the duplicate goes
            ("/repos/owner/repo/issues/100", None),  # the oldest carries the finding
        ]
        assert github.patches()[0][1]["body"] == "Duplicate of #100: two runs filed at once."
        assert [i["number"] for i in github.issues if i["state"] == "open" and i["title"] == watch.BEHIND_TITLE] == [100]

    def test_a_close_that_does_not_read_back_is_a_failure(self, tmp_path: Path, github: FakeGitHub):
        github.issues.append(FakeGitHub.issue(watch.BEHIND_TITLE))
        github.answer_state = "open"
        code, _, err = _run(tmp_path, RECORDED, "--file")
        assert code == watch.EXIT_NOT_FILED
        assert "#100 did not read back closed" in err

    @pytest.mark.parametrize("answer", [
        {"message": "API rate limit exceeded for 1.2.3.4."},
        {"total_count": 2, "items": [FakeGitHub.issue(watch.BEHIND_TITLE)]},
        {"total_count": 1, "items": [FakeGitHub.issue(watch.BEHIND_TITLE) | {"title": None}]},
        {"total_count": 1, "items": ["not an issue"]},
        {"total_count": 1, "items": [{"title": f"{watch.MARKER} no number, no state"}]},
        ["not a search result"],
        {"total_count": 1, "items": {"not": "a list"}},  # an answer that is an object where the list is
        [],
        "items",
        {"total_count": 0, "incomplete_results": True, "items": []},  # a search that timed out
        {"total_count": 1, "incomplete_results": True, "items": [FakeGitHub.issue(watch.BEHIND_TITLE)]},
    ])
    def test_a_search_answer_that_cannot_be_trusted_files_nothing(self, tmp_path: Path, github: FakeGitHub, answer: Any):
        """Read as "nothing is open", any of these files a duplicate."""
        github.search_answer = answer
        code, _, err = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert code == watch.EXIT_NOT_FILED
        assert "could not file" in err
        assert github.writes() == []

    def test_a_filing_failure_is_its_own_exit_code(self, tmp_path: Path, monkeypatch):
        def refusing(method: str, path: str, body: dict | None):
            raise urllib.error.URLError("403 Resource not accessible by integration")
        monkeypatch.setattr(watch, "_github", refusing)
        monkeypatch.setenv("GH_REPO", "owner/repo")
        monkeypatch.setenv("GH_TOKEN", "not-a-token")
        code, _, err = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert code == watch.EXIT_NOT_FILED
        assert "could not file" in err

    def test_without_a_repository_nothing_is_filed_and_nothing_is_asked(self, tmp_path: Path, monkeypatch, github: FakeGitHub):
        monkeypatch.delenv("GH_REPO", raising=False)
        monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
        code, _, err = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert code == watch.EXIT_NOT_FILED
        assert "GH_REPO is not set — nothing filed" in err
        assert github.calls == []

    def test_the_wire_is_never_touched_without_a_token(self, monkeypatch):
        monkeypatch.delenv("GH_TOKEN", raising=False)
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        with pytest.raises(urllib.error.URLError, match="GH_TOKEN is not set"):
            watch._github("GET", "/search/issues?q=x", None)


    # --- round 4: the record is the finding, the issues are the memory -----------------

    @staticmethod
    def _table_only(body: str) -> str:
        """The same finding as the watch filed it before it kept a record: the table, nothing after."""
        return body[: body.index(watch._RECORD_HEAD)].rstrip()

    def test_the_finding_is_recorded_on_the_last_line_of_the_issue(self, tmp_path: Path, github: FakeGitHub):
        _run(tmp_path, [*RECORDED, _newer(ON_24), _newer(ON_25)], "--file")
        [(_, body)] = github.creates()
        assert body.splitlines()[-1] == f"<!-- wizard-bundle-watch finding: 24={_newer(ON_24)}; 25={_newer(ON_25)} -->"
        assert f"| 24 | {ON_24} | {_newer(ON_24)} |\n| 25 | {ON_25} | {_newer(ON_25)} |" in body
        assert "the watch reads its own record of it, the last line of this issue" in body

    @pytest.mark.parametrize("line", [
        "<!-- wizard-bundle-watch finding: 24=tomorrow -->",
        "<!-- wizard-bundle-watch finding: nope=24.10.9 -->",
        "<!-- wizard-bundle-watch finding: 24=24.10.9-rc1 -->",
        "<!-- wizard-bundle-watch finding:  -->",
        "Filed by hand: 24=24.10.9",
    ], ids=["a word for a release", "a word for a track", "a release candidate", "nothing in it", "not the watch's line"])
    def test_a_record_that_does_not_read_as_one_is_no_record(self, line):
        assert watch._finding(line) is None

    def test_a_record_reads_through_windows_line_ends_and_past_a_quotation(self):
        recorded = f"{watch._RECORD_HEAD}24={_newer(ON_24)}; 25={_newer(ON_25)} -->"
        assert watch._finding(f"the table\r\n\r\n{recorded}\r\n") == {"24": _newer(ON_24), "25": _newer(ON_25)}
        assert watch._finding(f"{recorded}\n\na person's note quoting it: {recorded}") == {"24": _newer(ON_24), "25": _newer(ON_25)}

    def test_the_table_is_read_through_an_editor_s_layout(self):
        """A finding filed before there was a record: its table, as filed — and as an editor may leave it."""
        report = watch.watch({"versions": ["24", "25"]}, [*RECORDED, _newer(ON_24)], RECORDED)
        table = self._table_only(watch._issue_body_behind(report, "2027-01-04 04:23 UTC"))
        assert watch._pairs(table, {"24", "25"}) == {("24", _newer(ON_24))}, "the control: the table as filed"
        for edit in REARRAYED:
            moved = edit(table)
            assert moved != table, f"{edit.__name__} edits nothing: what follows would prove only the control"
            assert watch._pairs(moved, {"24", "25"}) == {("24", _newer(ON_24))}, edit.__name__

    def test_a_regenerated_bundle_still_behind_is_not_a_new_finding(self, tmp_path: Path, github: FakeGitHub):
        """24.10.4 → 24.10.8 in the bundle, upstream at 24.10.9: "not to 24.10.9" is the same decision."""
        moved = _newer(ON_24, 5)
        github.issues[:] = [FakeGitHub.issue(watch.BEHIND_TITLE, 100, state="closed", body=self._finding_body(tmp_path, moved))]
        code, out, _ = _run(tmp_path, [*RECORDED, moved], "--file", extra={"24": _newer(ON_24, 4)})
        assert code == 0 and out.endswith("not filed again: #100 was closed with this finding\n")
        assert github.writes() == []

    @pytest.mark.parametrize("keep_the_record", [True, False], ids=["with its record", "table only"])
    def test_a_decline_under_one_track_set_does_not_silence_a_track_never_declined(self, tmp_path: Path, github: FakeGitHub, keep_the_record):
        """The bundle offered 24.10 and 25 when a person declined 24.10's move; it offers 24 and 25 now."""
        body = self._finding_body(tmp_path, tracks=("24.10", "25"), extra={"24.10": ON_24})
        closed = body if keep_the_record else self._table_only(body)
        github.issues[:] = [FakeGitHub.issue(watch.BEHIND_TITLE, 100, state="closed", body=closed)]
        code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")  # `24` moves: news — nobody declined it
        assert code == 0 and out.endswith(f"filed: {watch.BEHIND_TITLE} #500\n"), "a track never declined is not silenced"
        assert f"| 24 | {ON_24} | {_newer(ON_24)} |" in github.creates()[0][1]
        code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24), _newer(ON_25, 2)], "--file")  # `25` too: the same finding, grown
        assert code == 0 and out.endswith(f"updated: {watch.BEHIND_TITLE}\n") and len(github.creates()) == 1

    _EDITS: list[tuple[Any, str, bool]] = [
        (lambda b: b.replace(f"| {_newer(ON_24)} |", f"| {_newer(ON_24)} | not this quarter |"), "a fourth column", False),
        (lambda b: b.replace(f"| {_newer(ON_24)} |", f"| {_newer(ON_24)} (soon) |"), "a word inside the upstream cell", False),
        (lambda b: b.replace(f"| 24 | {ON_24} | {_newer(ON_24)} |", f"> | 24 | {ON_24} | {_newer(ON_24)} |"), "the row in a block quote", False),
        (lambda b: b.replace(f"| {_newer(ON_24)} |", f"| {_newer(ON_24)} |\u00a0"), "a no-break space after the last pipe", False),
        (lambda b: b.replace(f"| 24 | {ON_24} | {_newer(ON_24)} |", f"| **24** | **{ON_24}** | **{_newer(ON_24)}** |"), "every cell in bold", False),
        (lambda b: b.replace(f"| 24 | {ON_24} | {_newer(ON_24)} |", f"| {ON_24[:-1]}0{ON_24[-1]} | {ON_24} | {_newer(ON_24)} |"), "the track zero-padded", False),
        (lambda b: b.replace(f"| 24 | {ON_24} | {_newer(ON_24)} |", f"| {_family(ON_24)} | {ON_24} | {_newer(ON_24)} |"), "the track written as its family", False),
        (lambda b: b.replace(f"| 24 | {ON_24} | {_newer(ON_24)} |", "| 3 | three | 333 |"), "a table of the person's own instead of the row", False),
        (lambda b: b.replace(f"| 24 | {ON_24} | {_newer(ON_24)} |", "Not this quarter."), "the row deleted, a sentence instead", True),
        (lambda b: b.replace(f"| 24 | {ON_24} | {_newer(ON_24)} |\n", ""), "the header and rule kept, the data row deleted", True),
    ]

    @pytest.mark.parametrize("edit, name, _", _EDITS, ids=[name for _, name, _ in _EDITS])
    def test_no_edit_of_a_closed_finding_silences_the_next_one(self, tmp_path: Path, github: FakeGitHub, edit, name, _):
        """What the watch files today: the finding is its record, the last line — the table is for people."""
        github.issues[:] = [FakeGitHub.issue(watch.BEHIND_TITLE, 100, state="closed", body=edit(self._finding_body(tmp_path)))]
        code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert code == 0 and out.endswith("not filed again: #100 was closed with this finding\n"), "the same finding, the table edited"
        assert github.writes() == []
        code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24, 2)], "--file")
        assert code == 0 and out.endswith(f"filed: {watch.BEHIND_TITLE} #500\n"), "a new finding is filed"

    @pytest.mark.parametrize("edit, name, silent", _EDITS, ids=[name for _, name, _ in _EDITS])
    def test_a_table_only_finding_edited_beyond_reading_is_not_held_to_silence(self, tmp_path, github, edit, name, silent):
        """Filed before there was a record: the table is all there is, and one that no longer reads is loud.

        Except a table simply gone, which declines every finding on the offered tracks (documented in the script).
        """
        table = self._table_only(self._finding_body(tmp_path))
        github.issues[:] = [FakeGitHub.issue(watch.BEHIND_TITLE, 100, state="closed", body=edit(table))]
        code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert code == 0
        if silent:
            assert out.endswith("not filed again: #100 was closed with this finding\n") and github.creates() == []
            return
        assert out.endswith(f"filed: {watch.BEHIND_TITLE} #500\n"), "an issue holding a table nobody can read is no decision"
        code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24, 2)], "--file")
        assert code == 0 and out.endswith(f"updated: {watch.BEHIND_TITLE}\n") and len(github.creates()) == 1

    @pytest.mark.parametrize("keep_the_record", [True, False], ids=["with its record", "table only"])
    def test_a_closing_note_naming_a_later_release_declines_nothing_later(self, tmp_path, github, keep_the_record):
        """"Closing: not before 24.10.11." — a row-shaped note. 24 moving by exactly 24.10.11 is news."""
        body = self._finding_body(tmp_path)
        note = f"\n\nFor later:\n\n| 24 | {ON_24} | {_newer(ON_24, 7)} |\n"
        closed = body + note if keep_the_record else self._table_only(body) + note
        github.issues[:] = [FakeGitHub.issue(watch.BEHIND_TITLE, 100, state="closed", body=closed)]
        _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")  # the finding again
        code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24, 7)], "--file")  # by exactly the noted release
        assert code == 0 and "not filed again" not in out
        assert [t for t, _ in github.creates()] == [watch.BEHIND_TITLE], "a finding nobody declined is filed"

    @pytest.mark.parametrize("said", [
        "Duplicate of #99: same as the 24.10.9 upgrade ticket.",
        "Resolved by the watch at 2027-01-04 04:23 UTC: I regenerated the bundle by hand.",
        "Duplicate of #99: two runs filed at once. And again.",
    ], ids=["a person's duplicate", "a person's resolution", "the watch's words and more"])
    def test_a_person_s_close_that_begins_like_the_watch_s_own_is_a_person_s(self, tmp_path: Path, github: FakeGitHub, said):
        github.issues[:] = [FakeGitHub.issue(watch.BEHIND_TITLE, 100, state="closed", body=said)]
        for _ in range(3):  # every Monday the same page
            code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
            assert code == 0 and out.endswith("not filed again: #100 was closed with this finding\n")
        assert github.creates() == []

    def test_the_watch_s_own_closes_are_known_whole(self):
        own = [f"{watch.DUPLICATE}99: two runs filed at once.", f"{watch.RESOLVED}2027-01-04 04:23 UTC{watch.RESOLVED_WHAT}"]
        assert all(watch._OWN_CLOSE.match(body) for body in own)
        assert watch._OWN_CLOSE.match(f"{own[1]}\n\n---\n\nThe finding, as it was filed:\n\n| 24 | 24.10.4 | 24.10.5 |")
        assert watch._OWN_CLOSE.match("Duplicate of #99: same as the 24.10.9 ticket.") is None
        assert watch._OWN_CLOSE.match(f"{watch.RESOLVED}yesterday{watch.RESOLVED_WHAT}") is None
        assert watch._OWN_CLOSE.match(f"{own[0]} And again.") is None, "the watch's words and more: a person's"

    def test_a_listing_behind_the_watch_s_own_issue_is_unchecked_and_closes_nothing(self, tmp_path: Path, github: FakeGitHub):
        """Week two's page answers last week's: every track reads current, and the open finding would be closed as resolved."""
        family = _family_after(ON_25)
        family_title = watch.FAMILY_TITLE.format(family=_family(family))
        code, _, _ = _run(tmp_path, [*RECORDED, _newer(ON_24), family], "--file")
        assert code == 0 and [t for t, _ in github.creates()] == [watch.BEHIND_TITLE, family_title]
        # The page lags a week: neither the new release nor the new family is on it. The bundle is behind as ever.
        code, out, err = _run(tmp_path, RECORDED, "--file")
        assert code == watch.EXIT_UNCHECKED and "UNCHECKED" in err
        assert f"issue #500 recorded 24 at {_newer(ON_24)}, the listing names {ON_24}" in err
        assert "nothing was filed and nothing was closed" in err and "close that issue" in err
        assert "24: bundle 24.10.4, upstream 24.10.4 — current" in out and out.count("UNCHECKED") == 1, "the report, and why it is not believed"
        assert [w for w in github.writes() if w[0] != "POST"] == [] and len(github.creates()) == 2
        assert [i["state"] for i in github.issues] == ["open", "open"]
        # The same under --json: unchecked, and no family called new.
        code, out, _ = _run(tmp_path, RECORDED, "--file", "--json")
        document = json.loads(out)
        assert code == document["exit"] == watch.EXIT_UNCHECKED
        assert document["unchecked"] is True and document["new_families"] == [] and document["actions"] == []
        # The fresh page again: what was filed stands, and nothing is written.
        code, out, _ = _run(tmp_path, [*RECORDED, _newer(ON_24), family], "--file")
        assert code == 0 and f"new family upstream: {family}" in out
        assert [w for w in github.writes() if w[0] != "POST"] == [] and len(github.creates()) == 2

    def test_a_stale_page_leaves_the_new_minor_family_s_issue_open(self, tmp_path: Path, github: FakeGitHub):
        """24.11.0 is news while no bundle records it; a page without it is not "the bundle moved on".

        The bundle's `24` track is a narrow one (`24.10`), so the new minor is no track moving: the family alone is news.
        """
        minor = _minor_after(ON_24)
        narrow = {"versions": ("24.10", "25"), "extra": {"24.10": ON_24}}
        code, _, _ = _run(tmp_path, [*RECORDED, minor], "--file", **narrow)
        assert code == 0
        assert [t for t, _ in github.creates()] == [watch.FAMILY_TITLE.format(family=_family(minor))], "a minor family, news under the top major"
        code, _, err = _run(tmp_path, [*RECORDED, _older(ON_24)], "--file", **narrow)  # a page from before the family
        assert code == watch.EXIT_UNCHECKED and f"issue #500 recorded the family {_family(minor)}" in err
        assert [i["state"] for i in github.issues] == ["open"]
        code, _, _ = _run(tmp_path, [*RECORDED, minor], "--file", **narrow)
        assert code == 0 and len(github.creates()) == 1, "not filed twice"

    def test_a_closed_issue_is_no_memory(self, tmp_path: Path, github: FakeGitHub):
        """A closed finding may be a decision: a listing that no longer names it is not held against it."""
        github.issues[:] = [FakeGitHub.issue(watch.BEHIND_TITLE, 100, state="closed", body=self._finding_body(tmp_path))]
        code, out, err = _run(tmp_path, RECORDED, "--file")
        assert code == 0 and err == "" and github.writes() == []

    def test_a_run_that_fails_half_way_names_what_it_filed_before(self, tmp_path: Path, github: FakeGitHub):
        """The behind issue went in; the family issue was lost on the wire. The run fails, and says what it did."""
        family = _family_after(ON_25)
        github.fail_create_prefix = watch.FAMILY_PREFIX
        code, out, err = _run(tmp_path, [*RECORDED, _newer(ON_24), family], "--file", "--json")
        document = json.loads(out)
        assert code == document["exit"] == watch.EXIT_NOT_FILED
        assert "502" in document["error"] and document["error"] in err
        assert document["actions"] == [f"filed: {watch.BEHIND_TITLE} #500"], "the behind issue WAS filed, and the run says so"
        github.issues.clear()
        github.calls.clear()
        code, out, err = _run(tmp_path, [*RECORDED, _newer(ON_24), family], "--file")
        assert code == watch.EXIT_NOT_FILED and f"filed: {watch.BEHIND_TITLE} #500\n" in out and "could not file" in err

    def test_a_family_issue_naming_no_family_is_left_alone_and_said(self, tmp_path: Path, github: FakeGitHub):
        """Filed by the watch, renamed by a person: titled like a family issue, naming no family."""
        github.issues[:] = [FakeGitHub.issue(f"{watch.FAMILY_PREFIX}v26.01 — renamed by hand", 7)]
        family = _family_after(ON_25)
        family_title = watch.FAMILY_TITLE.format(family=_family(family))
        code, out, err = _run(tmp_path, [*RECORDED, family], "--file", "--json")
        document = json.loads(out)
        assert code == document["exit"] == 0 and err == ""
        assert document["actions"] == ["left alone: #7 is titled like a family issue but names no family",
                                       f"filed: {family_title} #500"]
        assert "/repos/owner/repo/issues/7" not in [p for _, p in github.writes()]

    def test_a_family_issue_is_recognised_by_the_words_it_was_filed_with(self, tmp_path: Path, github: FakeGitHub):
        """The title as the watch writes it — the marker, the family, the reason — filed once, never twice."""
        family = _family_after(ON_25)
        code, out, _ = _run(tmp_path, [*RECORDED, family], "--file")
        [title] = [t for t, _ in github.creates()]
        assert code == 0 and title == f"{watch.FAMILY_PREFIX}{_family(family)} — no offered track resolves into it"
        _run(tmp_path, [*RECORDED, family], "--file")
        assert len(github.creates()) == 1 and github.writes() == [("POST", "/repos/owner/repo/issues")]

    def test_a_family_issue_is_closed_naming_the_family_that_recorded_it(self, tmp_path: Path, github: FakeGitHub):
        """A pin recorded 24.11.0: that is what makes 24.11 history — not the 25.12 the bundle always recorded."""
        pinned = _minor_after(ON_24)
        github.issues[:] = [FakeGitHub.issue(watch.FAMILY_TITLE.format(family=_family(pinned)))]
        code, _, _ = _run(tmp_path, [*RECORDED, pinned], "--file", versions=("24", "25", _family(pinned)), extra={_family(pinned): pinned})
        assert code == 0
        [(_, patch_body)] = github.patches()
        assert patch_body["state"] == "closed"
        assert patch_body["body"].startswith(watch.NO_LONGER_NEWS)
        assert patch_body["body"].endswith(f": the bundle now records a release of family {_family(pinned)}.")
        assert "25.12" not in patch_body["body"]

    def test_a_family_issue_is_closed_naming_the_track_that_now_covers_it(self, tmp_path: Path, github: FakeGitHub):
        """Filed when no offered track reached 24.11; the bundle offers `24` now, and upstream's 24.11 is that track moving."""
        pinned = _minor_after(ON_24)
        github.issues[:] = [FakeGitHub.issue(watch.FAMILY_TITLE.format(family=_family(pinned)))]
        code, _, _ = _run(tmp_path, [*RECORDED, pinned], "--file")
        assert code == 0
        [(_, patch_body)] = [(p, b) for p, b in github.patches() if b.get("state") == "closed"]
        assert patch_body["body"].endswith(": the offered track '24' now resolves into it.")

    def test_a_family_issue_reopened_by_a_person_is_left_open_and_said(self, tmp_path: Path, github: FakeGitHub):
        """The watch closed it, a person reopened it: the watch does not close it again — it says so."""
        family = _family_after(ON_25)
        name = _family(family)
        github.issues[:] = [FakeGitHub.issue(
            watch.FAMILY_TITLE.format(family=name), body=f"{watch.NO_LONGER_NEWS}2026-12-01 04:23 UTC: the bundle now records a release of family {name}.")]
        code, out, err = _run(tmp_path, [*RECORDED, family], "--file", versions=("24", "25", name), extra={name: family})
        assert code == 0 and err == ""
        assert out.endswith("left open: #100 was reopened\n") and github.writes() == []
        assert github.issues[0]["state"] == "open"

    @pytest.mark.parametrize("patch_answer, applied, read_answer, said, left", [
        (urllib.error.HTTPError("/repos/owner/repo/issues/500", 500, "Server Error", {}, None), False, NOT_SET,
         "is NOT tracked and OPEN (the close request was not answered (HTTP Error 500: Server Error); the read-back said open)", "open"),
        ({"state": "closed"}, True, urllib.error.URLError("timed out"),
         "is NOT tracked and may be OPEN (the close request said closed; the read-back was not answered (<urlopen error timed out>))", "closed"),
        ({"state": "closed"}, True, {"state": "open"},
         "is NOT tracked and may be OPEN (the close request said closed; the read-back said open)", "closed"),
        ({"state": "closed"}, True, {"message": "Not Found"},
         "is NOT tracked and may be OPEN (the close request said closed; the read-back said nothing of a state ({'message': 'Not Found'}))",
         "closed"),
        ({"state": "closed"}, True, None,
         "is NOT tracked and may be OPEN (the close request said closed; the read-back said nothing of a state (None))", "closed"),
        ({"state": "closed"}, True, [1, 2],
         "is NOT tracked and may be OPEN (the close request said closed; the read-back said nothing of a state ([1, 2]))", "closed"),
        ({"state": "open"}, True, {"state": "closed"},
         "is NOT tracked and may be OPEN (the close request said open; the read-back said closed)", "closed"),
        ({"state": "closed"}, False, {"state": "open"},
         "is NOT tracked and may be OPEN (the close request said closed; the read-back said open)", "open"),
        ({"state": "closed"}, False, {"state": "closed"},
         "is NOT tracked and is closed (the close request said closed; the read-back said closed)", "open"),
    ], ids=["the close is not answered", "the read-back is not answered", "the read-back says open", "the read-back is not an issue",
            "the read-back is a 204", "the read-back is a list", "the close says open and was applied",
            "the close says closed and was not applied", "both say closed, neither true"])
    def test_what_the_orphan_close_says_is_what_was_heard(self, tmp_path, github, patch_answer, applied, read_answer, said, left):
        """Every sentence about the orphan is a sentence about the answers. The last column: what the store holds — the run
        may not know it, and says only what it heard."""
        github.create_login = "conwrt-release-bot[bot]"
        github.orphan_patch = (patch_answer, applied)
        github.orphan_read = read_answer
        code, _, err = _run(tmp_path, [*RECORDED, _newer(ON_24)], "--file")
        assert code == watch.EXIT_NOT_FILED
        assert f"issue #500 {said}" in err
        assert github.issues[-1]["state"] == left

    def test_a_failed_orphan_close_keeps_its_cause(self, tmp_path: Path, github: FakeGitHub):
        github.create_login = "conwrt-release-bot[bot]"
        github.fail_patch = True
        report = watch.watch(json.loads(_bundle(tmp_path).read_text()), [*RECORDED, _newer(ON_24)], RECORDED)
        with pytest.raises(ValueError, match="is NOT tracked and OPEN") as failed:
            watch.file_findings(report, "owner/repo", "2027-01-04 04:23 UTC")
        assert isinstance(failed.value.__cause__, urllib.error.HTTPError)
        assert [m for m, _, _ in github.calls] == ["GET", "POST", "PATCH", "GET"], "the close was asked for, and read back anyway"


class TestTheSelftest:
    def test_it_creates_updates_closes_and_reads_back(self, github: FakeGitHub):
        assert watch.selftest("owner/repo") == "https://github.com/owner/repo/issues/500"
        assert [(m, p) for m, p, _ in github.calls] == [
            ("POST", "/repos/owner/repo/issues"),
            ("PATCH", "/repos/owner/repo/issues/500"),
            ("PATCH", "/repos/owner/repo/issues/500"),
            ("GET", "/repos/owner/repo/issues/500"),
        ]
        assert [t for t, _ in github.creates()] == [watch.SELFTEST_TITLE]
        assert [sorted(b) for _, b in github.patches()] == [["body"], ["state"]]

    def test_a_close_that_does_not_read_back_is_a_failure(self, github: FakeGitHub):
        github.answer_state = "open"
        with pytest.raises(ValueError, match="did not read back closed"):
            watch.selftest("owner/repo")

    def test_another_author_is_a_failure_and_the_issue_is_still_closed(self, github: FakeGitHub):
        """The watch knows its issues by this author: a job filing as someone else
        would never recognise them again."""
        github.create_login = "some-other-app[bot]"
        with pytest.raises(ValueError, match="the job files as 'some-other-app\\[bot\\]', not"):
            watch.selftest("owner/repo")
        assert [sorted(b) for _, b in github.patches()] == [["state"]]
        assert github.issues[0]["state"] == "closed"

    def test_an_answer_without_a_number_writes_nothing_more(self, monkeypatch):
        def no_number(method: str, path: str, body: dict[str, Any] | None) -> Any:
            return {"message": "Created but no number"}
        monkeypatch.setattr(watch, "_github", no_number)
        with pytest.raises(ValueError, match="without a number"):
            watch.selftest("owner/repo")

    def test_from_the_command_line_it_needs_no_bundle_and_exits_zero(
        self, tmp_path: Path, github: FakeGitHub, capsys, monkeypatch
    ):
        absent = tmp_path / "no-such-bundle.json"
        monkeypatch.setattr(target, "WIZARD_BUNDLE", absent)  # the default --bundle points nowhere
        assert watch.main(["--selftest"]) == 0
        assert ("selftest: filed as github-actions[bot], updated, closed and read back "
                "https://github.com/owner/repo/issues/500") in capsys.readouterr().out

    def test_without_a_repository_it_refuses(self, monkeypatch, capsys):
        monkeypatch.delenv("GH_REPO", raising=False)
        monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
        assert watch.main(["--selftest"]) == watch.EXIT_NOT_FILED
        assert "nothing to prove against" in capsys.readouterr().err

    def test_a_failed_selftest_is_its_own_exit_code(self, monkeypatch, capsys):
        def refusing(method: str, path: str, body: dict[str, Any] | None):
            raise urllib.error.URLError("403 Resource not accessible by integration")
        monkeypatch.setattr(watch, "_github", refusing)
        monkeypatch.setenv("GH_REPO", "owner/repo")
        assert watch.main(["--selftest"]) == watch.EXIT_NOT_FILED
        assert "the filing path FAILED" in capsys.readouterr().err


    def test_a_bool_is_no_number(self, monkeypatch):
        def answering(method: str, path: str, body: dict[str, Any] | None) -> Any:
            return {"number": True, "user": {"login": watch.BOT}}
        monkeypatch.setattr(watch, "_github", answering)
        with pytest.raises(ValueError, match="without a number"):
            watch.selftest("owner/repo")

    def test_a_failed_close_names_the_issue_that_may_stay_open(self, monkeypatch):
        """The close is not answered and the read-back says open: said so, with the issue's number and URL."""
        fake = FakeGitHub()
        real = FakeGitHub.__call__

        def failing(self: FakeGitHub, method: str, path: str, body: dict[str, Any] | None) -> Any:
            if method == "PATCH" and body is not None and body.get("state") == "closed":
                self.calls.append((method, path, body))  # asked for, and lost on the wire
                raise urllib.error.HTTPError(path, 500, "Server Error", {}, None)
            return real(self, method, path, body)

        monkeypatch.setattr(FakeGitHub, "__call__", failing)
        with pytest.raises(ValueError, match="may be OPEN") as failed:
            watch.selftest("owner/repo", fake)
        said = str(failed.value)
        assert "the selftest issue #500 https://github.com/owner/repo/issues/500 did not read back closed and may be OPEN" in said
        assert "the close request was not answered (HTTP Error 500: Server Error); the read-back said open" in said
        assert fake.issues[0]["state"] == "open"
        assert [m for m, _, _ in fake.calls] == ["POST", "PATCH", "PATCH", "GET"]

    def test_the_author_is_wrong_and_the_close_did_not_take_names_both(self, monkeypatch):
        """Two failures, one sentence: whose it is, and that it may be open."""
        fake = FakeGitHub()
        fake.create_login = "conwrt-release-bot[bot]"
        fake.answer_state = "open"  # applied in the store, and answered open
        with pytest.raises(ValueError) as failed:
            watch.selftest("owner/repo", fake)
        assert f"the job files as 'conwrt-release-bot[bot]', not {watch.BOT!r}: the watch would not know its own issues" in str(failed.value)
        assert "the selftest issue #500 https://github.com/owner/repo/issues/500 did not read back closed and may be OPEN" in str(failed.value)
        assert isinstance(failed.value.__cause__, ValueError)


class TestTheWorkflow:
    def test_it_runs_every_monday_and_on_demand(self):
        doc = yaml.safe_load(WORKFLOW.read_text())
        triggers = doc.get("on") or doc.get(True)
        assert triggers["schedule"] == [{"cron": "23 4 * * 1"}]
        assert list(triggers["workflow_dispatch"]["inputs"]) == ["selftest"]
        assert triggers["workflow_dispatch"]["inputs"]["selftest"]["default"] is False

    def test_it_reads_the_repository_and_writes_issues_only(self):
        doc = yaml.safe_load(WORKFLOW.read_text())
        assert doc["permissions"] == {"contents": "read"}
        # A job's block REPLACES the workflow's: checkout needs contents: read here too.
        assert doc["jobs"]["watch"]["permissions"] == {"contents": "read", "issues": "write"}
        assert doc["jobs"]["watch"]["timeout-minutes"] == 15

    def test_it_runs_on_a_python_the_script_imports_on(self):
        """`X | None` in an annotation is evaluated at import: anything below 3.10 is red every Monday."""
        doc = yaml.safe_load(WORKFLOW.read_text())
        setup = next(s for s in doc["jobs"]["watch"]["steps"] if s.get("uses", "").startswith("actions/setup-python@"))
        assert setup["with"]["python-version"] == "3.12"

    def test_it_runs_the_watch_with_the_job_token_and_finds_the_script(self):
        doc = yaml.safe_load(WORKFLOW.read_text())
        steps = doc["jobs"]["watch"]["steps"]
        run = next(s for s in steps if s.get("run") == "python3 scripts/wizard_bundle_watch.py --file")
        assert run["if"] == "inputs.selftest != true && github.ref == format('refs/heads/{0}', github.event.repository.default_branch)"
        assert run["env"] == {"GH_TOKEN": "${{ github.token }}", "GH_REPO": "${{ github.repository }}"}
        assert (ROOT / run["run"].split()[1]).is_file()

    def test_the_selftest_is_its_own_manual_step(self):
        doc = yaml.safe_load(WORKFLOW.read_text())
        prove = next(s for s in doc["jobs"]["watch"]["steps"]
                     if s.get("run") == "python3 scripts/wizard_bundle_watch.py --selftest")
        assert prove["if"] == "inputs.selftest == true"
        assert prove["env"] == {"GH_TOKEN": "${{ github.token }}", "GH_REPO": "${{ github.repository }}"}

    def test_nothing_is_installed_and_no_pip_step_exists(self):
        doc = yaml.safe_load(WORKFLOW.read_text())
        runs = [s["run"] for s in doc["jobs"]["watch"]["steps"] if "run" in s]
        assert runs[:2] == ["python3 scripts/wizard_bundle_watch.py --selftest", "python3 scripts/wizard_bundle_watch.py --file"]
        assert all(run.startswith("echo ") for run in runs[2].splitlines()), "the last step only says: nothing was done"
        assert len(runs) == 3

    def test_the_issues_are_the_default_branch_s(self):
        """A dispatch from another branch reads THAT branch's bundle; the issues are the repository's.

        Off the default branch the filing step is skipped and a step says so — nothing else.
        """
        doc = yaml.safe_load(WORKFLOW.read_text())
        steps = doc["jobs"]["watch"]["steps"]
        on_default = "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)"
        off_default = "github.ref != format('refs/heads/{0}', github.event.repository.default_branch)"
        for step in steps:
            if "--file" in str(step.get("run", "")):
                assert step["if"] == f"inputs.selftest != true && {on_default}"
        said = [s for s in steps if "Nothing was filed and nothing was closed" in str(s.get("run", ""))]
        [step] = said
        assert step["if"] == f"inputs.selftest != true && {off_default}"
        assert "${{ github.ref_name }}" in step["run"] and "${{ github.event.repository.default_branch }}" in step["run"]
        # No step that runs the watch is left without one of the two conditions.
        for step in steps:
            if str(step.get("run", "")).startswith("python3 scripts/wizard_bundle_watch.py"):
                assert "inputs.selftest" in step["if"]

    def test_two_runs_never_file_at_once(self):
        doc = yaml.safe_load(WORKFLOW.read_text())
        assert doc["concurrency"] == {"group": "wizard-bundle-watch", "cancel-in-progress": False}

    def test_the_script_needs_nothing_beyond_the_standard_library(self):
        """Anywhere in the file — an import inside a function is an import too."""
        tree = ast.parse(SCRIPT.read_text())
        modules = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                modules.add(node.module.split(".")[0])
        modules -= {"__future__", "profile"}
        assert modules <= set(sys.stdlib_module_names), modules - set(sys.stdlib_module_names)
