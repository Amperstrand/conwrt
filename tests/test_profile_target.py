"""What a track means, and that every path that renders one agrees.

A track is "24", "24.10" or "25": one or two numbers, and always the latest
stable OpenWrt release that carries them (owner, 2026-12-24, #1390). The
rule is one function — profile.target.newest_release — and the flow render,
the wizard bundle and the ASU request differ only in the list of releases
they hand it: the downloads listing, ASU's latest.json, or the committed
bundle. The flow render used to resolve digits only, so the one model on
"24.10" published a firmware image that does not exist.

A track is never rendered as itself, whatever went wrong with the lookup:
the listing unreadable is answered from the bundle, a track no source
names is refused (profile.target.UnresolvedTrack).
"""
from __future__ import annotations

import importlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import profile.target as target  # noqa: E402
from model_loader import load_model  # noqa: E402

BUNDLE = REPO_ROOT / "docs" / "wizard-bundle.json"
DOWNLOADS = "https://downloads.openwrt.org/releases/"

# A listing with two 24.x lines, so "24" and "24.10" can disagree, and a
# two-figure patch number, so the order is by number and not by spelling.
LISTING = ["18.06.10", "23.05.5", "24.10.8", "24.11.0", "25.12.7", "25.12.10"]


def _live_module():
    """The module as it ships, in a copy of its own with caches of its own.
    The unit tier's freeze replaces the module attributes (`target.*`); a
    test of the real lookup chain — the fallback, the refusal — patches the
    listing on the copy."""
    spec = importlib.util.spec_from_file_location("profile.target", target.__file__)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _live(name: str):
    return getattr(_live_module(), name)


# --- the rule --------------------------------------------------------------

@pytest.mark.parametrize("track, expected", [
    ("24", "24.11.0"), ("24.10", "24.10.8"), ("24.11", "24.11.0"),
    ("25", "25.12.10"), ("25.12", "25.12.10"),
    ("23", "23.05.5"), ("18", "18.06.10"),
])
def test_a_track_is_the_newest_release_that_carries_its_numbers(track, expected):
    assert target.newest_release(LISTING, track) == expected


def test_the_order_is_by_number_and_the_answer_is_as_listed():
    assert target.newest_release(["25.12.7", "25.12.10"], "25") == "25.12.10"
    assert target.newest_release(reversed(LISTING), "25") == "25.12.10"
    assert target.newest_release(["23.05.5"], "23") == "23.05.5", "a zero is kept"


@pytest.mark.parametrize("candidates, expected", [
    ([], ""),
    (["24.10.8", "25.12.7"], "24.10.8"),
    (["24.10.8", "24.10.9-rc1"], "24.10.8"),
    (["24.10", "24.10.8"], "24.10.8"),
    (["24.10", "24.10.9-rc1"], ""),
    (["24.11.0", "25.12.7"], ""),
    (["SNAPSHOT", "21.02-SNAPSHOT"], ""),
    ([""], ""),
])
def test_only_a_stable_release_of_the_track_is_an_answer(candidates, expected):
    """An -rc, a SNAPSHOT or a bare track in the list is never the answer;
    neither is another line."""
    assert target.newest_release(candidates, "24.10") == expected


@pytest.mark.parametrize("text", ["24.10.2", "snapshot", "SNAPSHOT", "21.02-SNAPSHOT", "24-rc", "",
                                   "24.10.8-rc1", "٢٤", "２５", "２４.１０", "24.", ".24", "24,10"])
def test_what_is_not_a_track(text):
    assert target.track_parts(text) is None
    assert target.newest_release(LISTING, text) == ""


@pytest.mark.parametrize("text, numbers", [("24", (24,)), ("24.10", (24, 10)), (" 25 ", (25,)), (24, (24,))])
def test_what_a_track_is(text, numbers):
    assert target.track_parts(text) == numbers


@pytest.mark.parametrize("text, is_one", [("24.10.8", True), ("23.05.5", True), ("24.10", False), ("24", False),
                                          ("24.10.9-rc1", False), ("SNAPSHOT", False), ("", False), (None, False)])
def test_what_a_stable_release_is(text, is_one):
    assert target.is_stable_release(text) is is_one


# --- the flow render -------------------------------------------------------

def test_an_n_m_track_renders_as_its_release(monkeypatch):
    """The #1390 instance: models/raspberrypi-4b.json is on "24.10". The
    render used to pass a track with a dot through untouched, and published
    downloads.openwrt.org/releases/24.10/ — a directory that does not
    exist. The listing is the test's own: the wizard bundle no longer
    records the 24.x line (#1433), so the tier's freeze cannot stand in."""
    live = _live_module()
    monkeypatch.setattr(live, "openwrt_releases", lambda: ["24.10.8", "25.12.7"])
    for asked in (None, "24.10"):
        profile = live.derive_target_profile(load_model("raspberrypi-4b"), version=asked)
        assert profile["version"] == "24.10.8", asked
        assert "/releases/24.10.8/" in profile["firmware_url"], profile["firmware_url"]


@pytest.mark.parametrize("listing, one_release", [
    (["24.10.8", "25.12.7"], True),               # 24.10 is the only 24.x line
    (["24.10.8", "24.11.0", "25.12.7"], False),   # a second 24.x line upstream
], ids=["one 24.x line", "two 24.x lines"])
def test_two_tracks_render_the_same_thing_exactly_when_they_are_one_release(monkeypatch, listing, one_release):
    """While 24.10 is the only 24.x line, "24" and "24.10" are the same
    release — for `conwrt flow`, as for what the bake offers per outcome
    (generate_site.offered_tracks). A second 24.x line upstream makes them
    two."""
    live = _live_module()
    monkeypatch.setattr(live, "openwrt_releases", lambda: listing)
    pi = load_model("raspberrypi-4b")
    by_24 = live.derive_target_profile(pi, version="24")
    by_2410 = live.derive_target_profile(pi, version="24.10")
    assert (by_24 == by_2410) is one_release
    assert by_2410["version"] == "24.10.8"
    assert by_24["version"] == ("24.10.8" if one_release else "24.11.0")


@pytest.mark.parametrize("version", ["24.10.2", "snapshot", "24.10.2-rc1"])
def test_a_release_is_rendered_as_written(version, frozen_wizard_versions):
    profile = target.derive_target_profile(load_model("raspberrypi-4b"), version=version)
    assert profile["version"] == version
    assert frozen_wizard_versions.asked == []


def test_an_unreadable_listing_is_answered_from_the_bundles_record(monkeypatch, capsys):
    """The listing could not be read: the track is what the committed bundle
    recorded. It used to be the track as given — `releases/24.10/`, the
    #1390 404 under another trigger, and not a word about it. The render is
    still a release, and stderr says which and why. The bundle records the
    25.x line only (#1433): that is the track it can stand in for."""
    live = _live_module()
    monkeypatch.setattr(live, "openwrt_releases", lambda: [])
    recorded = target.newest_release(target.bundle_releases(), "25")
    assert recorded, "the committed bundle records no 25.x release"
    profile = live.derive_target_profile(load_model("glinet-mt3000"))
    assert profile["version"] == recorded
    assert profile["firmware_url"].startswith(f"{DOWNLOADS}{recorded}/targets/")
    assert capsys.readouterr().err == (
        f"conwrt: {DOWNLOADS} could not be read — track 25 is {recorded}, "
        "the release wizard-bundle.json recorded when it was last baked\n")


def test_offline_a_line_the_bundle_does_not_record_is_refused(monkeypatch, capsys):
    """What #1433 costs offline. The wizard bundle used to stand in for a
    24.x track when the listing could not be read; it records the 25.x line
    only now. `conwrt flow` on a species qualified on 24.10, without
    --version and without the listing, is refused — with what was asked,
    why, and the way out — and the release still renders when it is named."""
    live = _live_module()
    monkeypatch.setattr(live, "openwrt_releases", lambda: [])
    pi = load_model("raspberrypi-4b")
    with pytest.raises(live.UnresolvedTrack) as refused:
        live.derive_target_profile(pi)
    assert str(refused.value) == (
        f'track "24.10" names no release — {DOWNLOADS} could not be read, and '
        "wizard-bundle.json records no 24.10.x release. Pass a full release (--version N.M.K).")
    assert capsys.readouterr() == ("", ""), "nothing was stood in, so nothing is announced"
    assert live.derive_target_profile(pi, version="24.10.8")["version"] == "24.10.8"


def test_a_readable_listing_decides_even_where_the_bundle_says_otherwise(monkeypatch, capsys):
    """Only an unreadable listing is stood in for. Readable, it is the
    answer — upstream can withdraw a release, and then the bundle's record
    of it is history, not a release to render — and nothing is printed."""
    live = _live_module()
    pi = load_model("raspberrypi-4b")
    monkeypatch.setattr(live, "openwrt_releases", lambda: ["24.10.8", "25.12.7"])
    assert live.derive_target_profile(pi, version="25")["version"] == "25.12.7"
    assert capsys.readouterr() == ("", "")
    live._version_cache.clear()
    monkeypatch.setattr(live, "openwrt_releases", lambda: ["24.10.8"])
    assert target.newest_release(target.bundle_releases(), "25"), "the bundle records a 25.x the listing withdrew"
    with pytest.raises(live.UnresolvedTrack) as refused:
        live.derive_target_profile(pi, version="25")
    assert str(refused.value) == (
        f'track "25" names no release — {DOWNLOADS} lists no 25.x stable release (1 listed). '
        "Pass a full release (--version N.M.K).")
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("listing, why", [
    (["24.10.8", "25.12.7"], f"{DOWNLOADS} lists no 26.x stable release (2 listed)"),
    ([], f"{DOWNLOADS} could not be read, and wizard-bundle.json records no 26.x release"),
])
def test_a_track_that_no_source_names_is_refused(monkeypatch, listing, why):
    """`--version 26` used to render `releases/26/` and exit 0. There is no
    release to render: the render is refused, with what was asked, why, and
    the way out."""
    live = _live_module()
    monkeypatch.setattr(live, "openwrt_releases", lambda: listing)
    with pytest.raises(live.UnresolvedTrack) as refused:  # the copy's own class
        live.derive_target_profile(load_model("raspberrypi-4b"), version="26")
    assert str(refused.value) == f'track "26" names no release — {why}. Pass a full release (--version N.M.K).'
    assert issubclass(target.UnresolvedTrack, ValueError)


# --- the listing: the network half -----------------------------------------

INDEX = ('<a href="../">..</a><a href="sha256sums"/>'
         '<a href="24.10.7/">24.10.7/</a><a href="24.10.8/">24.10.8/</a>'
         '<a href="25.12.7/">25.12.7/</a><a href="17.01.7/">17.01.7/</a>')


def _answer_with(monkeypatch, run):
    calls = []

    def recording(cmd, *args, **kwargs):
        calls.append(cmd)
        return run(cmd)

    monkeypatch.setattr(subprocess, "run", recording)
    return calls


def test_the_listing_is_read_from_the_release_index(monkeypatch):
    calls = _answer_with(monkeypatch, lambda cmd: subprocess.CompletedProcess(cmd, 0, stdout=INDEX))
    assert _live("openwrt_releases")() == ["17.01.7", "24.10.7", "24.10.8", "25.12.7"]
    assert calls == [["curl", "-s", "--max-time", "10", DOWNLOADS]]


@pytest.mark.parametrize("shape, answer", [
    ("curl could not run", OSError("no route")),
    ("curl could not resolve the host", subprocess.CompletedProcess([], 6, stdout="")),
    ("curl was cut short", subprocess.CompletedProcess([], 18, stdout=INDEX[:60])),
    ("curl timed out", subprocess.CompletedProcess([], 28, stdout="")),
    ("an answer that is not the listing", subprocess.CompletedProcess([], 0, stdout="<html>Sign in</html>")),
])
def test_a_listing_that_cannot_be_read_is_empty_and_not_cached(monkeypatch, shape, answer):
    """Every shape a failed read has, not only an exception: a cut listing
    would answer an older release than the bundle records, and a failure
    cached for the hour would hide the network coming back."""

    def run(cmd):
        if isinstance(answer, Exception):
            raise answer
        return answer

    calls = _answer_with(monkeypatch, run)
    releases = _live("openwrt_releases")
    assert releases() == [] and releases() == []
    assert len(calls) == 2, f"{shape}: a failed read was cached"


def test_a_read_that_failed_is_asked_again_and_then_used(monkeypatch):
    answers = iter([subprocess.CompletedProcess([], 6, stdout=""),
                    subprocess.CompletedProcess([], 0, stdout=INDEX)])
    _answer_with(monkeypatch, lambda cmd: next(answers))
    releases = _live("openwrt_releases")
    assert releases() == []
    assert releases() == ["17.01.7", "24.10.7", "24.10.8", "25.12.7"]


def test_the_latest_of_a_track_is_looked_up_once_per_track_and_per_hour(monkeypatch):
    calls = _answer_with(monkeypatch, lambda cmd: subprocess.CompletedProcess(cmd, 0, stdout=INDEX))
    namespace = _live("openwrt_releases").__globals__
    latest = namespace["latest_openwrt_version"]
    assert latest("24") == "24.10.8" and latest("24") == "24.10.8"
    assert latest("25") == "25.12.7" and latest("24.11") == ""
    assert len(calls) == 1, "the listing is read once for every track"
    stamp, listed = namespace["_release_list_cache"]
    namespace["_release_list_cache"] = (stamp - namespace["_VERSION_TTL"] - 1, listed)
    assert latest("25.12") == "25.12.7" and len(calls) == 2, "an hour later it is read again"


# --- the committed bundle: what each track meant when it was baked ---------

def _write_bundle(path: Path, headers: dict[str, str]) -> None:
    path.write_text(json.dumps({"versions": sorted(headers), "rendered": {"a-model": {"a-flow": {
        track: {"shell": f"# conwrt flow: a-flow on a-model\n# OpenWrt {header} · a · m\n",
                "markdown": ""} for track, header in headers.items()}}}}))


def test_the_bundle_records_the_releases_its_renders_name(tmp_path):
    path = tmp_path / "wizard-bundle.json"
    _write_bundle(path, {"24": "24.10.8", "24.10": "24.10", "25": "25.12.7"})
    assert target.bundle_releases(path) == ["24.10.8", "25.12.7"], "a track spelled in a header is not a release"
    _write_bundle(path, {"24": "24.10.9", "24.10": "24.10", "25": "25.12.7"})
    stamp = path.stat()
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 1_000_000))
    assert target.bundle_releases(path) == ["24.10.9", "25.12.7"], "a rebaked bundle is read again"
    assert target.bundle_releases(tmp_path / "missing.json") == []


@pytest.mark.parametrize("text", ["[]", '{"rendered": []}', '{"rendered": {"a-model": "a-flow"}}',
                                  '{"rendered": {"a-model": {"a-flow": {"24": "x"}}}}',
                                  '{"rendered": {"a-model": {"a-flow": {"24": {"shell": 7}}}}}',
                                  "not json", ""])
def test_a_file_that_is_not_a_bundle_records_nothing(tmp_path, text):
    path = tmp_path / "wizard-bundle.json"
    path.write_text(text)
    assert target.bundle_releases(path) == []


def test_the_committed_bundle_records_a_release_for_every_track_it_offers():
    tracks = json.loads(BUNDLE.read_text())["versions"]
    recorded = target.bundle_releases(BUNDLE)
    assert [track for track in tracks if not target.newest_release(recorded, track)] == []


def test_the_committed_bundle_names_a_release_in_every_render():
    """docs/wizard-bundle.json is what the site publishes. Every render
    names its release in its header, its firmware URL and its flash hint,
    and all of them must be one full N.M.K: `releases/24.10/` is a 404, and
    so is a header that says 24.10 (#1390). The check is the producer's own
    (generate_site.unreleased_renders, what refuses a bake); what it must
    catch is test_generate_site.py's table."""
    from generate_site import unreleased_renders
    assert unreleased_renders(json.loads(BUNDLE.read_text())) == []


# --- the ASU request: the same rule over another list ----------------------

def test_the_asu_request_resolves_a_track_to_the_same_release(frozen_wizard_versions):
    fm = importlib.import_module("firmware-manager")
    for track in frozen_wizard_versions.tracks:
        assert fm.resolve_asu_version(track, offline=True) == frozen_wizard_versions(track), track


def test_the_asu_request_takes_asu_release_when_it_has_one(monkeypatch):
    """Live, the list is ASU's own: ASU builds only what it lists, and in a
    rollout window that is one release behind the downloads listing."""
    fm = importlib.import_module("firmware-manager")
    monkeypatch.setattr(fm, "_latest_versions_cache", ["25.12.6", "24.10.8"])
    assert fm.resolve_asu_version("25") == "25.12.6"
    assert fm.resolve_asu_version("24.10") == "24.10.8"
    assert fm.version_source("25", "25.12.6") == "asu-latest"
