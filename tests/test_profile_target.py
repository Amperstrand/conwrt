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

A firmware URL names a file, and which file is upstream's to decide (#1413):
``.img.gz`` here, ``.tar`` there, a combined image on x86, a profile renamed
between releases, a model with no image in the release at all. It is read
from the release's own ``profiles.json`` through one rule
(profile.target.candidate_images); the listing unreadable, from the ``#
firmware:`` lines of the committed bundle; nothing able to say — the old
rule's name, marked unchecked, which a bake refuses.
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


def _live_module(images: str = "frozen"):
    """The module as it ships, in a copy of its own with caches of its own.
    The unit tier's freeze replaces the module attributes (`target.*`); a
    test of the real lookup chain — the fallback, the refusal — patches the
    listing on the copy. The copy gets the tier's freeze of the image
    listing ("unreadable") unless a test wants the shipped one
    (`images="live"`): a render through the copy would otherwise read
    profiles.json off the network."""
    spec = importlib.util.spec_from_file_location("profile.target", target.__file__)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if images == "frozen":
        module.release_images = lambda release, target_dir: None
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
    """The #1390 instance: a track with a dot ("24.10") used to pass through
    untouched, and the render published downloads.openwrt.org/releases/24.10/
    — a directory that does not exist. A track is resolved to a release
    first, whatever the minimum says about it: the model's own "24.10"
    (models/raspberrypi-4b.json) resolves to 24.10.8 and is THEN refused by
    the minimum supported release, never rendered as a track. The listing is
    the test's own: the wizard bundle no longer records the 24.x line
    (#1433), so the tier's freeze cannot stand in."""
    live = _live_module()
    monkeypatch.setattr(live, "openwrt_releases", lambda: ["24.10.8", "25.12.7"])
    pi = load_model("raspberrypi-4b")
    profile = live.derive_target_profile(pi, version="25.12")
    assert profile["version"] == "25.12.7"
    assert "/releases/25.12.7/" in profile["firmware_url"], profile["firmware_url"]
    # without --version that is the species' own line: the model-label
    # refusal names it (and needs no lookup); an explicit "24.10" is
    # resolved to 24.10.8 first and then judged like any release
    with pytest.raises(live.ModelLabelUnsupported, match=r"raspberrypi-4b is qualified on OpenWrt 24\.10, below the minimum"):
        live.derive_target_profile(pi)
    with pytest.raises(live.UnsupportedRelease, match="OpenWrt 24.10.8 is below the minimum"):
        live.derive_target_profile(pi, version="24.10")


@pytest.mark.parametrize("listing, one_release", [
    (["24.10.8", "25.12.7"], True),               # 25.12 is the only 25.x line
    (["25.12.7", "25.13.0"], False),              # a second 25.x line upstream
], ids=["one 25.x line", "two 25.x lines"])
def test_two_tracks_render_the_same_thing_exactly_when_they_are_one_release(monkeypatch, listing, one_release):
    """While 25.12 is the only 25.x line, "25" and "25.12" are the same
    release — for `conwrt flow`, as for what the bake offers per outcome
    (generate_site.offered_tracks). A second 25.x line upstream makes them
    two. (It was "24" and "24.10" until 2026-12-26: both are below the
    minimum supported release now, refused whatever they resolve to.)"""
    live = _live_module()
    monkeypatch.setattr(live, "openwrt_releases", lambda: listing)
    pi = load_model("raspberrypi-4b")
    by_25 = live.derive_target_profile(pi, version="25")
    by_2512 = live.derive_target_profile(pi, version="25.12")
    assert (by_25 == by_2512) is one_release
    assert by_2512["version"] == "25.12.7"
    assert by_25["version"] == ("25.12.7" if one_release else "25.13.0")


@pytest.mark.parametrize("version", ["25.12.7", "25.12.10", "26.1.0"])
def test_a_release_is_rendered_as_written(version, frozen_wizard_versions):
    profile = target.derive_target_profile(load_model("raspberrypi-4b"), version=version)
    assert profile["version"] == version
    assert frozen_wizard_versions.asked == []


@pytest.mark.parametrize("version", ["24.10.2", "snapshot", "24.10.2-rc1", "25.12.6"])
def test_an_older_or_unstable_version_is_refused_as_written(version, frozen_wizard_versions):
    """A full release is not a track and is not resolved (the freeze is not
    asked); below the minimum, or naming no stable release, it is refused —
    as written, naming it (tests/test_version_pins_minimum.py has the rule)."""
    with pytest.raises(target.UnsupportedRelease) as refused:
        target.derive_target_profile(load_model("raspberrypi-4b"), version=version)
    assert version in str(refused.value), str(refused.value)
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
    only now. An explicit 24.10 track, without the listing, is refused — with
    what was asked, why, and the way out — and the release still renders when
    it is named. Without --version the species' own line is refused before
    any lookup, as the species' record (the model-label refusal)."""
    live = _live_module()
    monkeypatch.setattr(live, "openwrt_releases", lambda: [])
    pi = load_model("raspberrypi-4b")
    with pytest.raises(live.ModelLabelUnsupported, match="raspberrypi-4b is qualified on OpenWrt 24.10") as own_line:
        live.derive_target_profile(pi)
    assert "could not be read" not in str(own_line.value), "nothing was looked up"
    with pytest.raises(live.UnresolvedTrack) as refused:
        live.derive_target_profile(pi, version="24.10")
    assert str(refused.value) == (
        f'track "24.10" names no release — {DOWNLOADS} could not be read, and '
        "wizard-bundle.json records no 24.10.x release. Pass a full release (--version N.M.K).")
    assert capsys.readouterr() == ("", ""), "nothing was stood in, so nothing is announced"
    # a named release is not resolved: 24.10.8 is refused by the minimum
    # (below 25.12.7), a supported one renders
    with pytest.raises(live.UnsupportedRelease, match="OpenWrt 24.10.8 is below the minimum"):
        live.derive_target_profile(pi, version="24.10.8")
    assert live.derive_target_profile(pi, version="25.12.7")["version"] == "25.12.7"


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
    assert target.bundle_images(path) == {}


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


# --- the image: which file a firmware URL names (#1413) --------------------

def _image(name: str, kind: str = "sysupgrade") -> dict:
    return {"name": name, "type": kind}


@pytest.mark.parametrize("images, kind, expected", [
    ([_image("a-rpi-4-ext4-sysupgrade.img.gz"), _image("a-rpi-4-squashfs-sysupgrade.img.gz")],
     "sysupgrade", ["a-rpi-4-squashfs-sysupgrade.img.gz"]),
    ([_image("a-generic-squashfs-combined.img.gz", "combined"),
      _image("a-generic-squashfs-combined-efi.img.gz", "combined-efi"),
      _image("a-generic-squashfs-rootfs.img.gz", "rootfs")],
     "sysupgrade", ["a-generic-squashfs-combined-efi.img.gz"]),      # x86: no sysupgrade image, a combined one
    ([_image("a-generic-ext4-combined.img.gz", "combined"),
      _image("a-generic-ext4-combined-efi.img.gz", "combined-efi")],
     "sysupgrade", ["a-generic-ext4-combined-efi.img.gz"]),
    ([_image("a-ext4-sysupgrade.img.gz")], "sysupgrade", ["a-ext4-sysupgrade.img.gz"]),
    ([_image("a-squashfs-sysupgrade.bin")], "factory", []),
    ([_image("a-squashfs-factory.bin", "factory"), _image("a-squashfs-sysupgrade.bin")],
     "factory", ["a-squashfs-factory.bin"]),
    ([_image("a-squashfs-sysupgrade.bin"), _image("a-squashfs-sysupgrade.itb")],
     "sysupgrade", ["a-squashfs-sysupgrade.bin", "a-squashfs-sysupgrade.itb"]),   # not the rule's to pick
    ([{"type": "sysupgrade"}, {"name": "a-squashfs-sysupgrade.bin"}], "sysupgrade", []),
    ([], "sysupgrade", []),
], ids=["squashfs first", "x86", "x86 without squashfs", "no squashfs published", "no such kind",
        "the kind only", "two", "an entry with no name or type", "no images"])
def test_the_image_is_the_kind_s_squashfs_one_the_combined_efi_one_on_x86(images, kind, expected):
    assert target.candidate_images(images, kind) == expected


RPI = "openwrt-25.12.7-bcm27xx-bcm2711-rpi-4-squashfs-sysupgrade.img.gz"
LISTED = {"rpi-4": [_image(RPI)], "rpi-3": []}
PROFILES = json.dumps({"profiles": {"rpi-4": {"images": LISTED["rpi-4"]}, "rpi-3": {"images": []}}})
PROFILES_URL = f"{DOWNLOADS}25.12.7/targets/bcm27xx/bcm2711/profiles.json"
RPI_DIR = f"{DOWNLOADS}25.12.7/targets/bcm27xx/bcm2711/"


def test_the_images_are_read_from_the_release_s_own_listing(monkeypatch):
    calls = _answer_with(monkeypatch, lambda cmd: subprocess.CompletedProcess(cmd, 0, stdout=PROFILES))
    assert _live_module(images="live").release_images("25.12.7", "bcm27xx/bcm2711") == LISTED
    assert calls == [["curl", "-s", "--max-time", "10", PROFILES_URL]]


@pytest.mark.parametrize("shape, answer", [
    ("curl could not run", OSError("no route")),
    ("curl could not resolve the host", subprocess.CompletedProcess([], 6, stdout="")),
    ("curl was cut short", subprocess.CompletedProcess([], 18, stdout=PROFILES[:60])),
    ("a file that is not there", subprocess.CompletedProcess([], 0, stdout="<html>404 Not Found</html>")),
    ("an answer that is not the listing", subprocess.CompletedProcess([], 0, stdout='{"profiles": 7}')),
    ("a listing with no profiles", subprocess.CompletedProcess([], 0, stdout='{"profiles": {}}')),
])
def test_an_image_listing_that_cannot_be_read_is_none(monkeypatch, shape, answer):
    """Every shape a failed read has. An empty listing is one of them: read
    as an answer, it would say of every profile that the release publishes
    no image for it."""

    def run(cmd):
        if isinstance(answer, Exception):
            raise answer
        return answer

    calls = _answer_with(monkeypatch, run)
    release_images = _live_module(images="live").release_images
    assert release_images("25.12.7", "bcm27xx/bcm2711") is None
    assert len(calls) == 1


def test_the_image_listing_is_read_once_per_release_and_target_and_hour(monkeypatch):
    calls = _answer_with(monkeypatch, lambda cmd: subprocess.CompletedProcess(cmd, 0, stdout=PROFILES))
    live = _live_module(images="live")
    assert live.release_images("25.12.7", "bcm27xx/bcm2711") == LISTED
    assert live.release_images("25.12.7", "bcm27xx/bcm2711") == LISTED
    assert len(calls) == 1, "one listing per release and target"
    assert live.release_images("25.12.7", "x86/64") == LISTED
    assert calls[-1] == ["curl", "-s", "--max-time", "10", f"{DOWNLOADS}25.12.7/targets/x86/64/profiles.json"]
    key = ("25.12.7", "bcm27xx/bcm2711")
    stamp, listed = live._images_cache[key]
    live._images_cache[key] = (stamp - live._IMAGES_TTL - 1, listed)
    live.release_images(*key)
    assert len(calls) == 3, "an hour later it is read again"


def test_a_read_that_failed_is_asked_again_soon_and_never_cached_for_the_hour(monkeypatch):
    """A bake renders 87 lines and a render asks once each: unreadable on
    every ask, an offline bake waits out a timeout per line. A failure kept
    for the hour would hide the network coming back."""
    answers = iter([subprocess.CompletedProcess([], 6, stdout=""),
                    subprocess.CompletedProcess([], 0, stdout=PROFILES)])
    calls = _answer_with(monkeypatch, lambda cmd: next(answers))
    live = _live_module(images="live")
    key = ("25.12.7", "bcm27xx/bcm2711")
    assert live.release_images(*key) is None
    assert live.release_images(*key) is None and len(calls) == 1, "asked again at once"
    stamp, _ = live._images_cache[key]
    live._images_cache[key] = (stamp - live._IMAGES_RETRY - 1, None)
    assert live.release_images(*key) == LISTED, "and used once it can be read"
    assert len(calls) == 2


@pytest.mark.parametrize("shape, answer", [
    ("a profile whose images are null", '{"profiles": {"rpi-4": {"images": null}}}'),
    ("a profile that is a string", '{"profiles": {"rpi-4": "an image"}}'),
    ("images that are names, not entries",
     '{"profiles": {"rpi-4": {"images": ["a-squashfs-sysupgrade.img.gz"]}}}'),
    ("an image with no name", '{"profiles": {"rpi-4": {"images": [{"type": "sysupgrade"}]}}}'),
])
def test_a_listing_that_is_json_but_not_a_listing_is_none_and_not_kept(monkeypatch, shape, answer):
    """It parses — and read as a listing it crashed the render that asked
    (`None` has no images to iterate), and was kept for the hour as a good
    read (#1448, review round 5)."""
    answers = iter([subprocess.CompletedProcess([], 0, stdout=answer),
                    subprocess.CompletedProcess([], 0, stdout=PROFILES)])
    calls = _answer_with(monkeypatch, lambda cmd: next(answers))
    live = _live_module(images="live")
    key = ("25.12.7", "bcm27xx/bcm2711")
    assert live.release_images(*key) is None, shape
    stamp, kept = live._images_cache[key]
    assert kept is None, "kept as what it is: a read that failed"
    live._images_cache[key] = (stamp - live._IMAGES_RETRY - 1, kept)
    assert live.release_images(*key) == LISTED, "asked again soon, and then used"
    assert len(calls) == 2


@pytest.mark.parametrize("release, target_dir", [
    ("25", "bcm27xx/bcm2711"), ("24.10", "bcm27xx/bcm2711"),
    ("25.12.7/../25.12.6", "bcm27xx/bcm2711"), ("25.12.7 ?x=1", "bcm27xx/bcm2711"),
    ("25.12.7", "../25.12.6/targets/x"), ("25.12.7", "bcm27xx/bcm2711 extra")],
    ids=["a track", "a minor track", "a path in the release", "a query in the release",
         "a path in the target", "a space in the target"])
def test_what_is_not_shaped_like_a_release_and_a_target_is_not_asked_for(monkeypatch, release, target_dir):
    """A URL built of either is not one to send: None, and nothing asked."""
    calls = _answer_with(monkeypatch, lambda cmd: pytest.fail(f"asked: {cmd}"))
    assert _live_module(images="live").release_images(release, target_dir) is None
    assert calls == []


def _listing(live, monkeypatch, profiles: dict) -> None:
    """The copy's image listing, readable, saying *profiles* for every target."""
    monkeypatch.setattr(live, "release_images", lambda release, target_dir: profiles)


def test_the_firmware_url_names_the_file_the_release_lists(monkeypatch):
    """The #1413 instance: the URL used to be built, `…-rpi-4-squashfs-
    sysupgrade.bin` for every model — a 404 for this one. The listing's
    file, where the listing says other than the bundle's record: the record
    stands in for an unreadable listing only, and says squashfs here."""
    live = _live_module()
    ext4 = _image("openwrt-25.12.7-bcm27xx-bcm2711-rpi-4-ext4-sysupgrade.img.gz")
    _listing(live, monkeypatch, {"rpi-4": [ext4]})
    assert live.firmware_image(load_model("raspberrypi-4b"), version="25.12.7") == (RPI_DIR + ext4["name"], True)
    _listing(live, monkeypatch, LISTED)
    assert live.firmware_image(load_model("raspberrypi-4b"), version="25.12.7") == (RPI_DIR + RPI, True)


def test_the_tier_keeps_an_image_lookup_off_the_network(monkeypatch):
    """No fixture of this test's own: the tier's freeze
    (tests/conftest.py, `_frozen_release_tracks`) is what a render's image
    lookup asks in the unit tier. Removed, the renders go back to the
    listing and every one of them stays green — answered from the bundle's
    record, or from the network — this is the one that turns red: a listing
    nothing has cached, asked for through the module a render uses, must
    not reach curl."""
    if os.environ.get("CONWRT_REAL_NETWORK") == "1":
        pytest.skip("this tier wants the real network")
    started: list[str] = []
    real_run = subprocess.run

    def recording_run(cmd, *args, **kwargs):
        if cmd[0] == "curl":
            started.append(cmd[0])
            raise OSError("the unit tier has no network")
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", recording_run)
    assert target.release_images("25.12.7", "a/target-no-render-names") is None
    assert started == [], "the lookup reached curl"


@pytest.mark.parametrize("profiles", [{"rpi-3": []}, {"rpi-4": []}, {"rpi-4": [_image("a-squashfs-factory.bin", "factory")]}],
                         ids=["the profile is not listed", "no image of the kind", "another kind only"])
def test_a_profile_the_release_publishes_no_such_image_for_has_none(monkeypatch, profiles):
    live = _live_module()
    _listing(live, monkeypatch, profiles)
    assert live.firmware_image(load_model("raspberrypi-4b"), version="25.12.7") == ("", True)


def test_an_unreadable_listing_is_answered_from_the_bundle_s_record(capsys):
    """Offline, the file is the one the committed bundle recorded for the
    model in that release — and nothing is announced: for a release, a
    file once listed stays listed, so the record is as good as the listing."""
    recorded = target.newest_release(target.bundle_releases(), "25")
    published = target.bundle_images(BUNDLE)[("glinet-mt3000", recorded)]
    assert published, "the committed bundle names no image for glinet-mt3000 on the 25.x release"
    url, checked = _live_module().firmware_image(load_model("glinet-mt3000"), version=recorded)
    assert (url, checked) == (f"{DOWNLOADS}{recorded}/targets/mediatek/filogic/{published}", True)
    assert capsys.readouterr() == ("", "")


def test_a_model_the_bundle_says_has_no_image_has_none_offline_too():
    recorded = target.newest_release(target.bundle_releases(), "25")
    assert ("zyxel-lte3316-m604", recorded) in target.bundle_images(BUNDLE)
    assert _live_module().firmware_image(load_model("zyxel-lte3316-m604"), version=recorded) == ("", True)


def test_offline_a_release_the_bundle_does_not_record_is_the_old_rule_s_url_marked_unchecked():
    """What nothing could say: the name the old rule built, with `checked`
    False — a render marks it (FIRMWARE_UNCHECKED) and a bake refuses it."""
    assert "23.05.5" not in target.bundle_releases(), "the premise: a release the bundle does not record"
    assert _live_module().firmware_image(load_model("raspberrypi-4b"), version="23.05.5") == (
        "https://downloads.openwrt.org/releases/23.05.5/targets/bcm27xx/bcm2711/"
        "openwrt-23.05.5-bcm27xx-bcm2711-rpi-4-squashfs-sysupgrade.bin", False)


def test_a_readable_image_listing_decides_even_where_the_bundle_says_otherwise(monkeypatch):
    """Only an unreadable listing is stood in for. Readable, it is the
    answer — as for a release (above), for a file."""
    live = _live_module()
    recorded = target.newest_release(target.bundle_releases(), "25")
    _listing(live, monkeypatch, {})
    assert live.firmware_image(load_model("glinet-mt3000"), version=recorded) == ("", True)


def test_two_images_the_rule_cannot_tell_apart_are_the_bundle_s_to_answer(monkeypatch):
    live = _live_module()
    recorded = target.newest_release(target.bundle_releases(), "25")
    two = [_image(f"openwrt-{recorded}-mediatek-filogic-glinet_gl-mt3000-squashfs-sysupgrade.bin"),
           _image(f"openwrt-{recorded}-mediatek-filogic-glinet_gl-mt3000-squashfs-sysupgrade.itb")]
    _listing(live, monkeypatch, {"glinet_gl-mt3000": two})
    published = target.bundle_images(BUNDLE)[("glinet-mt3000", recorded)]
    model = load_model("glinet-mt3000")
    assert live.firmware_image(model, version=recorded) == (f"{DOWNLOADS}{recorded}/targets/mediatek/filogic/{published}", True)
    url, checked = live.firmware_image(model, version="23.05.5")
    assert checked is False and url.endswith("openwrt-23.05.5-mediatek-filogic-glinet_gl-mt3000-squashfs-sysupgrade.bin")


def test_where_the_listing_names_two_a_record_that_is_neither_is_not_used(tmp_path, monkeypatch):
    """The record stands in for the listing's silence, or picks one of its
    two. A name of its own is no answer: unchecked, as if nothing was said."""
    live = _live_module()
    path = tmp_path / "wizard-bundle.json"
    third = "openwrt-25.12.7-bcm27xx-bcm2711-rpi-4-squashfs-sysupgrade.bin"
    _write_firmware_bundle(path, {"25": ("25.12.7", RPI_DIR + third)})
    read = live.bundle_images
    monkeypatch.setattr(live, "bundle_images", lambda: read(path))
    _listing(live, monkeypatch, {"rpi-4": [_image(RPI), _image("openwrt-25.12.7-bcm27xx-bcm2711-rpi-4-squashfs-sysupgrade.itb")]})
    model = {"id": "a-model", "openwrt": load_model("raspberrypi-4b")["openwrt"]}
    url, checked = live.firmware_image(model, version="25.12.7")
    assert checked is False and url.endswith("openwrt-25.12.7-bcm27xx-bcm2711-rpi-4-squashfs-sysupgrade.bin"), (url, checked)
    # …and one of the two, read again from a bundle that says it
    _write_firmware_bundle(path, {"25": ("25.12.7", RPI_DIR + RPI)})
    stamp = path.stat()
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 1_000_000))
    assert live.firmware_image(model, version="25.12.7") == (RPI_DIR + RPI, True)


def test_a_caller_that_renders_no_firmware_reads_no_listing(monkeypatch, capsys):
    """The image is a read of the network, and offline it is a wait; the LAN
    move (conwrt lan-migrate) needs the gateway and the subnet alone — and no
    image listing is read for it. The release is judged as for any caller
    (#1448, review round 6: "nothing is asked" was said of a call that read
    the release index): a track is still resolved, from the index when it can
    be read and otherwise from the bundle's record, with a note on stderr."""
    asked = _live_module(images="live")
    monkeypatch.setattr(asked, "firmware_image", lambda *a, **kw: pytest.fail("asked for an image"))
    monkeypatch.setattr(asked, "release_images", lambda *a, **kw: pytest.fail("read an image listing"))
    model = load_model("raspberrypi-4b")
    profile = asked.derive_target_profile(model, version="25.12.7", firmware=False)
    assert (profile["firmware_url"], profile["firmware_checked"]) == ("", False)
    the_rest = _live_module().derive_target_profile(model, version="25.12.7")
    assert {k: v for k, v in profile.items() if not k.startswith("firmware")} == {
        k: v for k, v in the_rest.items() if not k.startswith("firmware")}
    # …a track is still resolved: the release index is asked once — unreadable
    # here, so the bundle's record answers and says so
    asked_the_index = []
    monkeypatch.setattr(asked, "openwrt_releases", lambda: asked_the_index.append("releases") or [])
    tracked = asked.derive_target_profile(model, version="25", firmware=False)
    assert tracked["version"] == target.newest_release(target.bundle_releases(), "25")
    assert asked_the_index == ["releases"]
    assert "could not be read" in capsys.readouterr().err


def test_a_recorded_file_that_is_not_the_model_s_target_s_is_not_used(tmp_path, monkeypatch):
    """The record is keyed by model and release; a model moved to another
    target after the bake would be handed the old target's file in the new
    target's directory."""
    live = _live_module()
    path = tmp_path / "wizard-bundle.json"
    _write_firmware_bundle(path, {"25": ("25.12.7", f"{DOWNLOADS}25.12.7/targets/a/b/openwrt-25.12.7-a-b-p-squashfs-sysupgrade.bin")})
    read = live.bundle_images
    monkeypatch.setattr(live, "bundle_images", lambda: read(path))
    a_model = {"id": "a-model", "openwrt": {"target": "a/b", "profile": "p", "version": "25.12.7"}}
    assert live.firmware_image(a_model) == (f"{DOWNLOADS}25.12.7/targets/a/b/openwrt-25.12.7-a-b-p-squashfs-sysupgrade.bin", True)
    moved = {**a_model, "openwrt": {**a_model["openwrt"], "target": "x/y"}}
    assert live.firmware_image(moved) == (f"{DOWNLOADS}25.12.7/targets/x/y/openwrt-25.12.7-x-y-p-squashfs-sysupgrade.bin", False)


def _write_firmware_bundle(path: Path, lines: dict[str, tuple[str, str]]) -> None:
    """A bundle of one model and one flow: option → (the release its header
    names, what its `# firmware:` line says)."""
    path.write_text(json.dumps({"rendered": {"a-model": {"a-flow": {
        option: {"shell": "#!/bin/sh\n# conwrt flow: a-flow on a-model\n"
                           f"# OpenWrt {release} · a · m\n# firmware: {said}\nset -e\n",
                 "markdown": ""}
        for option, (release, said) in lines.items()}}}}))


def test_the_bundle_records_the_firmware_file_of_each_model_and_release(tmp_path):
    path = tmp_path / "wizard-bundle.json"
    url = f"{DOWNLOADS}24.10.8/targets/a/b/openwrt-24.10.8-a-b-p-squashfs-sysupgrade.bin"
    none = "none — downloads.openwrt.org publishes no 25.12.7 sysupgrade image for profile p on a/b"
    _write_firmware_bundle(path, {"24": ("24.10.8", url), "25": ("25.12.7", none)})
    assert target.bundle_images(path) == {
        ("a-model", "24.10.8"): "openwrt-24.10.8-a-b-p-squashfs-sysupgrade.bin", ("a-model", "25.12.7"): ""}
    _write_firmware_bundle(path, {"25": ("25.12.7", f"{url} {target.FIRMWARE_UNCHECKED}")})
    stamp = path.stat()
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 1_000_000))
    assert target.bundle_images(path) == {}, "a URL no source named records nothing; a rebaked bundle is read again"
    assert target.bundle_images(tmp_path / "missing.json") == {}


_A_FILE = f"{DOWNLOADS}25.12.7/targets/a/b/openwrt-25.12.7-a-b-p-squashfs-sysupgrade.bin"
_NONE_LINE = "none — downloads.openwrt.org publishes no 25.12.7 sysupgrade image for profile p on a/b"


@pytest.mark.parametrize("said", [
    f"# firmware: {_NONE_LINE}\n# firmware: {_A_FILE}\n",
    f"# firmware: {_A_FILE}\n# firmware: {_NONE_LINE}\n",
    f"# firmware: {_A_FILE}\n# firmware: {_A_FILE.replace('.bin', '.itb')}\n",
    f"# firmware: {_A_FILE}\r\n",
    f"# firmware: {_A_FILE}\n# firmware: {_NONE_LINE}\r\n",
    f"# firmware: {_NONE_LINE}\r\n",
], ids=["a file and none", "none and a file", "two files", "a file with a carriage return on it",
        "a file, and none with a carriage return on it", "none with a carriage return on it"])
def test_a_render_that_says_two_things_of_its_firmware_records_nothing(tmp_path, said):
    """The renderer writes one line. A header that says more — both a file
    and none, two files, a file with a CR on it (#1448, review round 5) —
    is no answer to record: offline, that (model, release) then reads as
    unchecked, and a bake of it is refused."""
    path = tmp_path / "wizard-bundle.json"
    path.write_text(json.dumps({"rendered": {"a-model": {"a-flow": {"25": {
        "shell": f"#!/bin/sh\n# OpenWrt 25.12.7 · a · m\n{said}set -e\n", "markdown": ""}}}}}))
    assert target.bundle_images(path) == {}
    # …while the same file, said once, is the record
    path.write_text(json.dumps({"rendered": {"a-model": {"a-flow": {"25": {
        "shell": f"#!/bin/sh\n# OpenWrt 25.12.7 · a · m\n# firmware: {_A_FILE}\nset -e\n", "markdown": ""}}}}}))
    assert target.bundle_images(path) == {("a-model", "25.12.7"): "openwrt-25.12.7-a-b-p-squashfs-sysupgrade.bin"}


def test_what_a_render_says_of_its_firmware_is_what_the_record_and_the_gate_read():
    """One sentence, three readers. The renderer writes it from
    FIRMWARE_NONE; the record (bundle_images) and the bake's gate
    (generate_site._render_problem) parse it with the patterns beside it.
    A template and a pattern that drift apart read "no image" as "unchecked"."""
    said = target.FIRMWARE_NONE.format(release="25.12.7", kind="sysupgrade", profile="zyxel_lte3316-m604", target="ramips/mt7620")
    assert target.FIRMWARE_NONE_IN_SHELL.search(f"#!/bin/sh\n# firmware: {said}\nset -e\n").group(1) == "25.12.7"
    assert target.FIRMWARE_NONE_IN_MARKDOWN.search(f"> Firmware: {said}\n").group(1) == "25.12.7"
    assert target.FIRMWARE_NONE_IN_SHELL.search(f"# firmware: {RPI_DIR + RPI} {target.FIRMWARE_UNCHECKED}\n") is None
    url = RPI_DIR + RPI
    assert target.FIRMWARE_UNCHECKED_IN_SHELL.search(f"# firmware: {url} {target.FIRMWARE_UNCHECKED}\n").group(1) == url
    assert target.FIRMWARE_UNCHECKED_IN_MARKDOWN.search(f"> Firmware: `{url}` {target.FIRMWARE_UNCHECKED}\n").group(1) == url
    assert target.FIRMWARE_UNCHECKED_IN_SHELL.search(f"# firmware: {said}\n") is None


def test_the_none_line_is_seen_whatever_ends_the_line():
    """The gate reads a render whatever its line ends (LF, or CRLF). A "none"
    line that ended in CR was invisible to both readers: a render that named
    a file AND said none passed the gate, and one that said none alone was
    refused as missing its firmware line (#1448, review round 6)."""
    for ended in ("\n", "\r\n"):
        shell = f"#!/bin/sh\n# firmware: {_NONE_LINE}{ended}set -e{ended}"
        assert target.FIRMWARE_NONE_IN_SHELL.search(shell).group(1) == "25.12.7", ended
        assert target.FIRMWARE_NONE_IN_MARKDOWN.search(f"> Firmware: {_NONE_LINE}{ended}").group(1) == "25.12.7", ended
        assert target.FIRMWARE_NONE_IN_SHELL.search(shell.replace(_NONE_LINE, _A_FILE)) is None, ended


_HEAD = "#!/bin/sh\n# conwrt flow: a-flow on a-model\n# OpenWrt 25.12.7 · a · m\n"
_FILE = _A_FILE.rsplit("/", 1)[-1]
_OTHER = _A_FILE.replace(".bin", ".itb")


@pytest.mark.parametrize("render, recorded", [
    (_HEAD + f"# {'x' * 500}\n# firmware: {_A_FILE}\nset -e\n", _FILE),
    (_HEAD + f"# firmware: {_A_FILE}\nset -e\n# firmware: {_OTHER}\n", _FILE),
    (_HEAD + f"# {'x' * 500}\n", None),
    ("set -e\n" + _HEAD + f"# firmware: {_A_FILE}\n", None),
    (_HEAD + "".join(f"# line {n}\n" for n in range(60)) + f"# firmware: {_A_FILE}\nset -e\n", None),
    (_HEAD + f"# firmware: {_A_FILE}\n" + "".join(f"# line {n}\n" for n in range(60)), _FILE),
], ids=["the line lies past the 400th character", "the body names another file",
        "a header that says nothing of a firmware", "a render that opens on a command",
        "the line lies past the 50th line", "the line comes first, and the header runs long"])
def test_the_header_is_what_a_render_opens_with_read_whole(tmp_path, render, recorded):
    """The header is the comment block a render opens with — its shebang and
    the comment lines after it — read whole, and fifty lines at most. The
    first 400 characters used to be it (#1448, review round 6: 127 characters
    of margin), and a comment in the body was read as the header's word."""
    path = tmp_path / "wizard-bundle.json"
    path.write_text(json.dumps({"rendered": {"a-model": {"a-flow": {"25": {"shell": render, "markdown": ""}}}}}))
    assert target.bundle_images(path) == ({} if recorded is None else {("a-model", "25.12.7"): recorded})


def _write_flows(path: Path, flows: dict[str, str]) -> None:
    """A bundle of one model: flow → what its render's `# firmware:` line
    says, in a render of one option."""
    path.write_text(json.dumps({"rendered": {"a-model": {
        flow: {"25": {"shell": _HEAD + f"# firmware: {said}\nset -e\n", "markdown": ""}}
        for flow, said in flows.items()}}}))


@pytest.mark.parametrize("flows", [
    {"a": _A_FILE, "b": _OTHER},
    {"a": _A_FILE, "b": _A_FILE, "c": _OTHER},
    {"a": _A_FILE, "b": _NONE_LINE},
    {"a": f"{_A_FILE} {target.FIRMWARE_UNCHECKED}", "b": _A_FILE},
], ids=["two files", "two say one file, a third another", "a file, and none", "one marked unchecked, one a file"])
def test_flows_that_do_not_agree_record_nothing_for_the_model_and_release(tmp_path, flows):
    """The record is one thing said for a (model, release) — by every flow
    that renders it. The last flow read used to win (#1448, review round 6):
    offline, what a render published for a model then depended on the order
    of the bundle's flows."""
    path = tmp_path / "wizard-bundle.json"
    _write_flows(path, flows)
    assert target.bundle_images(path) == {}
    # …and flows that agree are the one thing they say
    _write_flows(path, {"a": _A_FILE, "b": _A_FILE, "c": _A_FILE})
    assert target.bundle_images(path) == {("a-model", "25.12.7"): _FILE}


def test_offline_the_record_is_a_sysupgrade_s(tmp_path, monkeypatch):
    """The record is what a sysupgrade render's header said. Asked for a
    factory image, the listing unreadable, it is no answer: the file is the
    old rule's factory name, unchecked (#1448, review round 6)."""
    live = _live_module()
    path = tmp_path / "wizard-bundle.json"
    _write_firmware_bundle(path, {"25": ("25.12.7", RPI_DIR + RPI)})
    read = live.bundle_images
    monkeypatch.setattr(live, "bundle_images", lambda: read(path))
    model = {"id": "a-model", "openwrt": load_model("raspberrypi-4b")["openwrt"]}
    factory = "openwrt-25.12.7-bcm27xx-bcm2711-rpi-4-squashfs-factory.bin"
    assert live.firmware_image(model, version="25.12.7", kind="factory") == (RPI_DIR + factory, False)
    assert live.firmware_image(model, version="25.12.7") == (RPI_DIR + RPI, True)


@pytest.mark.parametrize("images", [
    [{"name": 7, "type": "sysupgrade"}], [{"name": None, "type": "sysupgrade"}],
    [{"name": "", "type": "sysupgrade"}], [7, None]])
def test_an_entry_whose_name_is_not_text_is_no_candidate(images):
    """What the docstring promises, kept: an entry with no name — or a name
    that is not text — is skipped, not crashed on (#1448, review round 6)."""
    assert target.candidate_images(images) == []
    assert target.candidate_images([{"name": "a-squashfs-sysupgrade.bin", "type": "sysupgrade"}, *images]) == ["a-squashfs-sysupgrade.bin"]


def test_a_line_no_source_named_is_marked_unchecked_whatever_else_it_is():
    """Unchecked is said before the render reads whether the URL is empty
    (flows.render._firmware): unchecked and empty is still unchecked — not
    "the release publishes none", which is a checked statement (#1448,
    review round 6)."""
    from flows.render import _firmware

    model = load_model("raspberrypi-4b")
    url = RPI_DIR + RPI
    unchecked = {"firmware_url": url, "firmware_checked": False, "version": "25.12.7",
                 "image_kind": "sysupgrade", "target": "bcm27xx/bcm2711"}
    mark = " " + target.FIRMWARE_UNCHECKED
    assert _firmware(unchecked, model) == (url + mark, f"`{url}`" + mark)
    assert _firmware({**unchecked, "firmware_url": ""}, model) == (mark, f"``{mark}")


def test_the_committed_bundle_records_a_firmware_answer_for_every_model_and_release():
    """docs/wizard-bundle.json is what the site publishes, and offline what
    a render reads (the unit tier's freeze stands in no listing). Every
    (model, release) it renders has an answer — a file, or "none" — and the
    models without an image on the offered line are these, by name: a
    species added to that list is a decision, not a count."""
    bundle = json.loads(BUNDLE.read_text())
    releases = target.bundle_releases(BUNDLE)
    rendered = {(model_id, release) for model_id in bundle["rendered"] for release in releases}
    recorded = target.bundle_images(BUNDLE)
    assert set(recorded) == rendered
    assert sorted(model_id for (model_id, _), name in recorded.items() if name == "") == [
        "zyxel-gs1900-24e",       # its profile was renamed in 25.x (zyxel_gs1900-24e-a1)
        "zyxel-gs1920-24",        # on snapshot: no stable release lists it
        "zyxel-lte3316-m604",     # a custom build; the vanilla image does not boot usefully
    ]


@pytest.mark.parametrize("model_id, tail", [
    ("raspberrypi-4b", "-rpi-4-squashfs-sysupgrade.img.gz"),
    ("ubnt-edgerouter-6p", "-ubnt_edgerouter-6p-squashfs-sysupgrade.tar"),
    ("virtual-x86-64", "-generic-squashfs-combined-efi.img.gz"),
    ("zyxel-wx5600-t0", "-zyxel_wx5600-t0-ubootmod-squashfs-sysupgrade.itb"),
])
def test_the_committed_bundle_names_the_files_that_are_not_squashfs_sysupgrade_bin(model_id, tail):
    """The four #1413 instances on the offered line that the old rule got
    wrong while the model has an image: a file the release lists, named as
    the release names it."""
    release, = target.bundle_releases(BUNDLE)
    assert target.bundle_images(BUNDLE)[(model_id, release)].endswith(tail)


@pytest.mark.parametrize("model_id, profile, target_dir", [
    ("zyxel-gs1900-24e", "zyxel_gs1900-24e", "realtek/rtl838x"),
    ("zyxel-gs1920-24", "zyxel_gs1920-24hp-v1", "realtek/rtl839x"),
    ("zyxel-lte3316-m604", "zyxel_lte3316-m604", "ramips/mt7620"),
])
def test_a_model_with_no_image_in_the_release_is_rendered_as_saying_so(model_id, profile, target_dir):
    """Not a URL that answers 404 — the sentence, in both renders."""
    bundle = json.loads(BUNDLE.read_text())
    release, = target.bundle_releases(BUNDLE)
    render = bundle["rendered"][model_id]["net4sats"][bundle["versions"][0]]
    said = target.FIRMWARE_NONE.format(release=release, kind="sysupgrade", profile=profile, target=target_dir)
    assert f"# firmware: {said}\n" in render["shell"]
    assert f"> Firmware: {said}\n" in render["markdown"]


def test_the_committed_bundle_names_files_their_releases_list():
    """The network half of #1413, by hand (`CONWRT_REAL_NETWORK=1 pytest
    tests/test_profile_target.py`): what the bundle recorded is what each
    release's own listing says today. The unit tier cannot ask it — its
    listing is the bundle's own record — and the weekly watch is #1391's."""
    if os.environ.get("CONWRT_REAL_NETWORK") != "1":
        pytest.skip("wants the real network: CONWRT_REAL_NETWORK=1")
    from model_loader import list_models
    recorded = target.bundle_images(BUNDLE)
    wrong = []
    for model in list_models():
        for (_, release), name in recorded.items():
            if _ != model["id"]:
                continue
            url, checked = target.firmware_image(model, version=release)
            if not checked or (url.rsplit("/", 1)[-1] if url else "") != name:
                wrong.append((model["id"], release, name, url, checked))
    assert wrong == []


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
