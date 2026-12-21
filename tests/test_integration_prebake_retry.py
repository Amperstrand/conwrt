"""#956 — the prebake package fetch is retried.

A feed that is being republished answers the listing and then refuses the file
for a moment. The scheduled VM Flash Lifecycle run 47028579901 failed before
any test ran (`luci-app-sqm-26.331.75246~a3a5e96.apk`, rc=22) and was green on
the rerun fifteen hours later.

The conftest module is loaded via spec_from_file_location, the way
tests/test_integration_image_gate.py does it; curl is a fake that answers the
way a feed directory does, so nothing here needs a network.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

_spec = importlib.util.spec_from_file_location(
    "intg_conftest_prebake", Path(__file__).parent / "integration" / "conftest.py")
intg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(intg)

FEED = "https://feeds.invalid/25.12.6/packages/x86_64/base"
LISTING = FEED + "/"
IPERF3 = "iperf3-1.0-r0.apk"
SQM = "sqm-scripts-1.0-r0.apk"


class FakeCurl:
    """`curl -sfL <feed>/` answers a directory listing; `curl -sfL -o <file>
    <url>` writes the file. A URL with refusals left answers 404 instead."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.refusals: dict[str, int] = {}
        self.listings: dict[str, list[str]] = {}
        self.on_call = None
        self.sleeps: list[float] = []

    def run(self, cmd, capture_output=True, text=True, timeout=None, *_args, **_kw):
        assert cmd[:2] == ["curl", "-sfL"], cmd
        url = cmd[-1]
        self.calls.append(url)
        if self.on_call is not None:
            self.on_call(url)
        left = self.refusals.get(url, 0)
        if left:
            self.refusals[url] = left - 1
            return SimpleNamespace(returncode=22, stdout="",
                                   stderr="curl: (22) The requested URL returned error: 404")
        if len(cmd) > 3:
            assert cmd[2] == "-o", cmd
            Path(cmd[3]).write_bytes(b"apk")
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return SimpleNamespace(
            returncode=0,
            stdout="".join(f'<a href="{name}"/>' for name in self.listings.get(url, [])),
            stderr="",
        )

    def downloads(self) -> list[str]:
        return [u for u in self.calls if not u.endswith("/")]


@pytest.fixture()
def curl(monkeypatch: pytest.MonkeyPatch) -> FakeCurl:
    fake = FakeCurl()
    monkeypatch.setattr(intg.subprocess, "run", fake.run)
    monkeypatch.setattr(intg.time, "sleep", fake.sleeps.append)
    monkeypatch.setattr(intg, "PACKAGES_URL", FEED)
    return fake


def _feeds(curl: FakeCurl, *names: str) -> dict[str, dict[str, str]]:
    curl.listings[LISTING] = list(names)
    return intg._prebake_feeds([FEED])


def _fetch(feeds: dict[str, dict[str, str]], folder: Path, pkg: str = "iperf3") -> str | None:
    return intg._prebake_fetch(pkg, feeds, [FEED], folder)


def test_a_file_refused_once_is_fetched_on_the_second_try(curl: FakeCurl, tmp_path: Path) -> None:
    feeds = _feeds(curl, IPERF3)
    curl.refusals[FEED + "/" + IPERF3] = 1

    assert _fetch(feeds, tmp_path) == IPERF3
    assert (tmp_path / IPERF3).read_bytes() == b"apk"
    assert curl.calls.count(FEED + "/" + IPERF3) == intg.PREBAKE_ATTEMPTS - 1
    assert curl.calls.count(LISTING) == 2, "the feed is read again between the tries"
    assert curl.sleeps == [intg.PREBAKE_RETRY_WAIT]


def test_a_file_refused_every_time_is_named_and_leaves_nothing_behind(curl: FakeCurl, tmp_path: Path) -> None:
    feeds = _feeds(curl, IPERF3)
    curl.refusals[FEED + "/" + IPERF3] = 10

    with pytest.raises(intg.PrebakeFetchError) as caught:
        _fetch(feeds, tmp_path)
    assert (caught.value.name, caught.value.rc, caught.value.size) == (IPERF3, 22, 0)
    assert list(tmp_path.iterdir()) == [], "a partial apk must not be left where the bake reads"
    assert curl.calls.count(FEED + "/" + IPERF3) == intg.PREBAKE_ATTEMPTS
    assert len(curl.sleeps) == intg.PREBAKE_ATTEMPTS - 1


def test_a_version_replaced_while_the_feed_refused_is_followed(curl: FakeCurl, tmp_path: Path) -> None:
    """The listing can change during a publish: the file that was refused is
    gone and its replacement has another version in its name."""
    feeds = _feeds(curl, IPERF3)
    newer = "iperf3-1.1-r0.apk"
    curl.refusals[FEED + "/" + IPERF3] = 10

    def publish(url: str) -> None:
        if url == FEED + "/" + IPERF3:
            curl.listings[LISTING] = [newer]

    curl.on_call = publish

    assert _fetch(feeds, tmp_path) == newer
    assert (tmp_path / newer).is_file()


def test_a_package_no_feed_lists_is_absent_not_an_error(curl: FakeCurl, tmp_path: Path) -> None:
    feeds = _feeds(curl, SQM)

    assert _fetch(feeds, tmp_path) is None
    assert curl.downloads() == []


def test_the_exact_package_is_preferred_to_one_that_shares_its_prefix(curl: FakeCurl, tmp_path: Path) -> None:
    feeds = _feeds(curl, "iperf3-ssl-1.0-r0.apk", IPERF3)

    assert _fetch(feeds, tmp_path) == IPERF3


def test_a_feed_that_refuses_twice_is_read_on_the_third_try(curl: FakeCurl) -> None:
    curl.listings[LISTING] = [IPERF3]
    curl.refusals[LISTING] = 2

    assert intg._prebake_feeds([FEED]) == {FEED: {IPERF3: FEED + "/" + IPERF3}}
    assert curl.calls.count(LISTING) == 3
    assert curl.sleeps == [intg.PREBAKE_RETRY_WAIT] * 2


def test_a_feed_that_never_answers_is_absent_and_the_reason_is_said(curl: FakeCurl, capsys) -> None:
    curl.refusals[LISTING] = 10

    assert intg._prebake_feeds([FEED]) == {}
    out = capsys.readouterr().out
    assert "Warning: could not fetch feed listing" in out and "error: 404" in out


def test_with_no_feed_reachable_the_bake_is_refused_and_the_feeds_named(
        curl: FakeCurl, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    curl.refusals[LISTING] = 10
    monkeypatch.setattr(intg, "PREBAKE_DIR", tmp_path / "prebake")

    with pytest.raises(pytest.fail.Exception, match="no package feed reachable"):
        intg._download_prebake_packages()


def test_a_package_that_leaves_the_listing_while_it_refuses_is_still_a_failed_fetch(
        curl: FakeCurl, tmp_path: Path) -> None:
    feeds = _feeds(curl, IPERF3)
    curl.refusals[FEED + "/" + IPERF3] = 10
    curl.on_call = lambda url: curl.listings.__setitem__(LISTING, [])

    with pytest.raises(intg.PrebakeFetchError) as caught:
        _fetch(feeds, tmp_path)
    assert caught.value.name == IPERF3
    assert curl.calls.count(FEED + "/" + IPERF3) == 1, "a file the feeds no longer name is not asked for again"
    assert list(tmp_path.iterdir()) == []


def test_an_incomplete_cache_is_completed_before_the_image_is_baked(curl: FakeCurl, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A run that failed half-way leaves some apks behind. They used to read
    as "already downloaded" and the next run baked the rest in as missing."""
    cache = tmp_path / "prebake"
    cache.mkdir()
    (cache / IPERF3).write_bytes(b"apk")
    monkeypatch.setattr(intg, "PREBAKE_DIR", cache)
    monkeypatch.setattr(intg, "PREBAKE_PACKAGES", ["iperf3", "sqm-scripts"])
    curl.listings[LISTING] = [IPERF3, SQM]

    intg._download_prebake_packages()

    assert sorted(p.name for p in cache.iterdir()) == sorted([IPERF3, SQM])
    assert curl.downloads() == [FEED + "/" + SQM], "only the missing package is fetched"


def test_a_complete_cache_is_used_without_asking_the_feeds(curl: FakeCurl, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    cache = tmp_path / "prebake"
    cache.mkdir()
    for name in (IPERF3, SQM):
        (cache / name).write_bytes(b"apk")
    monkeypatch.setattr(intg, "PREBAKE_DIR", cache)
    monkeypatch.setattr(intg, "PREBAKE_PACKAGES", ["iperf3", "sqm-scripts"])

    intg._download_prebake_packages()

    assert curl.calls == []


def test_a_package_that_stays_refused_fails_the_bake_with_the_measured_answer(curl: FakeCurl, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    cache = tmp_path / "prebake"
    monkeypatch.setattr(intg, "PREBAKE_DIR", cache)
    monkeypatch.setattr(intg, "PREBAKE_PACKAGES", ["iperf3"])
    curl.listings[LISTING] = [IPERF3]
    curl.refusals[FEED + "/" + IPERF3] = 10

    with pytest.raises(pytest.fail.Exception, match=rf"download failed for {IPERF3} \(rc=22, size=absent\) — refusing to bake an incomplete image"):
        intg._download_prebake_packages()
