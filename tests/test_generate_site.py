"""Tests for the web bundle generator: what it bakes, and what it refuses to."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import generate_site
import profile.target as target
from conwrt.image_source import DEFAULT_RELEASE
from generate_site import build_bundle, main, offered_line, on_line, offered_tracks, unreleased_renders, version_option
from model_loader import load_model

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_bundle_has_models_flows_versions_and_rendered():
    """`versions` is the offered line and nothing else. It used to be every
    line the models declare — `["24", "25"]` — so the wizard rendered 24.10
    recipes for species qualified on 25.12, and the other way round (#1433)."""
    b = build_bundle()
    assert len(b["models"]) > 0
    assert any(f["name"] == "net4sats" for f in b["flows"])
    assert b["versions"] == [offered_line()]
    assert "24" not in b["versions"]
    assert len(b["rendered"]) == len(b["models"])


def test_net4sats_flow_exposes_param_schema():
    b = build_bundle()
    flow = next(f for f in b["flows"] if f["name"] == "net4sats")
    assert flow["params"]["upstream_ssid"]["required"] is True
    assert flow["params"]["upstream_ssid"]["type"] == "string"
    assert flow["params"]["upstream_band"]["choices"] == ["2.4ghz", "5ghz"]


def test_rendered_templates_carry_placeholders_for_substitution():
    b = build_bundle()
    shell = b["rendered"]["dlink-covr-x1860-a1"]["net4sats"][offered_line()]["shell"]
    assert "{{upstream_ssid}}" in shell
    assert "{{upstream_key}}" in shell


def test_the_bundle_renders_the_offered_line_only():
    """What replaced the version dimension. Every (model, flow) has one
    option — the offered line — and every render speaks that line's package
    manager: `apk`, never `opkg`. Read per render and named on failure: a
    model left on another option is invisible in a count. (`radius-nas`
    installs no package at all, so it is not asked for `apk add`.)"""
    b = build_bundle()
    line = offered_line()
    for model_id, flows in b["rendered"].items():
        for flow, options in flows.items():
            assert set(options) == {line}, (model_id, flow, sorted(options))
            for kind in ("shell", "markdown"):
                assert "opkg install" not in options[line][kind], (model_id, flow, kind)
            header = options[line]["shell"].splitlines()[2]
            assert header.split(" · ")[-1] == "apk", (model_id, flow, header)
    for flow in ("net4sats", "tollgate"):     # the flows that install packages
        assert [m for m in b["rendered"] if "apk add" not in b["rendered"][m][flow][line]["shell"]] == [], flow


def test_the_offered_line_is_the_line_of_the_default_release():
    """The wizard offers the project's line: the line of the default vanilla
    release, read where `conwrt source-image` reads it
    (conwrt.image_source.DEFAULT_RELEASE) and written as a literal nowhere —
    not here, not in the bake. When the default moves, the wizard moves with
    it. The owner, 2026-12-24 (#1433): "openwrt 24 is not really interesting
    for conwrt. we are focused on 25.x latest only for now"."""
    assert offered_line() == DEFAULT_RELEASE.split(".")[0]
    assert re.fullmatch(r"\d+", offered_line()), "a line is one number, as a model declares a major track"


@pytest.mark.parametrize("track, on_it", [
    ("25", True),
    ("25.12", True),       # the same line, spelled with a minor
    ("24", False),
    ("24.10", False),
    ("2", False),          # a prefix is not a line
    ("255", False),
    ("", False),
])
def test_what_is_on_the_offered_line(track, on_it):
    assert on_line(track, "25") is on_it


def test_a_model_qualified_on_another_line_is_listed_and_marked():
    """The species on 24.10 are neither dropped from the wizard nor silently
    re-qualified (#1433). Still listed; `version_option` "" — nothing offered
    renders their own track, and the page says so; rendered for the offered
    line like every other model. What a model is qualified on stays what
    models/<id>.json says: this change bumps nothing."""
    b = build_bundle()
    line = offered_line()
    elsewhere = [m for m in b["models"] if m["version"] not in ("", "snapshot") and not on_line(m["version"], line)]
    own = [m for m in b["models"] if on_line(m["version"], line)]
    assert "extreme-networks-ws-ap3915i" in {m["id"] for m in elsewhere}
    assert "glinet-mt3000" in {m["id"] for m in own}
    assert [m["id"] for m in own if m["version_option"] != line] == []
    assert [m["id"] for m in elsewhere if m["version_option"] != ""] == []
    flows = [f["name"] for f in b["flows"]]
    for m in b["models"]:
        for flow in flows:
            assert list(b["rendered"][m["id"]][flow]) == [line], (m["id"], flow)
        declared = json.loads((REPO_ROOT / "models" / f"{m['id']}.json").read_text()).get("openwrt", {})
        assert m["version"] == declared.get("version", ""), m["id"]


def test_bundle_is_json_serializable_roundtrip():
    b = build_bundle()
    s = json.dumps(b)
    assert json.loads(s) == b


def test_bundle_includes_addons():
    b = build_bundle()
    names = [a["name"] for a in b["addons"]]
    assert "random-password" in names
    assert "hostname" in names
    rp = next(a for a in b["addons"] if a["name"] == "random-password")
    assert "passwd root" in rp["shell"]
    assert "chpasswd" not in rp["shell"]
    hn = next(a for a in b["addons"] if a["name"] == "hostname")
    assert "{{hostname}}" in hn["shell"]


def test_the_add_ons_are_baked_for_the_offered_line(monkeypatch):
    """The add-ons are baked once, with a sample model only to shape the
    rendering. That model (the first of the registry) is qualified on
    24.10, and a listing that knows the offered line only — what the unit
    tier freezes to once the bundle records it, and what an offline bake
    has — could not resolve its own track: the bake raised UnresolvedTrack
    and wrote nothing."""
    def offered_only(track) -> str:
        return "99.99.9" if str(track) == offered_line() else ""

    monkeypatch.setattr(target, "latest_openwrt_version", offered_only)
    monkeypatch.setattr(target, "openwrt_releases", lambda: ["99.99.9"])
    off_line = load_model("extreme-networks-ws-ap3915i")     # qualified on 24, as the first model is
    addons = generate_site._addons_bundle(off_line)
    assert sorted(a["name"] for a in addons) == ["hostname", "random-password", "set-password", "wan-ssh"]
    assert "99.99.9" not in json.dumps(addons), "an add-on names a release"
    assert "opkg" not in json.dumps(addons), "an add-on speaks the sample model's package manager"
    assert build_bundle()["addons"] == addons


@pytest.mark.parametrize("resolve, expected", [
    ({"24": "24.10.8", "24.10": "24.10.8", "25": "25.12.7"}, ["24", "25"]),
    ({"24": "24.11.0", "24.10": "24.10.8", "25": "25.12.7"}, ["24", "24.10", "25"]),
    ({"24": "", "24.10": "24.10.8", "25": "25.12.7"}, ["24", "24.10", "25"]),
])
def test_offered_tracks_keeps_the_first_name_of_a_release(resolve, expected):
    """Tracks that mean the same release are one option, named by the first
    of them — the broader spelling. One that resolves to nothing is kept."""
    assert offered_tracks(sorted(resolve), resolve.get) == expected


def test_the_options_do_not_depend_on_the_order_the_tracks_came_in():
    resolve = {"24": "24.10.8", "24.10": "24.10.8", "25": "25.12.7"}.get
    for order in (["25", "24.10", "24"], ["24.10", "25", "24"], ["25", "24", "24.10"]):
        assert offered_tracks(order, resolve) == ["24", "25"], order


@pytest.mark.parametrize("track, options, expected", [
    ("24", ["24", "25"], "24"),
    ("24.10", ["24", "25"], "24"),         # its own track is not an option; "24" is the same release
    ("25.12", ["24", "25"], "25"),         # the page used to take the first option here: another release
    ("25.12", ["24", "25.12"], "25.12"),
    ("26", ["24", "25", "26"], "26"),      # nothing to compare it with: itself
    ("26", ["24", "25"], ""),              # not offered
])
def test_the_option_a_model_starts_on_renders_its_own_track(track, options, expected):
    resolve = {"24": "24.10.8", "24.10": "24.10.8", "25": "25.12.7", "25.12": "25.12.7"}.get
    assert version_option(track, options, resolve) == expected


def test_the_version_select_offers_one_option_per_outcome(frozen_wizard_versions):
    """"24" and "24.10" were two options for one script while 24.10 is the
    only 24.x line (#1390). A model's own track must still land on an
    option — the page preselects `version_option`, and what that option
    renders must be the model's own track's release."""
    b = build_bundle()
    resolved = {track: frozen_wizard_versions(track) for track in b["versions"]}
    twice = sorted({release for release in resolved.values() if list(resolved.values()).count(release) > 1})
    assert twice == [], f"tracks that mean the same release: {twice}"
    wrong = _models_not_started_on_their_own_release(b, frozen_wizard_versions)
    assert wrong == [], "a model that does not start on its own release"
    assert set(b["versions"]) <= set(frozen_wizard_versions.asked)


HEADER = re.compile(r"^# OpenWrt (\S+) · ", re.MULTILINE)


def _models_not_started_on_their_own_release(bundle: dict, resolve) -> list[tuple]:
    """(model, its track, the option it starts on, what went wrong) for every
    model that does not start on the option that renders its own track's
    release — read from the renders, not from the field. A model on a
    snapshot, on no version, or on a line the wizard does not offer has no
    such option: it must have none (#1433)."""
    wrong = []
    for m in bundle["models"]:
        option = m.get("version_option")
        if m["version"] in ("", "snapshot"):
            if option != "":
                wrong.append((m["id"], m["version"], option, "a snapshot model has no option"))
            continue
        if not on_line(m["version"], offered_line()):
            if option != "":
                wrong.append((m["id"], m["version"], option, "a model qualified on another line has no option"))
            continue
        want = resolve(m["version"])
        for flow, options in bundle["rendered"][m["id"]].items():
            render = options.get(option)
            header = HEADER.search(render["shell"]) if render else None
            if not header or header.group(1) != want:
                wrong.append((m["id"], m["version"], option, flow, header.group(1) if header else None))
    return wrong


def test_the_bake_asks_the_release_s_listing_for_every_target_it_renders(frozen_wizard_versions, frozen_release_images):
    """The file a firmware URL names is read from the release's own listing
    (#1413). A bake that stopped asking would publish the bundle's record of
    itself — a bake behind every rename upstream — and the freshness check
    could not see it: offline, that record is what it compares with. So the
    ask is pinned: every target the bundle renders, for the release it
    renders."""
    frozen_release_images.asked.clear()
    b = build_bundle()
    release, = target.bundle_releases()
    assert sorted(frozen_release_images.asked) == sorted({(release, m["target"]) for m in b["models"]})


def test_the_committed_bundle_starts_every_model_on_its_own_release():
    """docs/wizard-bundle.json is what the page reads. The option it records
    per model must be the one whose render is the model's own track's
    release — or none, for a model qualified on a line the wizard does not
    offer (#1433): nothing in the bundle is its own recipe, and the page
    says so."""
    bundle = json.loads((REPO_ROOT / "docs" / "wizard-bundle.json").read_text())
    recorded = target.bundle_releases()
    wrong = _models_not_started_on_their_own_release(bundle, lambda track: target.newest_release(recorded, track))
    assert wrong == []


# --- the gate before a bundle is written -----------------------------------

DOWNLOADS = "https://downloads.openwrt.org/releases/"
ROW = "a-model · a-flow · 24: "


def _url(release: str, host: str = DOWNLOADS) -> str:
    return f"{host}{release}/targets/a/b/openwrt-{release}-a-b-squashfs-sysupgrade.bin"


GOOD = _url("24.10.8")
# What a render says instead of a URL (profile.target.FIRMWARE_NONE), and
# how it marks one that no source named (FIRMWARE_UNCHECKED).
NONE = "none — downloads.openwrt.org publishes no 24.10.8 sysupgrade image for profile a_b on a/b"
UNCHECKED = target.FIRMWARE_UNCHECKED
SHELL = (
    "#!/bin/sh\n"
    "# conwrt flow: a-flow on a-model\n"
    "# OpenWrt 24.10.8 · a · m\n"
    f"# firmware: {GOOD}\n"
    "#\n"
    "# flash with conwrt, e.g.: python3 scripts/conwrt.py --model-id a-model --image <24.10.8 image>\n"
)
MARKDOWN = (
    "## a-flow\n"
    "> OpenWrt **24.10.8** · a · m\n"
    f"> Firmware: `{GOOD}`\n"
)


def _bundle(shell: str = SHELL, markdown: str = MARKDOWN) -> dict:
    return {"rendered": {"a-model": {"a-flow": {"24": {"shell": shell, "markdown": markdown}}}}}


def _both(old: str, new: str) -> dict:
    """The good bundle with *old* replaced by *new* in both renders."""
    return _bundle(SHELL.replace(old, new), MARKDOWN.replace(old, new))


MUST_FLAG = [
    # (what is wrong with the render, the bundle, the row the gate must return)
    ("the header names the track",
     _bundle(SHELL.replace("# OpenWrt 24.10.8 · ", "# OpenWrt 24.10 · ")),
     ROW + 'shell header says "24.10"'),
    ("the firmware URL is under the track",
     _bundle(SHELL.replace(GOOD, _url("24.10"))),
     ROW + f"shell firmware URL does not name 24.10.8: {_url('24.10')}"),
    ("a second firmware line names another release",
     _bundle(SHELL.replace(GOOD, GOOD + "\n# firmware: " + _url("25.12.7"))),
     ROW + f"shell firmware URL does not name 24.10.8: {_url('25.12.7')}"),
    ("the flash hint names the track",
     _bundle(SHELL.replace("<24.10.8 image>", "<24 image>")),
     ROW + 'shell flash hint says "24"'),
    ("the shell has no header",
     _bundle(SHELL.replace("# OpenWrt 24.10.8 · a · m\n", "")),
     ROW + "shell header missing"),
    ("the shell has no firmware line",
     _bundle(SHELL.replace(f"# firmware: {GOOD}\n", "")),
     ROW + "shell firmware URL missing"),
    ("the markdown header names another release",
     _bundle(markdown=MARKDOWN.replace("**24.10.8**", "**25**")),
     ROW + 'markdown header says "25"'),
    ("the markdown header names another release than the shell",
     _bundle(markdown=MARKDOWN.replace("**24.10.8**", "**25.12.7**")),
     ROW + "markdown header says 25.12.7, not 24.10.8"),
    ("the markdown firmware URL names another release",
     _bundle(markdown=MARKDOWN.replace(GOOD, _url("25.12.7"))),
     ROW + f"markdown firmware URL does not name 24.10.8: {_url('25.12.7')}"),
    ("the markdown has no header",
     _bundle(markdown=MARKDOWN.replace("> OpenWrt **24.10.8** · a · m\n", "")),
     ROW + "markdown header missing"),
    ("the markdown has no firmware line",
     _bundle(markdown="## a-flow\n> OpenWrt **24.10.8** · a · m\n"),
     ROW + "markdown firmware URL missing"),
    ("the URL climbs out of the release directory",
     _both(GOOD, new=f"{DOWNLOADS}24.10.8/targets/../snapshots/targets/a/b/openwrt-24.10.8-a-b.bin"),
     ROW + "shell firmware URL does not name 24.10.8: "
           f"{DOWNLOADS}24.10.8/targets/../snapshots/targets/a/b/openwrt-24.10.8-a-b.bin"),
    ("the URL is on another host",
     _both(GOOD, new=_url("24.10.8", "http://downloads.example/releases/")),
     ROW + f"shell firmware URL does not name 24.10.8: {_url('24.10.8', 'http://downloads.example/releases/')}"),
    ("the file is another release's",
     _both(GOOD, new=f"{DOWNLOADS}24.10.8/targets/a/b/openwrt-25.12.7-a-b-squashfs-sysupgrade.bin"),
     ROW + "shell firmware URL does not name 24.10.8: "
           f"{DOWNLOADS}24.10.8/targets/a/b/openwrt-25.12.7-a-b-squashfs-sysupgrade.bin"),
    ("the release is a release candidate",
     _both("24.10.8", new="24.10.9-rc1"),
     ROW + 'shell header says "24.10.9-rc1"'),
    ("the header is spelled in fullwidth digits",
     _bundle(SHELL.replace("# OpenWrt 24.10.8 · ", "# OpenWrt \uff12\uff14.\uff11\uff10.\uff18 · ")),
     ROW + 'shell header says "\uff12\uff14.\uff11\uff10.\uff18"'),
    ("the firmware line says none, naming another release",
     _bundle(SHELL.replace(f"# firmware: {GOOD}\n", f"# firmware: {NONE.replace('24.10.8', '25.12.7')}\n")),
     ROW + "shell firmware line says 25.12.7, not 24.10.8"),
    ("the firmware line says none, naming the track",
     _bundle(SHELL.replace(f"# firmware: {GOOD}\n", f"# firmware: {NONE.replace('24.10.8', '24.10')}\n")),
     ROW + 'shell firmware line says "24.10"'),
    ("the firmware URL is marked unchecked",
     _bundle(SHELL.replace(f"# firmware: {GOOD}\n", f"# firmware: {GOOD} {UNCHECKED}\n")),
     ROW + f"shell firmware URL not checked against the release: {GOOD}"),
    ("the markdown firmware URL is marked unchecked",
     _bundle(markdown=MARKDOWN.replace(f"> Firmware: `{GOOD}`\n", f"> Firmware: `{GOOD}` {UNCHECKED}\n")),
     ROW + f"markdown firmware URL not checked against the release: {GOOD}"),
    ("the markdown firmware line says none, naming another release",
     _bundle(markdown=MARKDOWN.replace(f"> Firmware: `{GOOD}`\n", f"> Firmware: {NONE.replace('24.10.8', '25.12.7')}\n")),
     ROW + "markdown firmware line says 25.12.7, not 24.10.8"),
    ("the render names a file and says the release publishes none",
     _bundle(SHELL.replace(GOOD, GOOD + "\n# firmware: " + NONE)),
     ROW + f"shell firmware line names a file and says the release publishes none: {GOOD}"),
    ("the markdown names a file and says the release publishes none",
     _bundle(markdown=MARKDOWN.replace(f"> Firmware: `{GOOD}`\n", f"> Firmware: `{GOOD}`\n> Firmware: {NONE}\n")),
     ROW + f"markdown firmware line names a file and says the release publishes none: {GOOD}"),
    ("the shell names a file and says none, the none line ended in a carriage return",
     _bundle(SHELL.replace(GOOD, GOOD + "\n# firmware: " + NONE + "\r")),
     ROW + f"shell firmware line names a file and says the release publishes none: {GOOD}"),
    ("the markdown names a file and says none, the none line ended in a carriage return",
     _bundle(markdown=MARKDOWN.replace(f"> Firmware: `{GOOD}`\n", f"> Firmware: `{GOOD}`\n> Firmware: {NONE}\r\n")),
     ROW + f"markdown firmware line names a file and says the release publishes none: {GOOD}"),
    ("the shell is not text",
     _bundle(shell=7),
     ROW + "shell header missing"),
]


@pytest.mark.parametrize("what, bundle, row", MUST_FLAG, ids=[what for what, _, _ in MUST_FLAG])
def test_the_gate_refuses_a_render_that_does_not_name_one_release(what, bundle, row):
    assert unreleased_renders(bundle) == [row]


MUST_PASS = [
    ("as rendered", _bundle()),
    ("with CRLF line ends", _bundle(SHELL.replace("\n", "\r\n"), MARKDOWN.replace("\n", "\r\n"))),
    ("with CRLF line ends, the shell says the release publishes no image for the model",
     _bundle(SHELL.replace(f"# firmware: {GOOD}\n", f"# firmware: {NONE}\r\n"))),
    ("with CRLF line ends, the markdown says the release publishes no image for the model",
     _bundle(markdown=MARKDOWN.replace(f"> Firmware: `{GOOD}`\n", f"> Firmware: {NONE}\r\n"))),
    ("a flow without a flash step", _bundle(SHELL.split("# flash with conwrt")[0])),
    ("two firmware lines, both the release", _bundle(SHELL.replace(GOOD, GOOD + "\n# firmware: " + GOOD))),
    ("the shell says the release publishes no image for the model",
     _bundle(SHELL.replace(f"# firmware: {GOOD}\n", f"# firmware: {NONE}\n"))),
    ("the markdown says the release publishes no image for the model",
     _bundle(markdown=MARKDOWN.replace(f"> Firmware: `{GOOD}`\n", f"> Firmware: {NONE}\n"))),
    ("both say the release publishes no image for the model",
     _bundle(SHELL.replace(f"# firmware: {GOOD}\n", f"# firmware: {NONE}\n"),
             MARKDOWN.replace(f"> Firmware: `{GOOD}`\n", f"> Firmware: {NONE}\n"))),
]


@pytest.mark.parametrize("what, bundle", MUST_PASS, ids=[what for what, _ in MUST_PASS])
def test_the_gate_passes_a_render_that_names_its_release(what, bundle):
    assert unreleased_renders(bundle) == []


def test_the_gate_names_every_offending_render():
    """One row per render that is wrong — model, flow and option — and none
    for the ones that are right."""
    def render(shell: str) -> dict:
        return _bundle(shell)["rendered"]["a-model"]["a-flow"]["24"]

    good = render(SHELL)
    bad = render(SHELL.replace("# OpenWrt 24.10.8 · ", "# OpenWrt 24.10 · "))
    bundle = {"rendered": {
        "a-model": {"a-flow": {"24": good, "25": bad}},
        "b-model": {"b-flow": {"24": bad}},
        "c-model": {"c-flow": {"24": good}},
    }}
    assert unreleased_renders(bundle) == [
        'a-model · a-flow · 25: shell header says "24.10"',
        'b-model · b-flow · 24: shell header says "24.10"',
    ]


def _refuse_to_bake(monkeypatch, tmp_path, bundle_or_error):
    out = tmp_path / "wizard-bundle.json"
    monkeypatch.setattr(sys, "argv", ["generate_site.py", str(out)])

    def build():
        if isinstance(bundle_or_error, Exception):
            raise bundle_or_error
        return bundle_or_error

    monkeypatch.setattr(generate_site, "build_bundle", build)
    return out


def test_main_refuses_to_write_a_bundle_whose_render_names_no_release(tmp_path, monkeypatch, capsys):
    """The Pages deploy bakes live and runs no test (device-matrix.yml):
    this gate is the only thing between a broken render and the site. A
    bundle with one wrong render is not written — the right ones with it —
    and the bake says which."""
    good = _bundle()["rendered"]["a-model"]["a-flow"]["24"]
    bad = _bundle(SHELL.replace("# OpenWrt 24.10.8 · ", "# OpenWrt 25 · "))["rendered"]["a-model"]["a-flow"]["24"]
    out = _refuse_to_bake(monkeypatch, tmp_path, {"rendered": {
        "a-model": {"a-flow": {"24": good, "25": bad}},
        "b-model": {"a-flow": {"24": good}},
    }})
    with pytest.raises(SystemExit) as stopped:
        main()
    assert stopped.value.code == 1
    assert not out.exists(), "a refused bundle was written"
    err = capsys.readouterr().err
    assert err.splitlines() == [
        f"{out} not written — 1 render(s) name no release:",
        '  a-model · a-flow · 25: shell header says "25"',
    ]


def test_main_refuses_to_publish_a_firmware_url_that_no_source_named(tmp_path, monkeypatch, capsys):
    """#1413: a URL built from the model's target and profile named no file
    for 16 of the 58 the bundle published. The file is read from the
    release's own listing now; where nothing could read it — offline, a
    release the bundle does not record — the render keeps the old rule's
    URL, marked unchecked, and the bake refuses it. An unchecked URL is the
    404, one bake later."""
    unchecked = _bundle(
        SHELL.replace(f"# firmware: {GOOD}\n", f"# firmware: {GOOD} {UNCHECKED}\n"),
        MARKDOWN.replace(f"> Firmware: `{GOOD}`\n", f"> Firmware: `{GOOD}` {UNCHECKED}\n"),
    )["rendered"]["a-model"]["a-flow"]["24"]
    out = _refuse_to_bake(monkeypatch, tmp_path, {"rendered": {"a-model": {"a-flow": {"24": unchecked}}}})
    with pytest.raises(SystemExit) as stopped:
        main()
    assert stopped.value.code == 1
    assert not out.exists(), "a refused bundle was written"
    assert capsys.readouterr().err.splitlines() == [
        f"{out} not written — 1 render(s) name no release:",
        f"  a-model · a-flow · 24: shell firmware URL not checked against the release: {GOOD}",
    ]


def test_main_names_the_first_twenty_renders_and_counts_the_rest(tmp_path, monkeypatch, capsys):
    bad = _bundle(SHELL.replace("# OpenWrt 24.10.8 · ", "# OpenWrt 24.10 · "))["rendered"]["a-model"]["a-flow"]["24"]
    out = _refuse_to_bake(monkeypatch, tmp_path, {"rendered": {
        f"model-{n}": {"a-flow": {"24": bad}} for n in range(23)}})
    with pytest.raises(SystemExit):
        main()
    assert not out.exists()
    lines = capsys.readouterr().err.splitlines()
    assert lines[0] == f"{out} not written — 23 render(s) name no release:"
    assert [line.split(" · ")[0] for line in lines[1:21]] == [f"  model-{n}" for n in range(20)]
    assert lines[21:] == ["  … and 3 more"]


def test_main_stops_on_a_track_that_names_no_release(tmp_path, monkeypatch, capsys):
    out = _refuse_to_bake(monkeypatch, tmp_path,
                          target.UnresolvedTrack('track "26" names no release — pass a full release'))
    with pytest.raises(SystemExit) as stopped:
        main()
    assert stopped.value.code == 'track "26" names no release — pass a full release'
    assert not out.exists()
    assert capsys.readouterr() == ("", "")


def test_main_writes_a_bundle_in_which_every_render_names_a_release(tmp_path, monkeypatch, capsys):
    rendered = _bundle()["rendered"]
    out = _refuse_to_bake(monkeypatch, tmp_path, {
        "rendered": rendered, "models": [{"id": "a-model"}], "flows": [{"name": "a-flow"}]})
    assert main() is None
    written = json.loads(out.read_text())
    assert written["rendered"] == rendered
    assert re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d UTC", written["generated_at"])
    assert capsys.readouterr().out == f"Generated {out} (1 models × 1 flows = 1 rendered)\n"


# --- the page: what a model starts on ---------------------------------------

def _page_code(marker: str) -> str:
    """One marked block of the page's script, to run under node."""
    if not shutil.which("node"):
        pytest.skip("node is not installed")
    html = (REPO_ROOT / "docs" / "wizard.html").read_text()
    return html.split(f"// <{marker}>")[1].split(f"// </{marker}>")[0]


@pytest.mark.parametrize("model, versions, expected", [
    ({"version": "25.12", "version_option": "25"}, ["24", "25"], "25"),   # used to start on "24": the first
    ({"version": "24.10", "version_option": "24"}, ["24", "25"], "24"),
    ({"version": "24"}, ["24", "25"], "24"),                              # a bundle from before the field
    ({"version": "snapshot", "version_option": ""}, ["24", "25"], "24"),  # no option of its own
    ({"version": "25", "version_option": "26"}, ["24", "25"], "24"),      # the field names no offered option
])
def test_the_page_starts_a_model_on_the_option_that_renders_its_track(model, versions, expected):
    js = _page_code("version-option") + (
        f"BUNDLE = {json.dumps({'versions': versions})};\n"
        "document = {getElementById: () => ({options: BUNDLE.versions.map(v => ({value: v}))})};\n"
        f"process.stdout.write(String(versionForModel({json.dumps(model)})));\n")
    page = subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True)
    assert page.stdout == expected, page.stderr


def test_the_page_uses_it_where_it_preselects_a_version():
    """A helper nothing calls is a comment. Both preselects go through it,
    and the old fall-back-to-the-first is gone."""
    html = (REPO_ROOT / "docs" / "wizard.html").read_text()
    after = html.split("// </version-option>")[1]
    assert [line for line in after.splitlines() if "versionForModel(" in line] == [
        '    const want = p.get("version") || versionForModel(m);',
        '    state.model = ""; state.version = versionForModel(null);',
        '    vsel.value = versionForModel(m); state.version = vsel.value;',
    ]
    assert "BUNDLE.versions[0]" not in after, "a preselect that ignores the model"


# --- the page: what a model is qualified on ----------------------------------

@pytest.mark.parametrize("model, fragments", [
    ({"version": "24", "version_option": ""},
     ["qualified on OpenWrt 24", "does not offer", "rendered for OpenWrt 25", "has not been run on this model"]),
    ({"version": "24.10", "version_option": ""}, ["qualified on OpenWrt 24.10"]),
    ({"version": "snapshot", "version_option": ""}, ["qualified on a snapshot"]),
    ({"version": "", "version_option": ""}, ["qualified on no OpenWrt version at all"]),
    ({"version": "25", "version_option": "25"}, []),      # its own line: nothing to say
    (None, []),                                           # no model selected
], ids=["24", "24.10", "snapshot", "no version", "own line", "no model"])
def test_the_page_says_when_the_recipe_is_not_the_model_s_own_line(model, fragments):
    """A 25.12 recipe shown for a species qualified on 24.10 must not pass
    as its own (#1433): the note names what the model is qualified on, that
    the wizard does not offer it, and that what is shown was not run on the
    model. For a model on the offered line there is nothing to say."""
    js = _page_code("qualification-note") + (
        f"process.stdout.write(qualificationNote({json.dumps(model)}, {json.dumps(offered_line())}));\n")
    page = subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True)
    if not fragments:
        assert page.stdout == "", page.stdout
    for fragment in fragments:
        assert fragment in page.stdout, (fragment, page.stdout)


def test_the_page_shows_the_note_next_to_the_recipe():
    """A helper nothing calls is a comment. The one function that renders
    the recipe fills the note and hides it when there is nothing to say —
    also when no model is selected, and when there is no recipe to qualify
    (a note about the model selected before would otherwise stay)."""
    html = (REPO_ROOT / "docs" / "wizard.html").read_text()
    note = '<div id="qualify-note" class="warn" style="display:none"></div>'
    assert note in html
    assert html.index(note) < html.index('<pre id="output">'), "the note is not next to the recipe"
    lines = html.split("function renderOutput()")[1].split("\nfunction ")[0].splitlines()
    filled = "  note.textContent = qualificationNote(m, state.version);"
    assert [line for line in lines if "qualificationNote(" in line] == [filled]
    assert lines[lines.index(filled) + 1] == '  note.style.display = note.textContent ? "block" : "none";'
    hidden = '    document.getElementById("qualify-note").style.display = "none";'
    assert lines.count(hidden) == 2, "hidden when no model is selected, and when there is no recipe"
    assert lines[lines.index(hidden) - 2] == "  if (!state.model) {"
    assert lines[lines.index(hidden, lines.index(hidden) + 1) - 2] == "  if (!entry) {"
