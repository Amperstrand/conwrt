"""CLI tests for `conwrt flow`."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from conwrt.cmd_flow import cmd_flow
from profile.target import MIN_SUPPORTED_RELEASE as MINIMUM

REPO_ROOT = Path(__file__).resolve().parents[1]


def _args(**kw):
    base = dict(flow_command="list", flow=None, model_id=None, version=None,
                ip="192.168.1.1", overrides=None)
    base.update(kw)
    return SimpleNamespace(**base)


def test_flow_list_includes_net4sats(capsys):
    rc = cmd_flow(_args(flow_command="list"))
    out = capsys.readouterr().out
    assert rc == 0
    assert "net4sats" in out


def test_flow_script_renders_with_overrides(capsys):
    rc = cmd_flow(_args(
        flow_command="script", flow="net4sats",
        model_id="dlink-covr-x1860-a1", version=MINIMUM,
        overrides=["upstream_ssid=Acme", "upstream_key=s3cr3t"],
    ))
    out = capsys.readouterr().out
    assert rc == 0
    assert f"OpenWrt {MINIMUM}" in out
    assert "uci set wireless.sta1.ssid='Acme'" in out
    assert "uci set wireless.sta1.key='s3cr3t'" in out


def test_flow_script_rejects_missing_required_params(capsys):
    with pytest.raises(SystemExit):
        cmd_flow(_args(
            flow_command="script", flow="net4sats",
            model_id="dlink-covr-x1860-a1", version=MINIMUM, overrides=[],
        ))


def test_flow_instructions_renders_markdown(capsys):
    rc = cmd_flow(_args(
        flow_command="instructions", flow="net4sats",
        model_id="glinet-mt3000", version=MINIMUM,
        overrides=["upstream_ssid=Acme", "upstream_key=s3cr3t"],
    ))
    out = capsys.readouterr().out
    assert rc == 0
    assert out.startswith("# net4sats on")
    assert "aarch64_cortex-a53" in out
    assert "apk" in out


def test_flow_unknown_flow_exits(capsys):
    with pytest.raises(SystemExit):
        cmd_flow(_args(flow_command="script", flow="nope", model_id="glinet-mt3000", overrides=["x=1"]))


def test_flow_script_with_set_password_injects_password_step(capsys):
    rc = cmd_flow(_args(
        flow_command="script", flow="net4sats", model_id="dlink-covr-x1860-a1", version=MINIMUM,
        overrides=["upstream_ssid=A", "upstream_key=B"], set_password=True,
    ))
    out = capsys.readouterr().out
    assert rc == 0
    assert "passwd root" in out
    assert "chpasswd" not in out
    assert "root password: $PW" in out


NET4: dict[str, Any] = dict(flow="net4sats", model_id="dlink-covr-x1860-a1", version=MINIMUM,
                            overrides=["upstream_ssid=A", "upstream_key=B"])
ENSURE = "# --- Set a root password if the unit has none ---"
SET_COMMAND = 'ssh root@"$IP" passwd root'      # the one place a password is set
EXPLICIT = "# --- Set a random root password ---"
FLASH_STEP = "# --- Flash stock OpenWrt ---"
FIRST_REAL_STEP = "# --- Connect the router to upstream WiFi ---"


def test_flow_sets_a_root_password_by_default(capsys):
    """Default since 2026-12-06: a flow never leaves a blank root password.
    Before, the step existed only behind --set-password. It is the first thing
    the script DOES — placed after a documentation-only flash step, which only
    says how to flash (a password set before a flash is wiped by it)."""
    rc = cmd_flow(_args(flow_command="script", **NET4))
    out = capsys.readouterr().out
    assert rc == 0
    assert out.count(ENSURE) == 1 and out.count(SET_COMMAND) == 1
    ahead_of_it = [line for line in out[:out.index(ENSURE)].splitlines()
                   if line and not line.startswith("#")]
    assert ahead_of_it == ["set -e", "IP=${IP:-192.168.1.1}"], "nothing runs ahead of it"
    assert out.index(FLASH_STEP) < out.index(ENSURE) < out.index(FIRST_REAL_STEP)


def test_flow_default_step_never_replaces_and_never_closes_the_only_door(capsys):
    """It is on EVERY flow now, so it may not do what the explicit add-on does.
    An existing password stays; a blank one is replaced only when a key this
    host can use is on the unit — proven from authorized_keys, never from a
    login that worked (a blank unit lets every login in)."""
    rc = cmd_flow(_args(flow_command="script", **NET4))
    out = capsys.readouterr().out
    assert rc == 0
    assert "root password already set on $IP — left as it is" in out
    assert "cat /etc/dropbear/authorized_keys" in out
    assert "no key this host can use is on it" in out
    assert "root password: $PW (was BLANK" in out
    assert out.index("passwd root") < out.rindex("conwrt_root_len)"), "and verified after"


def test_flow_instructions_show_the_password_step_by_default(capsys):
    rc = cmd_flow(_args(flow_command="instructions", **NET4))
    out = capsys.readouterr().out
    assert rc == 0
    assert "## Set a root password if the unit has none" in out


def test_flow_no_password_is_the_explicit_way_out(capsys):
    rc = cmd_flow(_args(flow_command="script", **NET4, no_password=True))
    out = capsys.readouterr().out
    assert rc == 0
    assert ENSURE not in out and "passwd root" not in out


def test_flow_default_password_step_is_not_duplicated(capsys):
    """--set-password (now the default) must not yield two steps: a second
    `passwd` would silently overwrite the password the first one printed."""
    rc = cmd_flow(_args(flow_command="script", **NET4, set_password=True))
    out = capsys.readouterr().out
    assert rc == 0
    assert out.count(ENSURE) == 1 and out.count(SET_COMMAND) == 1
    assert EXPLICIT not in out, "--set-password no longer forces a NEW password"


def test_flow_password_addon_suppresses_the_default_step(capsys):
    """The add-on's own step is the one that runs, where the add-on put it —
    not a second one in front of it. The add-on is how a NEW password is
    forced; the default only ever fills a blank."""
    rc = cmd_flow(_args(flow_command="script", **NET4, addon=["random-password"]))
    out = capsys.readouterr().out
    assert rc == 0
    assert out.count(EXPLICIT) == 1 and ENSURE not in out
    assert out.count(SET_COMMAND) == 1
    assert out.index(FIRST_REAL_STEP) < out.index(EXPLICIT)


def test_a_flow_that_sets_its_own_password_gets_no_default_step(capsys):
    own = {**NET4, "overrides": NET4["overrides"] + ["root_password=chosen"]}
    rc = cmd_flow(_args(flow_command="script", addon=["set-password"], **own))
    out = capsys.readouterr().out
    assert rc == 0
    assert ENSURE not in out and "conwrt_root_len" not in out
    assert "| passwd root" in out, "the flow's own password step is what runs"


def test_flow_explicit_set_password_beats_no_password(capsys):
    rc = cmd_flow(_args(flow_command="script", **NET4, set_password=True, no_password=True))
    out = capsys.readouterr().out
    assert rc == 0
    assert out.count(ENSURE) == 1


def test_flow_script_with_addon_hostname(capsys):
    rc = cmd_flow(_args(
        flow_command="script", flow="net4sats", model_id="glinet-mt3000", version=MINIMUM,
        overrides=["upstream_ssid=A", "upstream_key=B", "hostname=flint"], addon=["hostname"],
    ))
    out = capsys.readouterr().out
    assert rc == 0
    assert "uci set system.@system[0].hostname='flint'" in out


def test_flow_addon_requires_its_param(capsys):
    with pytest.raises(SystemExit):
        cmd_flow(_args(
            flow_command="script", flow="net4sats", model_id="glinet-mt3000", version=MINIMUM,
            overrides=["upstream_ssid=A", "upstream_key=B"], addon=["hostname"],
        ))


def test_flow_unknown_addon_exits(capsys):
    with pytest.raises(SystemExit):
        cmd_flow(_args(
            flow_command="script", flow="net4sats", model_id="glinet-mt3000", version=MINIMUM,
            overrides=["upstream_ssid=A", "upstream_key=B"], addon=["nope"],
        ))


def _net4sats_placeholders() -> list[str]:
    from flows import registry

    return [name + "={{" + name + "}}" for name in registry()["net4sats"].params]


@pytest.fixture
def moved_release(monkeypatch):
    """An upstream release that moved under the bundle: the track resolver
    answers a version nobody has baked with. Yields what asked it."""
    import profile.target as target

    asked: list[str] = []

    def moved(track) -> str:
        asked.append(str(track))
        return "99.99.9"

    monkeypatch.setattr(target, "latest_openwrt_version", moved)
    return asked


def test_a_track_render_is_a_live_lookup(moved_release, capsys):
    """The hazard itself, pinned: `conwrt flow` renders the track "25" as
    whatever the network says the latest 25.x is. On 2026-12-20 that made
    master red on its own (#1258). This is also what shows the fixture
    above has an effect, which the next test depends on."""
    rc = cmd_flow(_args(flow_command="script", flow="net4sats", model_id="dlink-covr-x1860-a1",
                        version="25", overrides=_net4sats_placeholders()))
    assert rc == 0
    assert "# OpenWrt 99.99.9 · " in capsys.readouterr().out
    assert moved_release == ["25"]


def test_the_freeze_holds_against_a_release_that_moved(moved_release, frozen_wizard_versions, capsys):
    """The release moves first, the freeze goes on top (fixtures are set up
    in argument order), and the render asks the freeze alone."""
    recorded = frozen_wizard_versions.recorded["25"]
    rc = cmd_flow(_args(flow_command="script", flow="net4sats", model_id="dlink-covr-x1860-a1",
                        version="25", overrides=_net4sats_placeholders()))
    assert rc == 0
    assert f"# OpenWrt {recorded} · " in capsys.readouterr().out
    assert moved_release == [], "the render asked the network, not the freeze"
    assert frozen_wizard_versions.asked == ["25"]


def test_the_tier_keeps_a_track_render_off_the_network(monkeypatch, capsys):
    """No fixture of this test's own: the tier's freeze
    (tests/conftest.py, `_frozen_release_tracks`) is what a track render
    asks in the unit tier. Removed, the tests that hold no pin of their own
    go back to the lookup and every one of them stays green — this is the
    one that turns red."""
    if os.environ.get("CONWRT_REAL_NETWORK") == "1":
        pytest.skip("this tier wants the real network")
    started: list[str] = []
    real_run = subprocess.run

    def recording_run(cmd, *args, **kwargs):
        if cmd[0] == "curl":
            # The lookup, refused: this test must be able to go red without
            # putting the unit tier on the network to get there.
            started.append(cmd[0])
            raise OSError("the unit tier has no network")
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", recording_run)
    rc = cmd_flow(_args(flow_command="script", flow="net4sats", model_id="dlink-covr-x1860-a1",
                        version="25", overrides=_net4sats_placeholders()))
    assert "curl" not in started, "the render ran a lookup"
    assert rc == 0
    out = capsys.readouterr().out
    assert re.search(r"^# OpenWrt \d+\.\d+\.\d+ · ", out, re.MULTILINE), out.splitlines()[2]


def test_a_track_that_names_no_release_is_refused_before_anything_is_printed(monkeypatch, capsys):
    """`--version 26` used to render `releases/26/` and exit 0: a URL that
    does not exist, at the top of a script that starts with a download. No
    source names the track, so every flow command prints one line — what
    was asked, why, the way out — and fails; nothing on stdout, nothing run."""
    import profile.target as target

    monkeypatch.setattr(target, "latest_openwrt_version", lambda track: "")
    monkeypatch.setattr(target, "openwrt_releases", lambda: ["24.10.8", "25.12.7"])
    for command in ("script", "instructions", "run"):
        with pytest.raises(SystemExit) as stopped:
            cmd_flow(_args(flow_command=command, flow="net4sats", model_id="dlink-covr-x1860-a1",
                           version="26", overrides=_net4sats_placeholders()))
        assert stopped.value.code == (
            'track "26" names no release — https://downloads.openwrt.org/releases/ lists no 26.x stable '
            'release (2 listed). Pass a full release (--version N.M.K).'), command
        assert capsys.readouterr() == ("", ""), command


# --- flow run: the unit's own release is judged before anything runs ------

def _stub_unit(monkeypatch, *, stdout="", returncode=0, stderr="", times_out=False):
    """Answer `flow run`'s SSH read with a unit of our own, and record every
    subprocess it starts: the read, then — only if it was let through — the
    script itself."""
    started: list[list[str]] = []

    def fake_run(command, **kwargs):
        started.append(list(command))
        if command[0] == "ssh":
            if times_out:
                raise subprocess.TimeoutExpired(command, 30)
            return subprocess.CompletedProcess(command, returncode, stdout, stderr)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    return started


_RUN = dict(flow_command="run", flow="net4sats", model_id="glinet-mt3000", version=MINIMUM,
            overrides=_net4sats_placeholders())


def test_flow_run_refuses_a_unit_below_the_minimum_and_runs_nothing(monkeypatch, capsys):
    """`flow run` used to deploy onto whatever answered at --ip. It reads the
    unit's release first: one below the minimum is refused with the shared
    message, and the script never starts."""
    started = _stub_unit(monkeypatch, stdout="DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='24.10.8'\n")
    with pytest.raises(SystemExit) as stopped:
        cmd_flow(_args(**_RUN))
    assert str(stopped.value) == (
        "OpenWrt 24.10.8 is below the minimum supported release 25.12.7 (owner ruling 2026-12-25: "
        "earlier releases lack its security updates and are not supported here). Refusing. To proceed "
        "anyway, set CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1: it warns and continues.")
    assert [c[0] for c in started] == ["ssh"], "only the read ran"
    assert started[0][1:4] == ["-o", "ConnectTimeout=8", "root@192.168.1.1"]
    assert capsys.readouterr().out == ""


def test_flow_run_judges_a_names_no_release_unit_too(monkeypatch):
    started = _stub_unit(monkeypatch, stdout="DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='SNAPSHOT'\n")
    with pytest.raises(SystemExit, match="names no stable release"):
        cmd_flow(_args(**_RUN))
    assert [c[0] for c in started] == ["ssh"]


@pytest.mark.parametrize("release_file, said", [
    ("DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='25.12.7'\n", "25.12.7"),
    ("DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='25.12.8'\n", "25.12.8"),
    # stock or other firmware: there is no OpenWrt version to judge
    ("NO_OPENWRT_RELEASE", "release not reported"),
], ids=["at the minimum", "above", "no OpenWrt release"])
def test_flow_run_proceeds_on_a_supported_or_unversioned_unit(monkeypatch, capsys, release_file, said):
    started = _stub_unit(monkeypatch, stdout=release_file)
    assert cmd_flow(_args(**_RUN)) == 0
    assert [c[0] for c in started] == ["ssh", "sh"]
    assert started[1][1] == "-c" and "# OpenWrt 25.12.7" in started[1][2]   # the render, then the run
    assert f"(OpenWrt {said})" in capsys.readouterr().err
    assert "WARNING" not in capsys.readouterr().err


def test_flow_run_names_a_release_file_that_names_none_apart(monkeypatch, capsys):
    """A release file without a release is not "not reported": refused unless
    the override is set, and then the run says so in its own words."""
    monkeypatch.setenv("CONWRT_ALLOW_UNSUPPORTED_OPENWRT", "1")
    started = _stub_unit(monkeypatch, stdout="DISTRIB_ID='OpenWrt'\n")
    assert cmd_flow(_args(**_RUN)) == 0
    assert [c[0] for c in started] == ["ssh", "sh"]
    assert "(OpenWrt no stable release named)" in capsys.readouterr().err


@pytest.mark.parametrize("answer", [
    dict(returncode=255, stderr="ssh: connect to host 192.168.1.1 port 22: Connection refused\n"),
    dict(returncode=1, stderr="sh: can't get hostname - not enough arguments\n"),   # a shell that cannot answer
    dict(times_out=True),
], ids=["no session", "cannot answer", "timeout"])
def test_flow_run_fails_closed_when_the_release_cannot_be_read(monkeypatch, capsys, answer):
    """An unread unit is an unjudged one: nothing runs, and the message says
    why and what to do — whatever the override says (it lifts the floor for a
    release that was read, not the reading)."""
    monkeypatch.setenv("CONWRT_ALLOW_UNSUPPORTED_OPENWRT", "1")
    started = _stub_unit(monkeypatch, **answer)
    with pytest.raises(SystemExit) as stopped:
        cmd_flow(_args(**_RUN))
    message = str(stopped.value)
    assert message.startswith("ssh to 192.168.1.1 ") and " — nothing was run." in message, message
    assert "minimum supported release is 25.12.7" in message
    assert "ssh root@192.168.1.1 cat /etc/openwrt_release" in message
    assert [c[0] for c in started] == ["ssh"]
    assert capsys.readouterr().out == ""


def test_flow_run_override_deploys_onto_an_older_unit_with_the_warning(monkeypatch, capsys):
    monkeypatch.setenv("CONWRT_ALLOW_UNSUPPORTED_OPENWRT", "1")
    started = _stub_unit(monkeypatch, stdout="DISTRIB_RELEASE='25.12.6'\n")
    assert cmd_flow(_args(**_RUN)) == 0
    assert [c[0] for c in started] == ["ssh", "sh"]
    err = capsys.readouterr().err
    assert err.startswith(
        "WARNING: CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1 is set: proceeding anyway. OpenWrt 25.12.6 is below "
        "the minimum supported release 25.12.7")
    assert "(OpenWrt 25.12.6)" in err


def _target_as_it_ships():
    """profile.target in a copy of its own: the lookup chain as it ships
    (the tier's freeze replaces it in the module every render calls)."""
    import importlib.util

    import profile.target as target
    spec = importlib.util.spec_from_file_location("profile.target", target.__file__)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_an_unreadable_listing_renders_the_release_the_bundle_recorded(monkeypatch, capsys):
    """Offline, a track is still a release — the one docs/wizard-bundle.json
    recorded when it was baked — and stderr says so. It used to be the
    track as given, and not a word: `releases/25/`, the #1390 404 under
    another trigger."""
    import profile.target as target
    live = _target_as_it_ships()
    monkeypatch.setattr(target, "latest_openwrt_version", live.latest_openwrt_version)
    monkeypatch.setattr(live, "openwrt_releases", lambda: [])
    recorded = target.newest_release(target.bundle_releases(), "25")
    assert recorded, "the committed bundle records no 25.x release"
    rc = cmd_flow(_args(flow_command="script", flow="net4sats", model_id="dlink-covr-x1860-a1",
                        version="25", overrides=_net4sats_placeholders()))
    assert rc == 0
    out, err = capsys.readouterr()
    assert f"# OpenWrt {recorded} · " in out
    assert f"/releases/{recorded}/" in out
    assert err == (
        "conwrt: https://downloads.openwrt.org/releases/ could not be read — "
        f"track 25 is {recorded}, the release wizard-bundle.json recorded when it was last baked\n")


def test_a_model_with_no_image_in_the_release_reads_so_at_the_top_of_its_script(capsys):
    """#1413. The header of every script named a firmware image built from
    the model's target and profile — for a species whose profile the release
    does not list, a URL that answers 404. It says what is the case, in
    both renders: none is published — for which profile, on which target."""
    import profile.target as target

    recorded = target.newest_release(target.bundle_releases(), "25")
    said = (f"none — downloads.openwrt.org publishes no {recorded} sysupgrade image "
            "for profile zyxel_lte3316-m604 on ramips/mt7620")
    for command, line in (("script", f"# firmware: {said}\n"), ("instructions", f"> Firmware: {said}\n")):
        rc = cmd_flow(_args(flow_command=command, flow="net4sats", model_id="zyxel-lte3316-m604",
                            version="25", overrides=_net4sats_placeholders()))
        assert rc == 0, command
        assert line in capsys.readouterr().out, command


def test_offline_a_release_the_bundle_does_not_record_marks_its_firmware_url_unchecked(capsys):
    """Nothing can say which file a release publishes for a model — no
    listing, no record — and the old rule's URL is what there is: printed
    as before, and marked, where it used to be printed as fact. A bake
    refuses it (test_generate_site.py); `conwrt flow` still renders."""
    import profile.target as target

    # 26.1.0: at or above the minimum (23.05.5 is refused now), and in no
    # record the tier can read
    url = ("https://downloads.openwrt.org/releases/26.1.0/targets/mediatek/filogic/"
           "openwrt-26.1.0-mediatek-filogic-glinet_gl-mt3000-squashfs-sysupgrade.bin")
    rc = cmd_flow(_args(flow_command="script", flow="net4sats", model_id="glinet-mt3000",
                        version="26.1.0", overrides=_net4sats_placeholders()))
    assert rc == 0
    assert f"# firmware: {url} {target.FIRMWARE_UNCHECKED}\n" in capsys.readouterr().out


def test_the_wizard_publishes_the_script_the_cli_runs(capsys, frozen_wizard_versions):
    """docs/wizard.html promises "the exact shell script ... conwrt would
    run — no drift". The default password step used to be inserted by the
    CLI alone, so every published script had none of it."""
    bundle = json.loads((REPO_ROOT / "docs" / "wizard-bundle.json").read_text())
    model_id = "dlink-covr-x1860-a1"
    checked = 0
    for flow in bundle["flows"]:
        placeholders = [name + "={{" + name + "}}" for name in flow["params"]]
        for version in bundle["versions"]:
            published = bundle["rendered"][model_id][flow["name"]][version]
            for command, key in (("script", "shell"), ("instructions", "markdown")):
                capsys.readouterr()
                rc = cmd_flow(_args(flow_command=command, flow=flow["name"],
                                    model_id=model_id, version=version,
                                    overrides=placeholders))
                assert rc == 0
                assert capsys.readouterr().out == published[key], (flow["name"], version, key)
            checked += 1
    assert checked
    # every track above was rendered from the version the bundle was baked
    # with: the freeze is what the renders asked
    assert frozen_wizard_versions.tracks <= set(frozen_wizard_versions.asked)
    first = bundle["rendered"][model_id]["net4sats"][bundle["versions"][0]]["shell"]
    assert ENSURE in first, "the published script carries the default password step"


def blank_runs(text: str) -> str:
    return re.sub(r"\n{3,}", "\n\n", text)


def _wizard_page_code() -> str:
    """The page's default-password-step helpers, to run under node."""
    if not shutil.which("node"):
        pytest.skip("node is not installed")
    html = (REPO_ROOT / "docs" / "wizard.html").read_text()
    return html.split("// <default-password-step>")[1].split("// </default-password-step>")[0]


@pytest.mark.parametrize("addon", ["random-password", "set-password"])
def test_wizard_password_add_on_takes_the_place_of_the_default_step(capsys, addon, frozen_wizard_versions):
    """On the CLI `--addon random-password` takes the place of the flow's
    default step (two password steps overwrite each other's password). The
    wizard builds its script from the same bundle — in the page's own code,
    run here, it must do exactly the same, and record the selected model."""
    code = _wizard_page_code()
    bundle = json.loads((REPO_ROOT / "docs" / "wizard-bundle.json").read_text())
    flow = next(f for f in bundle["flows"] if f["name"] == "net4sats")
    published_addon = next(a for a in bundle["addons"] if a["name"] == addon)
    assert published_addon["sets_password"] is True
    model_id = "dlink-covr-x1860-a1"
    overrides = [name + "={{" + name + "}}" for name in flow["params"]]
    if addon == "set-password":
        overrides.append("root_password={{root_password}}")
    for version in bundle["versions"]:
        base = bundle["rendered"][model_id]["net4sats"][version]
        for command, kind in (("script", "shell"), ("instructions", "markdown")):
            js = code + (
                f"const base = {json.dumps(base[kind])};\n"
                f"const addon = {json.dumps(published_addon[kind])};\n"
                f"process.stdout.write(withoutDefaultPasswordStep(base, {json.dumps(kind)})"
                ' + "\\n\\n" + addon);\n')
            page = subprocess.run(["node", "-e", js], capture_output=True, text=True,
                                  check=True).stdout
            page = page.replace("{{model_id}}", model_id)      # what the page's substitute() does
            assert ENSURE not in page and "passwd root" in page, (version, kind)
            capsys.readouterr()
            rc = cmd_flow(_args(flow_command=command, flow="net4sats", model_id=model_id,
                                version=version, overrides=overrides, addon=[addon]))
            assert rc == 0
            # (the page leaves one blank line more between a flow and an add-on)
            assert blank_runs(page) == blank_runs(capsys.readouterr().out), (version, kind)
    assert frozen_wizard_versions.tracks <= set(frozen_wizard_versions.asked)


def test_add_on_records_name_the_selected_model_not_the_sample_one():
    """`random-password` writes a credentials record. Baked for the first
    model of the bundle, it would file every unit under the wrong model."""
    bundle = json.loads((REPO_ROOT / "docs" / "wizard-bundle.json").read_text())
    sample = bundle["models"][0]["id"]
    for addon in bundle["addons"]:
        assert sample not in addon["shell"] + addon["markdown"], addon["name"]
    random_password = next(a for a in bundle["addons"] if a["name"] == "random-password")
    assert "'{{model_id}}'" in random_password["shell"], "the record's model argument"
