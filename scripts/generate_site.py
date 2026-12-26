#!/usr/bin/env python3
"""Generate the conwrt web bundle for the interactive wizard.

Emits ``docs/wizard-bundle.json``: the models + flows + per-(model, flow)
rendered shell/markdown templates with ``{{param}}`` placeholders. The wizard
SPA (``docs/wizard.html``) substitutes user-filled params client-side, so
Python remains the sole renderer and the published site can never drift from
the CLI — the same flow renders the live run, the script, the Markdown, and
the web page.

The one thing the bundle cannot carry is time: a track ("25") is whatever
the latest stable OpenWrt release is when this runs. So the bundle is a
record with a date — regenerate it when upstream publishes. The wizard
offers the project's line only (``offered_line``): the line of the default
release, ``25.12.x``. A model qualified on another line is still listed,
marked as such (``version_option`` ""), and the page says that what it
shows is rendered for the offered track.

Two gates stand before a bundle is written (main): a track that names no
release stops the bake (profile.target.UnresolvedTrack — it used to be
rendered as itself, ``releases/26/``), and a render that does not name one
full stable release — in its header, its firmware URL and its flash hint —
is refused (unreleased_renders), and so is a firmware URL that no source
named: the file is read from the release's own listing
(profile.target.firmware_image), never built — 16 of the URLs a bundle
published named no file (#1413). The GitHub Pages deploy (device-matrix.yml)
bakes live and runs no test: a bake that cannot reach the listing used to
publish every track as itself.
"""
from __future__ import annotations

import datetime
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import profile.target as target  # noqa: E402

DEFAULT_OUT = ROOT / "docs" / "wizard-bundle.json"


def _typename(t: type) -> str:
    return {str: "string", int: "int", bool: "bool"}.get(t, "string")


def _serialize_params(params: dict) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for name, pdef in params.items():
        out[name] = {
            "type": _typename(pdef.type),
            "required": bool(pdef.required),
            "description": pdef.description,
            "default": pdef.default,
            "choices": list(pdef.choices) if pdef.choices else [],
        }
    return out


def _placeholder_params(flow) -> dict[str, str]:
    return {name: "{{" + name + "}}" for name in flow.params}


def offered_line() -> str:
    """The OpenWrt line the wizard offers: the line the project is on.

    Read from the default vanilla release (``conwrt.image_source``), which
    ``scripts/gen_status.py`` keeps equal to the Rust default. The owner's
    direction (2026-12-24): the project is on 25.x; 24.10 leaves the wizard.
    """
    from conwrt.image_source import DEFAULT_RELEASE
    return DEFAULT_RELEASE.split(".")[0]


def on_line(track: str, line: str) -> bool:
    """Whether *track* names a release of *line*: "25" and "25.12" are on "25"."""
    return track == line or track.startswith(line + ".")


def offered_tracks(tracks: list[str], resolve) -> list[str]:
    """The tracks the wizard's version select offers: one option per outcome.

    Two tracks that mean the same release today are one choice — "24" and
    "24.10" while 24.10 is the only 24.x line — named by the first of them
    with the tracks sorted, which is the broader spelling ("24" sorts before
    "24.10"). A track that resolves to nothing is kept: there is nothing to
    compare it with.
    """
    out: list[str] = []
    seen: set[str] = set()
    for track in sorted(tracks):
        release = resolve(track)
        if release:
            if release in seen:
                continue
            seen.add(release)
        out.append(track)
    return out


def version_option(track: str, options: list[str], resolve) -> str:
    """The option a model on *track* starts on: the one that renders its
    release.

    The track itself when it is an option; else the first option that
    resolves to the same release ("24" for a model on "24.10"); "" when
    there is none. The page cannot decide this — it has no network, so it
    cannot resolve a track — and used to fall back to the first option,
    which is another release for a model on "25.12" (latent: no model is).
    """
    wanted = resolve(track)
    return next((o for o in options if o == track or (wanted and resolve(o) == wanted)), "")


def build_bundle() -> dict[str, Any]:
    sys.path.insert(0, str(ROOT / "scripts"))
    import profile.target as target
    from flows import registry as flow_registry
    from flows.render import (render_flow_markdown, render_flow_shell,
                              with_default_password_step)
    from model_loader import list_models

    full_models = list_models()
    models = [{
        "id": m["id"],
        "vendor": m.get("vendor", ""),
        "description": m.get("description", ""),
        "target": m.get("openwrt", {}).get("target", ""),
        "version": m.get("openwrt", {}).get("version", ""),
        "capabilities": m.get("capabilities", []),
    } for m in full_models]

    flows = [{
        "name": f.name,
        "description": f.description,
        "params": _serialize_params(f.params),
    } for f in flow_registry().values()]

    line = offered_line()
    tracks = sorted({m["version"] for m in models
                     if m["version"] and m["version"] != "snapshot" and on_line(m["version"], line)})
    resolve = target.latest_openwrt_version
    versions = offered_tracks(tracks, resolve)
    for m in models:
        # what the page preselects: the option that renders the model's own
        # track. "" when there is none — a snapshot model, or one qualified
        # on a line the wizard does not offer — and the page says so.
        m["version_option"] = "" if m["version"] == "snapshot" else version_option(m["version"], versions, resolve)

    rendered: dict[str, dict[str, dict[str, dict[str, str]]]] = {}
    for flow in flow_registry().values():
        # the same flow `conwrt flow` runs, default password step included
        flow = with_default_password_step(flow)
        placeholders = _placeholder_params(flow)
        for model in full_models:
            mid = model["id"]
            for ver in versions:
                rendered.setdefault(mid, {}).setdefault(flow.name, {})[ver] = {
                    "shell": render_flow_shell(flow, model, placeholders, version=ver),
                    "markdown": render_flow_markdown(flow, model, placeholders, version=ver),
                }

    addons_out = _addons_bundle(full_models[0])

    return {"models": models, "flows": flows, "versions": versions,
            "rendered": rendered, "addons": addons_out}


def _addons_bundle(sample_model: dict[str, Any]) -> list[dict[str, Any]]:
    from flows import Flow, addons
    from flows.render import (flow_sets_password, render_flow_markdown,
                              render_flow_shell)

    out: list[dict[str, Any]] = []
    for name, ao in addons.registry().items():
        if ao.build_step is None:
            continue
        placeholders = {k: "{{" + k + "}}" for k in ao.params}
        step = ao.build_step(placeholders)
        flow = Flow(name="_addon_" + name, description="", steps=[step])
        # The sample model only shapes the rendering, and its own track need
        # not be on the offered line (the first model of the registry is
        # qualified on 24.10): an add-on is baked for the offered line. None
        # of them names a release (the output starts at `# ---`).
        line = offered_line()
        shell_full = render_flow_shell(flow, sample_model, {}, version=line)
        md_full = render_flow_markdown(flow, sample_model, {}, version=line)
        # The sample model only shapes the rendering. Where an add-on writes
        # the model into its output (a credentials record), the wizard fills
        # in the model the user actually selected.
        shell_out = shell_full[shell_full.find("# ---"):].replace(
            sample_model["id"], "{{model_id}}")
        md_out = md_full[md_full.find("## "):].replace(sample_model["id"], "{{model_id}}")
        out.append({
            "name": name,
            "title": ao.title,
            "description": ao.description,
            "params": _serialize_params(ao.params),
            # a password add-on takes the place of the flow's default step
            "sets_password": flow_sets_password(flow),
            "shell": shell_out,
            "markdown": md_out,
        })
    return out


# Where a render names its release — render_flow_shell, render_flow_markdown —
# and what the named thing is: a version, or a firmware URL. The flash hint
# exists only in a flow with a flash step.
_NAMED = (
    (True, "shell", re.compile(r"^# OpenWrt (\S+) · ", re.M), "header", False),
    (True, "shell", re.compile(r"^# firmware: (\S+)\s*$", re.M), "firmware URL", True),
    (False, "shell", re.compile(r"--image <(\S+) image>"), "flash hint", False),
    (True, "markdown", re.compile(r"^> OpenWrt \*\*(\S+)\*\* · ", re.M), "header", False),
    (True, "markdown", re.compile(r"^> Firmware: `(\S+)`", re.M), "firmware URL", True),
)


# What stands in for a firmware URL, and what is refused as one. A model
# whose profile has no image in the release says so instead of naming a
# file (profile.target.FIRMWARE_NONE): the sentence names the release, and
# goes through the same checks as the header. A URL that no source named is
# marked unchecked (profile.target.FIRMWARE_UNCHECKED) — the release's
# listing was unreadable, and the name is the old rule's — and is refused.
_NO_IMAGE = {"shell": target.FIRMWARE_NONE_IN_SHELL, "markdown": target.FIRMWARE_NONE_IN_MARKDOWN}
_UNCHECKED = {"shell": target.FIRMWARE_UNCHECKED_IN_SHELL, "markdown": target.FIRMWARE_UNCHECKED_IN_MARKDOWN}


def _render_problem(render: dict) -> str:
    """"" when *render* names one full stable release everywhere it names a
    release; else what is wrong with it."""
    versions: dict[str, str] = {}
    urls: list[tuple[str, str]] = []
    for required, kind, pattern, what, is_url in _NAMED:
        rendered = render.get(kind)
        rendered = rendered if isinstance(rendered, str) else ""
        found = pattern.findall(rendered)
        if is_url:
            unchecked = _UNCHECKED[kind].findall(rendered)
            if unchecked:
                return f"{kind} {what} not checked against the release: {unchecked[0]}"
            if not found:
                # the release publishes no image for the model's profile, and
                # the render says so — naming the release
                found = _NO_IMAGE[kind].findall(rendered)
                if found:
                    what, is_url = "firmware line", False
            elif _NO_IMAGE[kind].search(rendered):
                return f"{kind} firmware line names a file and says the release publishes none: {found[0]}"
        if not found:
            if required:
                return f"{kind} {what} missing"
            continue
        for text in found:
            if is_url:
                urls.append((f"{kind} {what}", text))
            else:
                versions[f"{kind} {what}"] = text
    for key, text in versions.items():
        if not target.is_stable_release(text):
            return f'{key} says "{text}"'
    release = next(iter(versions.values()))
    for key, text in versions.items():
        if text != release:
            return f"{key} says {text}, not {release}"
    for key, url in urls:
        if (not url.startswith(f"{target.RELEASES_URL}{release}/targets/")
                or "/../" in url
                or not url.rsplit("/", 1)[-1].startswith(f"openwrt-{release}-")):
            return f"{key} does not name {release}: {url}"
    return ""


def unreleased_renders(bundle: dict) -> list[str]:
    """Every render in *bundle* that does not name one full stable release.

    One row per render that does not — "model · flow · option: what" — so
    the bake (main) refuses to write it and a test can name them. This is
    the offline half of "a track is always a release": a release where a
    release must be. Whether upstream publishes the FILE a firmware URL
    names is asked where the URL is made — profile.target.firmware_image
    reads the release's own listing — and what comes back here is a URL
    that nothing could check (unchecked), or a line saying the release
    publishes none for the model's profile.
    """
    rows = []
    for model_id, flows in bundle.get("rendered", {}).items():
        for flow, options in flows.items():
            for option, render in options.items():
                problem = _render_problem(render)
                if problem:
                    rows.append(f"{model_id} · {flow} · {option}: {problem}")
    return rows


def main() -> None:
    try:
        bundle = build_bundle()
    except target.UnresolvedTrack as e:
        raise SystemExit(str(e)) from None
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_OUT
    offenders = unreleased_renders(bundle)
    if offenders:
        print(f"{out} not written — {len(offenders)} render(s) name no release:", file=sys.stderr)
        for row in offenders[:20]:
            print(f"  {row}", file=sys.stderr)
        if len(offenders) > 20:
            print(f"  … and {len(offenders) - 20} more", file=sys.stderr)
        raise SystemExit(1)
    bundle["generated_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bundle, indent=2))
    count = len(bundle["models"]) * len(bundle["flows"])
    print(f"Generated {out} ({len(bundle['models'])} models × {len(bundle['flows'])} flows = {count} rendered)")


if __name__ == "__main__":
    main()
