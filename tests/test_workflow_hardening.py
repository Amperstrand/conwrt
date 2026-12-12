"""The CI workflow files as facts, not trust (#1009).

The audit of 2026-12-06 found 23 `uses:` lines pinned by mutable tags, nine
checkouts that left the token in `.git/config` for the rest of the job, four
workflows without a `permissions:` block, and the Pages deploy rights granted
to every job of the workflow that deploys.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
PINNED = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
VERSION_COMMENT = re.compile(r"uses:\s*\S+@[0-9a-f]{40} # v\d[\w.]*$")
# The one job that writes, and the only scopes it writes with.
WRITE_ALLOWED = {("device-matrix.yml", "deploy"): {"pages", "id-token"}}


def _uses(text: str) -> list[str]:
    doc = yaml.safe_load(text)
    return [step["uses"] for job in doc["jobs"].values() for step in job.get("steps") or [] if step.get("uses")]


def _mutable_uses(text: str) -> list[str]:
    used = _uses(text)
    if not used:
        return ["the workflow uses no action"]
    return [use for use in used if not PINNED.match(use)] + [
        line.strip() for line in text.splitlines()
        if re.search(r"^\s*(- )?uses:", line) and not VERSION_COMMENT.search(line)
    ]


def _token_left_behind(text: str) -> list[dict]:
    doc = yaml.safe_load(text)
    return [step for job in doc["jobs"].values() for step in job.get("steps") or []
            if step.get("uses", "").startswith("actions/checkout@")
            and step.get("with", {}).get("persist-credentials") is not False]


def _grant(text: str) -> dict[str, dict[str, str]]:
    """Effective permissions of each job: what the workflow grants, plus its own."""
    doc = yaml.safe_load(text)
    top = doc.get("permissions")
    if not isinstance(top, dict):
        return {"<workflow>": {"(default)": "inherited"}}
    out: dict[str, dict[str, str]] = {}
    for name, job in doc["jobs"].items():
        grants = dict(top)
        grants.update(job.get("permissions") or {})
        out[name] = {scope: level for scope, level in grants.items() if level not in ("none", "read")}
        if job.get("permissions"):
            out[name].update({scope: "job" for scope in job["permissions"] if job["permissions"][scope] == "read"})
    return out


def _unneeded_writes(name: str, text: str) -> list[str]:
    allowed = WRITE_ALLOWED.get((name, "<workflow>"), set())
    bad = []
    for job, grants in _grant(text).items():
        for scope, level in grants.items():
            if level == "inherited":
                bad.append(f"{job}: no top-level permissions block")
            elif level == "job":
                continue
            elif level != "write":
                bad.append(f"{job}: {scope}: {level}")
            elif job != "<workflow>" and scope not in WRITE_ALLOWED.get((name, job), set()):
                bad.append(f"{job}: writes with {scope}")
            elif job == "<workflow>" and scope not in allowed:
                bad.append(f"every job writes with {scope}")
    return bad


def _paths():
    assert WORKFLOWS, "no workflow files found: the path this test reads is stale"
    return WORKFLOWS


@pytest.mark.parametrize("path", _paths(), ids=lambda p: p.name)
def test_every_action_is_pinned_to_a_commit_with_its_version(path):
    assert _mutable_uses(path.read_text()) == []


@pytest.mark.parametrize("path", _paths(), ids=lambda p: p.name)
def test_a_checkout_never_leaves_the_token_behind(path):
    assert _token_left_behind(path.read_text()) == []


@pytest.mark.parametrize("path", _paths(), ids=lambda p: p.name)
def test_no_job_holds_a_write_permission_it_does_not_need(path):
    assert _unneeded_writes(path.name, path.read_text()) == []


def test_dependabot_keeps_the_pins_fresh():
    doc = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text())
    assert "github-actions" in {update["package-ecosystem"] for update in doc["updates"]}


@pytest.mark.parametrize("path", _paths(), ids=lambda p: p.name)
def test_each_detector_fires_on_a_seeded_divergence(path):
    """A guard that cannot fail is decoration: one mutation per detector."""
    text = path.read_text()
    tagged = re.sub(r"@[0-9a-f]{40} # (v[0-9][\w.]*)", r"@\1", text, count=1)
    assert tagged != text
    assert _mutable_uses(tagged), "a tag pin went undetected"
    opted_in = text.replace("persist-credentials: false", "persist-credentials: true", 1)
    assert opted_in != text
    assert _token_left_behind(opted_in), "a persisted credential went undetected"
    doc = yaml.safe_load(text)
    job = next(iter(doc["jobs"]))
    lines = text.split("\n")
    at = next(i for i, line in enumerate(lines) if re.match(rf"^  {re.escape(job)}:$", line))
    widened = lines[:at + 1] + ["    permissions:", "      contents: write"] + lines[at + 1:]
    assert _unneeded_writes(path.name, "\n".join(widened)), "a write grant went undetected"
