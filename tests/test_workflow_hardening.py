"""The CI workflow files as facts, not trust (#1009).

The audit of 2026-12-06 found 23 `uses:` lines pinned by mutable tags, nine
checkouts that left the token in `.git/config` for the rest of the job, four
workflows without a `permissions:` block, and the Pages deploy rights granted
to every job of the workflow that deploys.
"""
from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
PINNED = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
VERSION_COMMENT = re.compile(r"uses:\s*\S+@[0-9a-f]{40} # v\d[\w.]*$")
PIP_TOKEN = re.compile(r"^(?:.*/)?pip(?:3(?:\.\d+)?)?$")
SHA256_HASH = re.compile(r"^--hash=sha256:[0-9a-f]{64}$")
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


def _pip_install_invocations(text: str) -> list[tuple[str, str, list[str], list[str]]]:
    """Return (job, command, args_after_install, req_files) for each pip install in a workflow."""
    doc = yaml.safe_load(text)
    found: list[tuple[str, str, list[str], list[str]]] = []
    for job_name, job in (doc.get("jobs") or {}).items():
        for step in job.get("steps") or []:
            run = step.get("run")
            if not isinstance(run, str):
                continue
            joined = re.sub(r"\\\n", " ", run)
            for line in joined.splitlines():
                for segment in re.split(r"(?:&&|\|\||;)", line):
                    try:
                        tokens = shlex.split(segment, comments=True)
                    except ValueError:
                        tokens = segment.split()
                    if not tokens:
                        continue
                    pip_idx = next((i for i, tok in enumerate(tokens) if PIP_TOKEN.match(tok)), None)
                    if pip_idx is None:
                        continue
                    install_idx = next(
                        (i for i in range(pip_idx + 1, len(tokens)) if tokens[i] == "install"),
                        None,
                    )
                    if install_idx is None:
                        continue
                    args = tokens[install_idx + 1:]
                    req_files: list[str] = []
                    i = 0
                    while i < len(args):
                        tok = args[i]
                        if tok in ("-r", "--requirement") and i + 1 < len(args):
                            req_files.append(args[i + 1])
                            i += 2
                            continue
                        if tok.startswith("--requirement="):
                            req_files.append(tok.split("=", 1)[1])
                        elif tok.startswith("-r") and len(tok) > 2:
                            req_files.append(tok[2:])
                        i += 1
                    found.append((job_name, segment.strip(), args, req_files))
    return found


def _unhashed_pip_installs(text: str) -> list[str]:
    bad: list[str] = []
    for job, cmd, args, req_files in _pip_install_invocations(text):
        if "--require-hashes" not in args:
            bad.append(f"{job}: pip install without --require-hashes: {cmd}")
        if not req_files:
            bad.append(f"{job}: pip install without -r/--requirement lockfile: {cmd}")
    return bad


def _lockfile_blocks(text: str) -> list[str]:
    blocks: list[str] = []
    buf = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            buf += " " + stripped[:-1].strip()
        else:
            buf += " " + stripped
            blocks.append(buf.strip())
            buf = ""
    if buf.strip():
        blocks.append(buf.strip())
    return blocks


def _lockfile_problems(text: str, root: Path) -> list[str]:
    bad: list[str] = []
    seen: set[str] = set()
    for job, _cmd, _args, req_files in _pip_install_invocations(text):
        for rel in req_files:
            if rel in seen:
                continue
            seen.add(rel)
            lock_path = root / rel
            if not lock_path.is_file():
                bad.append(f"{job}: missing lockfile {rel}")
                continue
            blocks = _lockfile_blocks(lock_path.read_text())
            if not blocks:
                bad.append(f"{job}: lockfile {rel} has no requirement blocks")
                continue
            for idx, block in enumerate(blocks, 1):
                tokens = block.split()
                spec = tokens[0] if tokens else ""
                if "==" not in spec or spec.startswith("-"):
                    bad.append(f"{rel} block {idx}: not an exact pin ({spec})")
                hashes = [tok for tok in tokens if tok.startswith("--hash=")]
                if not hashes:
                    bad.append(f"{rel} block {idx}: missing --hash=sha256:... ({spec})")
                for h in hashes:
                    if not SHA256_HASH.match(h):
                        bad.append(f"{rel} block {idx}: invalid sha256 hash ({h})")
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


@pytest.mark.parametrize("path", _paths(), ids=lambda p: p.name)
def test_every_pip_install_requires_hashes(path):
    assert _unhashed_pip_installs(path.read_text()) == []


@pytest.mark.parametrize("path", _paths(), ids=lambda p: p.name)
def test_every_workflow_lockfile_exists_and_is_hashed(path):
    assert _lockfile_problems(path.read_text(), ROOT) == []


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


def test_pip_hash_detectors_fire_on_seeded_divergences(tmp_path):
    """Positive control + seeded mutations for pip hash and lockfile guards."""
    pip_workflows = [p for p in _paths() if _pip_install_invocations(p.read_text())]
    assert {p.name for p in pip_workflows} == {
        "ci.yml",
        "integration.yml",
        "rust.yml",
        "vm-lifecycle.yml",
        "vpn-drift-watch.yml",
    }

    ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    unhashed = ci_text.replace("--require-hashes ", "", 1)
    assert unhashed != ci_text
    assert _unhashed_pip_installs(unhashed), "dropped --require-hashes went undetected"

    chained_upgrade = ci_text.replace(
        "python -m pip install --require-hashes",
        "python -m pip install --upgrade pip && python -m pip install --require-hashes",
        1,
    )
    assert chained_upgrade != ci_text
    assert _unhashed_pip_installs(chained_upgrade), "chained pip upgrade went undetected"

    flagged = ci_text.replace(
        "python -m pip install --require-hashes --only-binary :all: -r requirements-dev.lock",
        "python3 -m pip --quiet install pytest",
        1,
    )
    assert flagged != ci_text
    assert _unhashed_pip_installs(flagged), "flag-before-install pip invocation went undetected"

    missing_lock = ci_text.replace("-r requirements-dev.lock", "-r missing.lock", 1)
    assert missing_lock != ci_text
    assert _lockfile_problems(missing_lock, ROOT), "missing lockfile went undetected"

    bad_lock = tmp_path / "requirements-dev.lock"
    bad_lock.write_text("pytest==9.2.0\n")
    assert _lockfile_problems(ci_text, tmp_path), "unhashed requirement block went undetected"

    bad_hash = tmp_path / "requirements-dev.lock"
    bad_hash.write_text("pytest==9.2.0 \\\n    --hash=sha256:deadbeef\n")
    assert _lockfile_problems(ci_text, tmp_path), "truncated sha256 hash went undetected"
