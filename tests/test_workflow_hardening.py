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
# GitHub runs a `.yaml` workflow as readily as a `.yml` one.
WORKFLOW_GLOB = "*.y*ml"
PINNED = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
VERSION_COMMENT = re.compile(r"uses:\s*\S+@[0-9a-f]{40} # v\d[\w.]*$")
PIP_TOKEN = re.compile(r"^(?:.*/)?pip(?:3(?:\.\d+)?)?$")
SHA256_HASH = re.compile(r"^--hash=sha256:[0-9a-f]{64}$")
# The jobs that write, and the only scopes they write with: the Pages
# deploy, and the wizard bundle watch (one issue per finding, #1391).
WRITE_ALLOWED = {
    ("device-matrix.yml", "deploy"): {"pages", "id-token"},
    ("wizard-bundle-watch.yml", "watch"): {"issues"},
}


def _workflow_files(directory: Path) -> list[Path]:
    return sorted(directory.glob(WORKFLOW_GLOB))


WORKFLOWS = _workflow_files(ROOT / ".github" / "workflows")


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
    """Effective write grants of each job: its own block if it holds one — GitHub
    REPLACES the workflow's with it — and else the workflow's."""
    doc = yaml.safe_load(text)
    top = doc.get("permissions")
    if top == "write-all":
        return {"<workflow>": {"(every scope)": "write"}}
    if top is not None and not isinstance(top, dict):
        return {}  # read-all: a word that grants no write
    if top is None:
        if "permissions" not in doc:
            return {"<workflow>": {"(default)": "inherited"}}
        return {}  # `permissions:` and nothing after it: none for every scope
    out: dict[str, dict[str, str]] = {}
    for name, job in doc["jobs"].items():
        own = job.get("permissions", None)
        if isinstance(own, dict):
            grants = dict(own)
        elif own == "write-all":
            grants = {"(every scope)": "write"}
        elif "permissions" in job:  # `permissions:` and nothing after it: none for every scope
            grants = {}
        else:
            grants = dict(top)
        out[name] = {scope: level for scope, level in grants.items() if level not in ("none", "read")}
        if isinstance(own, dict):
            out[name].update({scope: "job" for scope, level in own.items() if level == "read"})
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
                # Only a job without a block of its own inherits the workflow's.
                bad.append(f"the workflow's block grants {scope} to every job without a block of its own")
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


def _pairs(node: yaml.Node) -> list[tuple[yaml.Node, yaml.Node]]:
    assert isinstance(node, yaml.MappingNode), f"not a mapping: {type(node).__name__}"
    return list(node.value)


def _with_write_grant(text: str) -> str:
    """*text* with its first job granted `contents: write` — the seed of the
    detector test below.

    A job that already holds a permissions block has it REPLACED: a second
    block would be a duplicate key, and so would a `contents:` line added to
    a block that names it — YAML keeps only the last one, and the seed would
    be dropped in silence. Where the block sits is read from the parsed
    document, not from line shapes: a quoted key or a trailing comment is
    still the same document to GitHub.
    """
    lines = text.split("\n")
    root = yaml.compose(text)
    assert root is not None, "an empty workflow"
    jobs = next(value for key, value in _pairs(root) if key.value == "jobs")
    job_key, job_node = _pairs(jobs)[0]
    job_line = job_key.start_mark.line
    pad = " " * _pairs(job_node)[0][0].start_mark.column  # where the job's own keys sit
    if job_node.flow_style:
        # A job written in flow style has no lines to seed: the grant goes
        # in through the loaded document.
        document = yaml.safe_load(text)
        document["jobs"][job_key.value]["permissions"] = {"contents": "write"}
        return yaml.safe_dump(document, sort_keys=False)
    block = next(((key, value) for key, value in _pairs(job_node) if key.value == "permissions"), None)
    if block is None:
        return "\n".join(lines[: job_line + 1] + [f"{pad}permissions:", f"{pad}  contents: write"] + lines[job_line + 1:])
    key, value = block
    first = key.start_mark.line
    if re.search(r":\s*\*", lines[first].split("#", 1)[0]):  # an alias: what it points at is not this line's to replace
        stop = first + 1
    elif isinstance(value, (yaml.MappingNode, yaml.SequenceNode)) and not value.flow_style:
        stop = value.end_mark.line  # a block ends where the next key of the job begins
    else:
        stop = value.end_mark.line + (1 if value.end_mark.column > 0 else 0)  # a word or a flow ends on its line
    return "\n".join(lines[:first] + [f"{pad}permissions:", f"{pad}  contents: write"] + lines[stop:])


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
    assert "contents: write" in _with_write_grant(text)
    assert _unneeded_writes(path.name, _with_write_grant(text)), "a write grant went undetected"


def test_the_suite_reads_the_files_github_runs(tmp_path):
    (tmp_path / "a.yml").write_text("name: a\n")
    (tmp_path / "b.yaml").write_text("name: b\n")
    (tmp_path / "c.yaml.bak").write_text("name: c\n")
    (tmp_path / "notes.txt").write_text("name: d\n")
    (tmp_path / "subdir").mkdir()
    assert [p.name for p in _workflow_files(tmp_path)] == ["a.yml", "b.yaml"]


def _least_privilege(block: str, job_line: str = "  build:") -> str:
    """A workflow with nothing to flag, its one job's permissions written *block*."""
    return (
        "on: push\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        f"{job_line}\n"
        "    runs-on: ubuntu-latest\n"
        f"{block}"
        "    steps:\n"
        "      - run: echo\n"
    )


@pytest.mark.parametrize("text", [
    _least_privilege(""),
    _least_privilege("    permissions:\n      contents: read\n"),
    _least_privilege('    "permissions":\n      contents: read\n'),
    _least_privilege("    permissions:   # least privilege\n      contents: read\n"),
    _least_privilege("    permissions:   # see: *docs*\n      contents: read\n"),
    _least_privilege("    permissions:\n      # nothing to write\n      contents: read\n\n"),
    _least_privilege("    permissions: {contents: read}\n"),
    _least_privilege("    permissions: read-all\n"),
    _least_privilege("    permissions:\n", job_line="  build:  # the build"),
    _least_privilege("    permissions:\n      contents: read\n", job_line='  "build":'),
    _least_privilege("    permissions:\n      contents: read\n").replace("    steps:\n      - run: echo\n", ""),
], ids=["no block", "block", "quoted key", "comment after the key", "a comment naming an alias-like word",
        "comment and blank line inside", "flow style", "a word", "comment on the job line", "quoted job id",
        "last thing in the job"])
def test_the_write_seed_takes_effect_however_the_block_is_written(text):
    assert _unneeded_writes("w.yml", text) == []
    assert _unneeded_writes("w.yml", _with_write_grant(text)), "a write grant went undetected"


def test_the_write_seed_reaches_a_job_written_in_flow_style():
    """`build: {runs-on: …, permissions: {contents: read}, …}` on one line: no block to insert after."""
    text = (
        "on: push\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  build: {runs-on: ubuntu-latest, permissions: {contents: read}, steps: [{run: echo}]}\n"
    )
    assert _unneeded_writes("w.yml", text) == []
    seeded = _with_write_grant(text)
    assert "contents: write" in seeded, "the seed was lost"
    assert yaml.safe_load(seeded)["jobs"]["build"]["permissions"] == {"contents": "write"}
    assert _unneeded_writes("w.yml", seeded) == ["build: writes with contents"]


def test_a_job_s_block_replaces_the_workflow_s_instead_of_adding_to_it():
    """What GitHub does: a job that names its permissions holds those and no others."""
    workflow = (
        "on: push\n"
        "permissions:\n"
        "  issues: write\n"
        "  pull-requests: write\n"
        "jobs:\n"
        "  bare:\n"
        "    runs-on: ubuntu-latest\n"
        "  named:\n"
        "    runs-on: ubuntu-latest\n"
        "    permissions:\n"
        "      contents: read\n"
        "  everything:\n"
        "    runs-on: ubuntu-latest\n"
        "    permissions: write-all\n"
    )
    assert _unneeded_writes("w.yml", workflow) == [
        "bare: writes with issues",
        "bare: writes with pull-requests",
        "everything: writes with (every scope)",
    ]
    assert yaml.safe_load(_with_write_grant(workflow))["jobs"]["bare"]["permissions"] == {"contents": "write"}


@pytest.mark.parametrize("text", [
    # a job written four spaces in: its keys sit at column 6
    "on: push\npermissions:\n  contents: read\njobs:\n    build:\n      runs-on: ubuntu-latest\n"
    "      permissions:\n        contents: read\n      steps:\n        - run: echo\n",
    "on: push\npermissions:\n  contents: read\njobs:\n    build:\n      runs-on: ubuntu-latest\n"
    "      steps:\n        - run: echo\n",
    # the block is an alias of one defined above the jobs
    "on: push\nx: &least\n  contents: read\npermissions:\n  issues: write\njobs:\n"
    "  build:\n    runs-on: ubuntu-latest\n    permissions: *least\n    steps:\n      - run: echo\n",
], ids=["indented job, block", "indented job, no block", "an alias"])
def test_the_write_seed_takes_effect_wherever_the_block_sits(text):
    assert _unneeded_writes("w.yml", text) == []
    assert yaml.safe_load(_with_write_grant(text))["jobs"]["build"]["permissions"] == {"contents": "write"}
    assert _unneeded_writes("w.yml", _with_write_grant(text)), "a write grant went undetected"


def test_the_permission_detectors_see_what_they_are_for():
    def workflow(top: str, job: str) -> str:
        return f"on: push\n{top}jobs:\n  a:\n    runs-on: ubuntu-latest\n{job}"

    assert _unneeded_writes("w.yml", workflow("", "    permissions:\n      contents: write\n")) == [
        "<workflow>: no top-level permissions block",
    ]
    # A bare job-level `permissions:` is none for every scope, whatever the workflow grants.
    assert _unneeded_writes("w.yml", workflow("permissions:\n  contents: write\n", "    permissions:\n")) == []
    # A level that is neither read, write nor none is said so.
    assert _unneeded_writes("w.yml", workflow("permissions:\n  contents: read\n", "    permissions:\n      contents: admin\n")) == [
        "a: contents: admin",
    ]
    # The workflow-level words.
    assert _unneeded_writes("w.yml", workflow("permissions: read-all\n", "")) == []
    assert _unneeded_writes("w.yml", workflow("permissions: write-all\n", "")) == [
        "the workflow's block grants (every scope) to every job without a block of its own",
    ]
    # A job that narrows the grant is not said to write.
    assert _unneeded_writes("w.yml", workflow("permissions: write-all\n", "    permissions:\n      contents: read\n")) == [
        "the workflow's block grants (every scope) to every job without a block of its own",
    ]
    assert _unneeded_writes("w.yml", workflow("permissions:\n", "")) == []


def test_pip_hash_detectors_fire_on_seeded_divergences(tmp_path):
    """Positive control + seeded mutations for pip hash and lockfile guards."""
    pip_workflows = [p for p in _paths() if _pip_install_invocations(p.read_text())]
    assert {p.name for p in pip_workflows} == {
        "ci.yml",
        "integration.yml",
        "rust.yml",
        "ucode.yml",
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
