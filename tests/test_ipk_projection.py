"""The on-device package ships a PROJECTION of each model: these tests keep that true.

``scripts/ipk_projection.py`` holds the keep-list — the keys a shipped reader
names, each with its reader — and ``scripts/build_ipk.sh`` packs what it
projects instead of the source file. Three questions, asked of every model:

* does every kept key survive with its value and its place, and does every
  operator-side key go (``transitions``, ``tested_hardware``,
  ``bench_observations``, ``warnings``, notes)?
* does any shipped file read a key the projection drops? Asked twice: by
  ``tests/ipk_model_readers.py``, which walks every shipped Python file and
  records each key taken off a model as a path from the root; and by running
  the readers that need no device on models wrapped so that every key they
  take is recorded. A reader that comes to depend on a dropped key fails here.
* does every key in the keep-list have a reader (nothing is kept on faith),
  does the same file project to the same bytes, and does the package carry the
  projection and not the source?

The device side applies no schema — ``model_loader.load_model`` checks only
that ``id`` equals the file's stem — so the keep-list is the device's
contract. The host's ``schemas/model.schema.json`` requires ``transitions``:
the projection does not satisfy it, by design, and satisfies everything else
it asks of a model.

This file starts no process and opens no socket, with one exception that is
read end to end: ``scripts/build_ipk.sh`` copies allowlisted files into a
mktemp staging directory and runs tar, gzip and ar on it. The readers the
dynamic tests run are called in-process with subprocess, socket and os.system
refused — a reader that reaches for the host fails the test instead.
"""
from __future__ import annotations

import importlib.util
import json
import re
import socket
import subprocess
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any, Iterator

import pytest
from jsonschema import Draft7Validator

from ipk_model_readers import ANY, ModelReadScan, shell_model_key_reads
from test_build_ipk import _extract_ipk

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
BUILD_SCRIPT = SCRIPTS / "build_ipk.sh"
MODELS = sorted((ROOT / "models").glob("*.json"))
SCHEMA = json.loads((ROOT / "schemas" / "model.schema.json").read_text())

sys.path.insert(0, str(ROOT / "scripts"))

import ipk_projection as ip  # noqa: E402

#: What the package must not carry, whatever a model file says: the operator's
#: tables and prose. (`notes` has one device-read home — a SIM mode's note,
#: ``conwrt/sim_modes.py`` — and survives only there.)
OPERATOR_SIDE = (
    "transitions",
    "tested_hardware",
    "bench_observations",
    "warnings",
    "notes",
    "_comment",
    "_generated",
)

#: The one module that ships for a single function and whose other functions
#: read keys the projection drops. ``transitions_table.py`` is imported by
#: ``flash/device_profile.py`` for ``backup_required`` alone; its validator
#: functions are the host's (``make validate-models``) and have no caller in
#: the package — checked per function, by imports, below.
DEAD_READER_MODULES = frozenset({"scripts/transitions_table.py"})
LIVE_IN_DEAD_MODULE = frozenset({"backup_required"})

Shape = tuple[str, ...]
_BUILD_TEXT = BUILD_SCRIPT.read_text()


# ---- the shipped set, read from the build script --------------------------------


def _allowlist() -> list[str]:
    match = re.search(r'^RUNTIME_TOP_SCRIPTS="\s*(.*?)\s*"', _BUILD_TEXT, re.S | re.M)
    assert match, "RUNTIME_TOP_SCRIPTS block not found"
    return match.group(1).split()


def _host_only_conwrt() -> set[str]:
    block = re.search(r"^rm -f (.*?)(?=\n\n)", _BUILD_TEXT, re.S | re.M)
    assert block, "the rm -f block that strips host-only conwrt modules was not found"
    return set(re.findall(r'conwrt/([\w-]+\.py)"', block.group(1)))


def _subpackages() -> list[str]:
    match = re.search(r"^for pkg in (.*?); do", _BUILD_TEXT, re.M)
    assert match, "the sub-package loop was not found"
    return match.group(1).split()


def shipped_py() -> list[Path]:
    files = [SCRIPTS / name for name in _allowlist()]
    host_only = _host_only_conwrt()
    files += [p for p in sorted((SCRIPTS / "conwrt").glob("*.py")) if p.name not in host_only]
    for pkg in _subpackages():
        files += sorted((SCRIPTS / pkg).glob("*.py"))
    return files


def _heredoc(marker: str) -> str:
    match = re.search(rf"<< '{marker}'\n(.*?)\n{marker}\n", _BUILD_TEXT, re.S)
    assert match, f"heredoc {marker} not found"
    return match.group(1) + "\n"


@pytest.fixture(scope="module")
def scan() -> ModelReadScan:
    return ModelReadScan(shipped_py(), SCRIPTS, ROOT)


# ---- shapes --------------------------------------------------------------------


def _paths(obj: Any, prefix: Shape = ()) -> Iterator[Shape]:
    """Every dict path of a document, through lists as through nothing."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield prefix + (key,)
            yield from _paths(value, prefix + (key,))
    elif isinstance(obj, list):
        for value in obj:
            yield from _paths(value, prefix)


def _get(obj: Any, path: Shape) -> Any:
    for key in path:
        obj = obj[key] if not isinstance(obj, list) else obj[0]
    return obj


def _matches(read: Shape, spec: Shape) -> bool:
    return len(read) == len(spec) and all(a == b or a == ANY or b == ANY for a, b in zip(read, spec, strict=True))


def _spec_paths_in(spec: Any, obj: Any, prefix: Shape = ()) -> Iterator[Shape]:
    """The concrete paths the keep-list selects in this document."""
    assert isinstance(spec, dict) and isinstance(obj, dict)
    for key, sub in spec.items():
        if key == ANY:
            for name, value in obj.items():
                yield prefix + (name,)
                if isinstance(value, dict):
                    yield from _spec_paths_in(sub, value, prefix + (name,))
                elif sub is not ip.LEAF:
                    yield prefix + (name,)  # not an object: kept as it is
        elif key in obj:
            yield prefix + (key,)
            if sub is ip.LEAF:
                yield from _paths(obj[key], prefix + (key,))
            elif isinstance(obj[key], dict):
                yield from _spec_paths_in(sub, obj[key], prefix + (key,))


def _spec_paths(spec: Any, prefix: Shape = ()) -> Iterator[Shape]:
    for key, sub in spec.items():
        path = prefix + (key,)
        yield path
        if sub is not ip.LEAF:
            yield from _spec_paths(sub, path)


def _assert_order_kept(source: Any, shipped: Any, where: str) -> None:
    """The shipped keys are the source's keys, in the source's order, at every level."""
    if isinstance(shipped, dict):
        assert isinstance(source, dict), where
        kept = [k for k in source if k in shipped]
        assert kept == list(shipped), f"{where}: key order changed: {list(shipped)} vs {kept}"
        for key in shipped:
            _assert_order_kept(source[key], shipped[key], f"{where}.{key}")
    elif isinstance(shipped, list):
        assert isinstance(source, list) and len(source) == len(shipped), where
        for i, (s, h) in enumerate(zip(source, shipped, strict=True)):
            _assert_order_kept(s, h, f"{where}[{i}]")


# ---- (a) + (b): what survives, what goes -----------------------------------------


@pytest.mark.parametrize("path", MODELS, ids=lambda p: p.stem)
def test_every_kept_key_survives_with_its_value_and_its_place(path: Path) -> None:
    model = json.loads(path.read_text())
    shipped = ip.project_model(model)
    selected = set(_spec_paths_in(ip.KEEP, model))
    assert set(_paths(shipped)) == selected, f"{path.name}: shipped paths differ from the keep-list's"
    for p in selected:
        value = _get(shipped, p)
        if isinstance(value, dict):
            continue  # a branch: its children are compared one by one below it
        assert _get(model, p) == value, f"{path.name}: {'.'.join(p)} changed"
    _assert_order_kept(model, shipped, path.name)
    assert json.loads(ip.dump(shipped)) == shipped
    assert ip.project_model(shipped) == shipped, f"{path.name}: the projection is not idempotent"


@pytest.mark.parametrize("path", MODELS, ids=lambda p: p.stem)
def test_the_operator_side_keys_are_dropped(path: Path) -> None:
    shipped = ip.project_model(json.loads(path.read_text()))
    for key in OPERATOR_SIDE:
        assert key not in shipped, f"{path.name}: {key} ships"
    text = ip.dump(shipped)
    for needle in ('"transitions"', '"tested_hardware"', '"bench_observations"', '"warnings"'):
        assert needle not in text, f"{path.name}: {needle} in the shipped file"
    # a SIM mode's note is the one `notes` a reader names
    notes = [p for p in _paths(shipped) if p[-1] == "notes"]
    assert all(p[:2] == ("cellular", "sim_modes") for p in notes), (path.name, notes)
    # a flash method keeps only the keys the keep-list names — and its name
    # always survives: device code takes the first method
    allowed = set(ip.KEEP["flash_methods"][ANY])
    for name, method in shipped["flash_methods"].items():
        assert set(method) <= allowed, (path.name, name, set(method) - allowed)
        assert method, (path.name, name)


def test_projection_keeps_a_fraction_of_the_source() -> None:
    # Not a size gate (that is tests/test_build_ipk.py's 600 KB): a check
    # that the projection is not silently a no-op. Measured 2026-12-27 on
    # master b2544fc4: 453,953 B over 29 models -> 63,903 B.
    raw_in = sum(p.stat().st_size for p in MODELS)
    raw_out = sum(len(ip.project_file(p.read_text()).encode()) for p in MODELS)
    assert raw_out < raw_in // 2, (raw_in, raw_out)


# ---- (c): no shipped reader depends on a dropped key ----------------------------


def _corpus_paths() -> set[Shape]:
    return {p for path in MODELS for p in _paths(json.loads(path.read_text()))}


def test_no_shipped_reader_takes_a_path_the_keep_list_drops(scan: ModelReadScan) -> None:
    corpus = _corpus_paths()
    offenders: list[str] = []
    tolerated: set[str] = set()
    for site in scan.sites:
        if site.kind != "read" or ip.allows(site.path):
            continue
        if not any(_matches(site.path, c) for c in corpus):
            continue  # no model has this path: there is nothing to drop
        func = site.func.rsplit(".", 1)[-1]
        if site.file in DEAD_READER_MODULES and not scan.callers_outside(site.file, func):
            tolerated.add(".".join(site.path))
            continue
        offenders.append(f"{site.file}:{site.line} {site.func}: {'.'.join(site.path)}  off {site.receiver}")
    assert not offenders, (
        "a shipped reader takes a key the projection drops — add it to KEEP in scripts/ipk_projection.py, "
        "naming the reader:\n  " + "\n  ".join(offenders)
    )
    # what is tolerated is on the record: the dead validator's paths, nothing else
    assert tolerated, "nothing left to tolerate: drop DEAD_READER_MODULES"
    stray = sorted(p for p in tolerated if not p.startswith(("transitions", "tested_hardware", "serial_console", "flash_methods.*.")))
    assert not stray, stray


def test_the_dead_reader_module_ships_for_one_live_function(scan: ModelReadScan) -> None:
    # the premise of the tolerance above, checked per function by imports
    for module in sorted(DEAD_READER_MODULES):
        info = next(m for m in scan.modules if m.path == module)
        live = {name for name in info.funcs if scan.callers_outside(module, name)}
        assert live == LIVE_IN_DEAD_MODULE, (module, live)


def test_every_key_in_the_keep_list_has_a_reader(scan: ModelReadScan, reader_evidence: set[Shape]) -> None:
    # kept on evidence, never on faith: a path in KEEP that nothing shipped
    # reads is a key to drop from it — or a reader the scan has missed, and
    # then it is the scan that needs fixing, not this test
    unread = [".".join(p) for p in _spec_paths(ip.KEEP) if not any(_matches(read, p) for read in reader_evidence)]
    assert not unread, "keys in KEEP with no shipped reader:\n  " + "\n  ".join(unread)


def test_the_shell_in_the_package_never_reads_a_model() -> None:
    # the two shell texts the build writes, and any shell the shipped Python
    # embeds: a JSON tool pointed at the packed models would be a reader the
    # Python scan cannot see
    texts: dict[str, str] = {"usr/bin/conwrt": _heredoc("WRAPPER"), "control/postinst": _heredoc("POSTINST")}
    texts.update({str(p.relative_to(ROOT)): p.read_text() for p in shipped_py()})
    assert shell_model_key_reads(texts) == []


def test_the_keep_list_itself_does_not_ship() -> None:
    assert "ipk_projection.py" not in _allowlist()
    assert not (SCRIPTS / "conwrt" / "ipk_projection.py").exists()


def test_the_guard_flags_a_planted_reader(tmp_path: Path) -> None:
    # positive control: a reader of a dropped key, written in the styles the
    # shipped code uses — off the root, down a literal chain, through an
    # alias, through a callee, as a membership test — is recorded and refused
    planted = tmp_path / "planted.py"
    planted.write_text(
        "from model_loader import load_model\n"
        "def a(model):\n    return model.get('transitions')\n"
        "def b(model):\n    return model['flash_methods']['sysupgrade']['notes']\n"
        "def c(model):\n    fm = model['flash_methods']['x']\n    return fm['resources_required']\n"
        "def d(model):\n    return 'warnings' in model\n"
        "def e():\n    return load_model('x')['openwrt']['below_minimum']\n"
        "def inner(method):\n    return method.get('caveats')\n"
        "def g(model):\n    return inner(model['flash_methods']['y'])\n"
        "def h(model):\n    for name, own in model.get('flash_methods', {}).items():\n"
        "        yield own['note'], own['envelope']\n"
        "def k(model):\n    return model['flash_methods']['sysupgrade']['client_ip'], model['openwrt']['default_ip']\n"
    )
    scan = ModelReadScan([planted], tmp_path, tmp_path)
    paths = {s.path for s in scan.sites if s.kind == "read"}
    dropped = {
        ("transitions",),
        ("flash_methods", "sysupgrade", "notes"),
        ("flash_methods", "x", "resources_required"),
        ("warnings",),
        ("openwrt", "below_minimum"),
        ("flash_methods", "y", "caveats"),
        ("flash_methods", ANY, "note"),
    }
    for path in dropped:
        assert path in paths, (path, sorted(map(str, paths)))
        assert not ip.allows(path), path
    kept = {
        ("flash_methods", ANY, "envelope"),
        ("flash_methods", "sysupgrade", "client_ip"),
        ("openwrt", "default_ip"),
    }
    for path in kept:
        assert path in paths and ip.allows(path), path


# ---- (c), dynamically: the readers run on recording models -----------------------

_LOADER_FUNCS = ("load_model", "list_models", "resolve_model_any", "find_model_by_target",
                 "find_model_by_mac_oui", "find_model_by_board_name", "get_flash_method")


class _Recording(dict[str, Any]):
    """A model dict that notes every key taken off it, as a path from the root."""

    def __init__(self, data: dict[str, Any], path: Shape, log: set[Shape]) -> None:
        super().__init__({k: _wrap(v, path + (k,), log) for k, v in data.items()})
        self._path = path
        self._log = log

    def __getitem__(self, key: str) -> Any:
        self._log.add(self._path + (key,))
        return super().__getitem__(key)

    def get(self, key: str, default: Any = None) -> Any:
        self._log.add(self._path + (key,))
        return super().get(key, default)

    def __contains__(self, key: object) -> bool:
        self._log.add(self._path + (str(key),))
        return super().__contains__(key)

    def _walk(self) -> None:
        self._log.add(self._path + (ANY,))

    def keys(self) -> Any:
        self._walk()
        return super().keys()

    def values(self) -> Any:
        self._walk()
        return super().values()

    def items(self) -> Any:
        self._walk()
        return super().items()

    def __iter__(self) -> Any:
        self._walk()
        return super().__iter__()


def _wrap(value: Any, path: Shape, log: set[Shape]) -> Any:
    if isinstance(value, dict):
        return _Recording(value, path, log)
    if isinstance(value, list):
        return [_wrap(v, path, log) for v in value]
    return value


def _refuse_host(monkeypatch: pytest.MonkeyPatch) -> None:
    def refused(*_: Any, **__: Any) -> None:
        raise RuntimeError("refused: this test starts no process and opens no socket")

    for name in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, name, refused)
    monkeypatch.setattr("os.system", refused)
    monkeypatch.setattr("os.popen", refused)
    monkeypatch.setattr(socket, "socket", refused)
    monkeypatch.setattr(socket, "create_connection", refused)
    monkeypatch.setattr(socket, "getaddrinfo", refused)


def _readers() -> dict[str, ModuleType]:
    """The readers that need no device, imported after model_loader so they
    bind its functions; flash/device_profile by path — the flash package's
    __init__ pulls in pcap and upload code this test has no use for."""
    import lldp  # noqa: PLC0415
    import model_loader  # noqa: PLC0415
    import model_match  # noqa: PLC0415
    import router_classify  # noqa: PLC0415
    import sticker_creds  # noqa: PLC0415
    import transitions_table  # noqa: PLC0415

    spec = importlib.util.spec_from_file_location("device_profile", SCRIPTS / "flash" / "device_profile.py")
    assert spec and spec.loader
    device_profile = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(device_profile)
    return {
        "lldp": lldp,
        "model_loader": model_loader,
        "model_match": model_match,
        "router_classify": router_classify,
        "sticker_creds": sticker_creds,
        "transitions_table": transitions_table,
        "device_profile": device_profile,
    }


def _exercise(readers: dict[str, ModuleType]) -> dict[str, Any]:
    """Run every device-side reader that needs no device, over every model,
    and return what they answered (JSON, so the answer is comparable)."""
    loader = readers["model_loader"]
    match = readers["model_match"]
    tt = readers["transitions_table"]
    profile = readers["device_profile"]
    classify = readers["router_classify"]
    creds = readers["sticker_creds"]
    lldp = readers["lldp"]

    models = loader.list_models()
    ids = [m["id"] for m in models]
    methods = {m["id"]: list(m.get("flash_methods", {})) for m in models}
    # answers only: never the model itself, which differs by design
    out: dict[str, Any] = {"ids": ids, "loaded": [(m["id"], m["vendor"], sorted(m.get("flash_methods", {}))) for m in models]}
    out["load_model_ids"] = [loader.load_model(i)["id"] for i in ids]
    out["asu"] = [loader.openwrt_asu_profile(m) for m in models]
    out["resolve"] = [(loader.resolve_model_any(n) or {}).get("id") for n in ids + out["asu"]]
    targets = sorted({m["openwrt"]["target"] for m in models})
    out["by_target"] = [(loader.find_model_by_target(t) or {}).get("id") for t in targets]
    ouis = sorted({o for m in models for o in m.get("mac_oui", [])})
    out["by_oui"] = [[x["id"] for x in loader.find_model_by_mac_oui(o)] for o in ouis]
    devices = sorted({m["openwrt"]["device"] for m in models})
    out["by_board"] = [(loader.find_model_by_board_name(d) or {}).get("id") for d in devices]
    out["flash_method"] = [
        (i, m, (loader.get_flash_method(i, m) or {}).get("description")) for i in ids for m in methods[i]
    ]
    out["backup_required"] = [tt.backup_required(m, name) for i, m in zip(ids, models, strict=True) for name in methods[i]]
    profiles: dict[str, Any] = {}
    for i in ids:
        for hint in methods[i] + [""]:
            try:
                profiles[f"{i}|{hint}"] = vars(profile.build_profile_from_model(i, "", hint))
            except (ValueError, KeyError) as exc:  # a method the builder cannot run: its answer too
                profiles[f"{i}|{hint}"] = f"{type(exc).__name__}: {exc}"
    out["profiles"] = profiles
    out["http_uip"] = [m["id"] for m in match.match_model_by_http("HTTP/1.1 200 OK\r\nServer: uIP\r\n", "<title>x</title>")]
    out["http_zyxel"] = [m["id"] for m in match.match_model_by_http("dispatcher.cgi", "")]
    info = lldp.LLDPInfo(system_description="Linux - OpenWrt, MediaTek MT7621", chassis_name="OpenWrt")
    out["lldp"] = [m["id"] for m in match.match_model_by_lldp(info)]
    out["board"] = (match.match_model_by_board('{"model": {"id": "zyxel,nr7101"}}') or {}).get("id")

    def readiness(**state: Any) -> dict[str, Any]:
        base: dict[str, Any] = {
            "model_id": "", "firmware_state": "stock", "stock_firmware_version": "V2.00(AAHI.2)",
            "web_ui_type": "", "ssh_available": False,
        }
        return classify.assess_readiness(SimpleNamespace(**{**base, **state}))

    out["readiness"] = {i: readiness(model_id=i) for i in ids}
    out["readiness_zyxel"] = {i: readiness(model_id=i, web_ui_type="zyxel_stock") for i in ids}
    out["readiness_ssh"] = {i: readiness(model_id=i, ssh_available=True) for i in ids}
    out["macs"] = {i: creds.extract_mac_addresses({"lan_mac": "aa:bb:cc:dd:ee:ff"}, m) for i, m in zip(ids, models, strict=True)}
    return json.loads(json.dumps(out))


def _patch_loader(monkeypatch: pytest.MonkeyPatch, readers: dict[str, ModuleType], wrap: Any) -> None:
    """Make model_loader's functions hand out ``wrap(model)`` instead of the
    model, and rebind them in the readers that imported them by name."""
    loader = readers["model_loader"]
    original = {name: getattr(loader, name) for name in _LOADER_FUNCS}

    def wrapped(name: str) -> Any:
        def call(*args: Any) -> Any:
            result = original[name](*args)
            return None if result is None else wrap(result)

        return call

    monkeypatch.setattr(loader, "load_model", wrapped("load_model"))
    monkeypatch.setattr(loader, "list_models", lambda: [wrap(m) for m in original["list_models"]()])
    monkeypatch.setattr(loader, "find_model_by_mac_oui", lambda *a: [wrap(m) for m in original["find_model_by_mac_oui"](*a)])
    for name in ("get_flash_method", "resolve_model_any", "find_model_by_target", "find_model_by_board_name"):
        monkeypatch.setattr(loader, name, wrapped(name))
    bound = {
        "model_match": ("list_models", "find_model_by_mac_oui"),
        "router_classify": ("load_model",),
        "sticker_creds": ("load_model",),
        "device_profile": ("load_model",),
    }
    for mod_name, names in bound.items():
        for name in names:
            monkeypatch.setattr(readers[mod_name], name, getattr(loader, name))


def _recorded_run(monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, Any], set[Shape]]:
    log: set[Shape] = set()
    _patch_loader(monkeypatch, _readers(), lambda model: _wrap(model, (), log))
    return _exercise(_readers()), log


@pytest.fixture(scope="module")
def reader_evidence(scan: ModelReadScan) -> set[Shape]:
    """Every path a shipped reader takes: the static scan's, plus what the
    readers record when they run."""
    with pytest.MonkeyPatch.context() as mp:
        _refuse_host(mp)
        _, log = _recorded_run(mp)
    static = {s.path for s in scan.sites if s.kind == "read"}
    return static | {p for p in log if p[-1] != ANY}


def test_the_readers_take_only_what_the_keep_list_allows(monkeypatch: pytest.MonkeyPatch) -> None:
    _refuse_host(monkeypatch)
    _, log = _recorded_run(monkeypatch)
    taken = {p for p in log if p[-1] != ANY}
    assert len(taken) > 60, f"the recording saw too little to mean anything ({len(taken)} paths)"
    dropped = sorted(".".join(p) for p in taken if not ip.allows(p))
    assert not dropped, "a reader took a path the projection drops:\n  " + "\n  ".join(dropped)


def test_the_readers_give_the_same_answer_from_the_projection(monkeypatch: pytest.MonkeyPatch) -> None:
    _refuse_host(monkeypatch)
    readers = _readers()
    _patch_loader(monkeypatch, readers, lambda model: model)
    from_source = _exercise(readers)
    _patch_loader(monkeypatch, readers, ip.project_model)
    from_projection = _exercise(readers)
    assert from_projection == from_source
    assert len(from_projection["profiles"]) == 97, "one profile per method and one default, per model"


# ---- (d): the schema the device side applies -------------------------------------


@pytest.mark.parametrize("path", MODELS, ids=lambda p: p.stem)
def test_the_projection_satisfies_the_schema_minus_the_operator_table(path: Path) -> None:
    # the device applies no schema: load_model checks the id and nothing
    # else. The host's schema is the stricter statement of a model, and the
    # projection meets all of it but the one operator-side requirement
    shipped = ip.project_model(json.loads(path.read_text()))
    assert shipped["id"] == path.stem, "load_model refuses a file whose id is not its stem"
    missing = [key for key in SCHEMA["required"] if key not in shipped]
    assert missing == ["transitions"], (path.name, missing)
    device_schema = {**SCHEMA, "required": [key for key in SCHEMA["required"] if key != "transitions"]}
    errors = [e.message for e in Draft7Validator(device_schema).iter_errors(shipped)]
    assert not errors, (path.name, errors)


# ---- (e): determinism ------------------------------------------------------------


@pytest.mark.parametrize("path", MODELS, ids=lambda p: p.stem)
def test_the_same_file_projects_to_the_same_bytes(path: Path) -> None:
    text = path.read_text()
    first = ip.project_file(text)
    assert ip.project_file(text) == first
    assert ip.dump(ip.project_model(json.loads(text))) == first
    assert first.endswith("\n") and "\t" not in first
    # pure: the argument is not changed
    model = json.loads(text)
    before = json.dumps(model)
    shipped = ip.project_model(model)
    assert json.dumps(model) == before
    assert json.loads(json.dumps(shipped)) == shipped


def test_projection_is_a_function_of_the_document_not_of_its_key_order() -> None:
    # the VALUES never depend on the source's key order; the ORDER of the
    # shipped keys follows the source's, because that order is behaviour
    # (device code takes the first flash method)
    for path in MODELS:
        model = json.loads(path.read_text())
        reversed_model = json.loads(path.read_text(), object_pairs_hook=lambda pairs: dict(reversed(pairs)))
        assert ip.project_model(model) == ip.project_model(reversed_model), path.name
        assert ip.dump(ip.project_model(model)) != ip.dump(ip.project_model(reversed_model)), path.name


# ---- the package ------------------------------------------------------------------


def test_the_package_carries_the_projection_and_not_the_source(tmp_path: Path) -> None:
    # scripts/build_ipk.sh, read end to end: cp/cat/chmod into a mktemp
    # staging directory, tar | gzip, ar. The one process this test starts.
    out = tmp_path / "dist"
    result = subprocess.run(["sh", str(BUILD_SCRIPT), "--output", str(out)], capture_output=True, text=True, check=True)
    built = next(line for line in result.stdout.splitlines() if line.startswith("==> Built:"))
    ipk = Path(built.split("==> Built:")[1].strip())
    extract = tmp_path / "x"
    _extract_ipk(str(ipk), str(extract))
    packed = extract / "data" / "etc" / "conwrt" / "models"
    assert sorted(p.name for p in packed.glob("*.json")) == [p.name for p in MODELS]
    for src in MODELS:
        assert (packed / src.name).read_text() == ip.project_file(src.read_text()), src.name
        assert (packed / src.name).read_text() != src.read_text(), f"{src.name}: the source shipped verbatim"
