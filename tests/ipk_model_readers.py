"""Which model keys does the code that ships in the ipk read?

The on-device package carries a PROJECTION of each ``models/<id>.json``
(``scripts/ipk_projection.py``): the keys a shipped reader names survive,
every other key is dropped. This module is the guard's eyes. It walks every
shipped Python file and records, per file and function, each key a reader
takes off a model — as a PATH from the model root::

    model["openwrt"]["default_ip"]            ("openwrt", "default_ip")
    fm.get("envelope")   # fm = methods[name] ("flash_methods", "*", "envelope")
    for name, fm in methods.items()           ("flash_methods", "*")   — a walk

``*`` stands for a key the code does not spell out (a flash method's name).
A walk names no key: it consumes whatever keys the object carries, so it
cannot depend on a dropped one; the reads off the walked values are recorded
in their own right.

How a value is known to be model-derived (the taint): it is what a
``model_loader`` function returns (the only way shipped code obtains a
model — nothing else opens a model file), a parameter named ``model`` or
an attribute ``.model``, an alias, subscript, ``.get()``, loop element or
``.items()`` value of one, or the return value of a function that returns
one of those. Call arguments carry the taint into the callee by parameter
name (same module, or a module the file imports from).

The scan is deliberately simple. It is a name-level reading of the source,
not a proof: a key reached through a computed string becomes ``*``, for a
human to read. It errs toward recording MORE (a parameter called ``model``
is assumed to be a whole model), never toward missing a literal key written
on a model-rooted value.

Shell readers: the package holds two shell texts — the ``/usr/bin/conwrt``
wrapper (``exec python3 -m conwrt "$@"``) and ``postinst`` (two ``chmod``s).
Neither reads a model. The ``jsonfilter``/``jq`` calls inside shipped Python
address OpenWrt's own ``/etc/board.json``, ubus and speedtest output — never
``/etc/conwrt/models``; ``shell_model_key_reads`` pins that.
"""
from __future__ import annotations

import ast
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

Shape = tuple[str, ...]  # a path from the model root; "*" = a key not spelled out
ROOT: Shape = ()
ANY = "*"

# What model_loader returns, by function name.
_LOADER_RETURNS: dict[str, Shape] = {
    "load_model": ROOT,
    "resolve_model_any": ROOT,
    "find_model_by_target": ROOT,
    "find_model_by_board_name": ROOT,
    "list_models": ROOT,  # an iterable of
    "find_model_by_mac_oui": ROOT,  # an iterable of
    "get_flash_method": ("flash_methods", ANY),
}
# A parameter, attribute or local with one of these names is a model / a list
# of models. The local matters for the two readers that open a model file
# themselves instead of going through model_loader (conwrt/sim_modes.py
# load_model(path); flash/device_detect.py match_models, which json.loads
# every *.json of a directory): their model never passes a loader call.
_MODEL_PARAM_NAMES = frozenset({"model"})
_MODEL_LOCAL_NAMES = frozenset({"model", "model_def"})
_MODELS_PARAM_NAMES = frozenset({"models", "all_models", "model_list"})
_MODEL_ATTR_NAMES = frozenset({"model", "_model"})

DYNAMIC = "<dynamic>"
FUNC = ast.FunctionDef | ast.AsyncFunctionDef

Read = tuple[Shape, str]  # (path, kind) — kind is "read" or "walk"


@dataclass(frozen=True, order=True)
class Site:
    """One key read: where, which path, off what."""

    file: str  # path relative to the repo root
    line: int
    func: str
    path: Shape
    kind: str  # "read" | "walk"
    receiver: str  # the source text of the value read

    @property
    def key(self) -> str:
        return self.path[-1]

    @property
    def level(self) -> str:
        """``top`` off a model root, ``nested`` off a descendant."""
        return "top" if len(self.path) == 1 else "nested"


@dataclass
class Taint:
    """What a value is: zero or more path shapes of model objects it may
    hold, and the shapes of the elements if it is an iterable of them."""

    singles: set[Shape] = field(default_factory=set)
    elements: set[Shape] = field(default_factory=set)

    def __or__(self, other: Taint) -> Taint:
        return Taint(self.singles | other.singles, self.elements | other.elements)

    def update(self, other: Taint) -> bool:
        before = (len(self.singles), len(self.elements))
        self.singles |= other.singles
        self.elements |= other.elements
        return before != (len(self.singles), len(self.elements))

    def __bool__(self) -> bool:
        return bool(self.singles or self.elements)

    def child(self, key: str) -> Taint:
        k = (ANY if key == DYNAMIC else key,)
        return Taint({p + k for p in self.singles})

    def as_iterable(self) -> Taint:
        """The value as a loop/``in`` operand: its elements, if it is an
        iterable of model objects; its own self otherwise."""
        return Taint(self.elements) if self.elements else Taint(self.singles)


EMPTY = Taint()
ROOTS = Taint(elements={ROOT})


@dataclass
class FuncInfo:
    module: str
    node: FUNC
    qualname: str
    params: list[str]
    param_taint: dict[str, Taint] = field(default_factory=dict)
    returns: Taint = field(default_factory=Taint)

    @property
    def is_method(self) -> bool:
        return bool(self.params) and self.params[0] in ("self", "cls")


@dataclass
class ModuleInfo:
    path: str
    tree: ast.Module
    canonical: str  # flash.device_profile
    funcs: dict[str, FuncInfo] = field(default_factory=dict)  # by bare name
    # bare name in this file -> dotted path it was imported from:
    # `from X import Y` -> X.Y, `import X as Y`/`from pkg import mod` -> X
    imports: dict[str, str] = field(default_factory=dict)
    # every name the file references or imports, as a value: liveness of functions
    references: set[str] = field(default_factory=set)
    globals_taint: dict[str, Taint] = field(default_factory=dict)
    globals_const: dict[str, set[str]] = field(default_factory=dict)


def _func_params(node: FUNC) -> list[str]:
    a = node.args
    return [p.arg for p in a.posonlyargs + a.args] + [p.arg for p in a.kwonlyargs]


def _canonical(path: Path, scripts_root: Path) -> str:
    """``scripts/flash/device_profile.py`` -> ``flash.device_profile``;
    ``scripts/flash/__init__.py`` -> ``flash``; ``scripts/model_loader.py``
    -> ``model_loader``."""
    parts = list(path.relative_to(scripts_root).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _aliases(canonical: str) -> list[str]:
    """The other dotted names a module answers to inside the package
    (``conwrt.cmd_info`` is imported as ``cmd_info`` too: scripts/ and
    scripts/conwrt are both on sys.path)."""
    parts = canonical.split(".")
    return [".".join(parts[i:]) for i in range(1, len(parts))]


def _collect_imports(module: ModuleInfo) -> None:
    own_package = module.canonical.rsplit(".", 1)[0] if "." in module.canonical else ""
    for node in ast.walk(module.tree):
        if isinstance(node, ast.Name):
            module.references.add(node.id)
        elif isinstance(node, ast.Attribute):
            module.references.add(node.attr)
        elif isinstance(node, ast.ImportFrom):
            src = node.module or ""
            if node.level:  # relative to the importing module's package
                anchor = own_package.split(".") if own_package else []
                base = ".".join(anchor[: max(len(anchor) - node.level + 1, 0)])
                src = f"{base}.{src}" if src else base
            for alias in node.names:
                if alias.name == "*":
                    continue
                module.references.add(alias.name)
                module.imports[alias.asname or alias.name] = f"{src}.{alias.name}" if src else alias.name
        elif isinstance(node, ast.Import):
            for alias in node.names:
                module.imports[alias.asname or alias.name.split(".")[0]] = alias.name


def _collect_funcs(module: ModuleInfo, parents: dict[int, ast.AST]) -> None:
    """Functions of the module body and of class bodies. A def nested in a
    function is analysed inside that function."""
    for node in ast.walk(module.tree):
        if not isinstance(node, FUNC):
            continue
        parent = parents.get(id(node))
        if isinstance(parent, FUNC):
            continue
        qual = f"{parent.name}.{node.name}" if isinstance(parent, ast.ClassDef) else node.name
        module.funcs.setdefault(node.name, FuncInfo(module.path, node, qual, _func_params(node)))


class _Analyzer(ast.NodeVisitor):
    """The reads of one function body (or of a module body), given what its
    callers pass in."""

    def __init__(self, scan: ModelReadScan, fn: FuncInfo | None, module: ModuleInfo) -> None:
        self.scan = scan
        self.fn = fn
        self.module = module
        self.taint: dict[str, Taint] = {}
        self.consts: dict[str, set[str]] = {}
        self.reads: list[Site] = []
        self.returns = Taint()
        self.calls: list[tuple[FuncInfo, dict[str, Taint]]] = []

    # -- entry ---------------------------------------------------------------
    def run(self) -> None:
        node: ast.stmt | ast.Module = self.fn.node if self.fn else self.module.tree
        if self.fn:
            for name, tv in self.fn.param_taint.items():
                self.taint[name] = Taint(set(tv.singles), set(tv.elements))
            for p in self.fn.params:
                if p in _MODEL_PARAM_NAMES:
                    self.taint[p] = Taint({ROOT})
                elif p in _MODELS_PARAM_NAMES:
                    self.taint[p] = ROOTS
        body = node.body
        for _ in range(6):  # flow-insensitive fixpoint (loops, use before assign)
            before = (len(self.reads), len(self.returns.singles), len(self.returns.elements), self._taint_size())
            for stmt in body:
                self.visit(stmt)
            if (len(self.reads), len(self.returns.singles), len(self.returns.elements), self._taint_size()) == before:
                break
        if self.fn is None:
            for k, v in self.taint.items():
                self.module.globals_taint.setdefault(k, Taint()).update(v)
            for k, v in self.consts.items():
                self.module.globals_const.setdefault(k, set()).update(v)

    def _taint_size(self) -> int:
        return sum(len(v.singles) + len(v.elements) for v in self.taint.values())

    # never descend into a nested def of the module body: each function is
    # its own analysis; a def nested in a function is walked with it
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        if self.fn is None:
            return
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        if self.fn is None:
            return
        self.generic_visit(node)

    # -- helpers -------------------------------------------------------------
    def _local(self, name: str) -> Taint:
        if name in self.taint:
            return self.taint[name]
        return self.module.globals_taint.get(name, EMPTY)

    def _const(self, name: str) -> set[str]:
        if name in self.consts:
            return self.consts[name]
        return self.module.globals_const.get(name, set())

    def _bind(self, target: ast.expr, tv: Taint) -> None:
        if isinstance(target, ast.Name):
            if not tv and target.id in _MODEL_LOCAL_NAMES:
                tv = Taint({ROOT})  # by convention: whatever it was loaded from
            self.taint.setdefault(target.id, Taint()).update(tv)
        elif isinstance(target, (ast.Tuple, ast.List)):
            elem = tv.as_iterable()
            for elt in target.elts:
                self._bind(elt, elem)
        elif isinstance(target, ast.Starred):
            self._bind(target.value, Taint(elements=tv.as_iterable().singles))

    def _bind_const(self, target: ast.expr, values: set[str]) -> None:
        if isinstance(target, ast.Name):
            self.consts.setdefault(target.id, set()).update(values)

    def _string_elts(self, e: ast.expr) -> set[str] | None:
        if isinstance(e, (ast.Tuple, ast.List, ast.Set)) and all(
            isinstance(x, ast.Constant) and isinstance(x.value, str) for x in e.elts
        ):
            return {x.value for x in e.elts if isinstance(x, ast.Constant)}  # type: ignore[union-attr]
        return None

    def _resolve(self, call: ast.Call) -> FuncInfo | None:
        """The function a call names, if it is defined in a shipped file."""
        f = call.func
        if isinstance(f, ast.Attribute):
            name = f.attr
            owner = getattr(f.value, "id", None)
            imported = self.module.imports.get(owner) if isinstance(owner, str) else None
            if imported is None:
                # self.helper(...), Class.helper(...): a function of this module
                return self.module.funcs.get(name)
            target = self.scan.by_dotted.get(imported)
            return target.funcs.get(name) if target else None
        if isinstance(f, ast.Name):
            imported = self.module.imports.get(f.id)
            if imported is not None:
                if imported in self.scan.by_dotted:  # the function itself (from X import f)
                    return self.scan.by_dotted[imported].funcs.get(f.id)
                head, _, tail = imported.rpartition(".")  # a module (from pkg import mod)
                target = self.scan.by_dotted.get(head)
                return target.funcs.get(tail) if target else None
            if f.id in self.module.funcs:
                return self.module.funcs[f.id]
            cands = self.scan.by_func_name.get(f.id, [])
            return cands[0] if len(cands) == 1 and not cands[0].is_method else None
        return None

    # -- taint of an expression ---------------------------------------------
    def T(self, e: ast.expr | None) -> Taint:  # noqa: N802 (a one-letter name reads best here)
        if e is None:
            return EMPTY
        if isinstance(e, ast.Name):
            return self._local(e.id)
        if isinstance(e, ast.Attribute):
            return Taint({ROOT}) if e.attr in _MODEL_ATTR_NAMES else EMPTY
        if isinstance(e, ast.Subscript):
            return self._child(self.T(e.value), self._key_name(e.slice))
        if isinstance(e, ast.Call):
            return self._call_taint(e)
        if isinstance(e, ast.BoolOp):
            out = Taint()
            for v in e.values:
                out.update(self.T(v))
            return out
        if isinstance(e, ast.IfExp):
            return self.T(e.body) | self.T(e.orelse)
        if isinstance(e, ast.NamedExpr):
            return self.T(e.value)
        if isinstance(e, (ast.List, ast.Tuple, ast.Set)):
            out = Taint()
            for v in e.elts:
                out.update(self.T(v))
            return Taint(elements=out.as_iterable().singles)
        if isinstance(e, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            self._generators(e.generators)
            return Taint(elements=self.T(e.elt).as_iterable().singles)
        if isinstance(e, ast.DictComp):
            self._generators(e.generators)
            return self.T(e.value)
        if isinstance(e, ast.Dict):
            out = Taint()
            for v in e.values:
                if v is not None:
                    out.update(self.T(v))
            return Taint(out.singles)  # a literal built from model pieces keeps their shape
        if isinstance(e, ast.Await):
            return self.T(e.value)
        return EMPTY

    def _generators(self, generators: list[ast.comprehension]) -> None:
        for gen in generators:
            self._bind(gen.target, self.T(gen.iter).as_iterable())

    def _key_name(self, key: ast.expr) -> str:
        """The key a subscript / get() argument spells out, or DYNAMIC."""
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            return key.value
        if isinstance(key, ast.Name):
            vals = self._const(key.id)
            if len(vals) == 1:
                return next(iter(vals))
            return DYNAMIC
        return DYNAMIC

    def _child(self, tv: Taint, key: str) -> Taint:
        if not tv.singles and tv.elements:  # an iterable, indexed: models[i]
            return Taint(set(tv.elements))
        return tv.child(key)

    def _call_taint(self, call: ast.Call) -> Taint:
        f = call.func
        if isinstance(f, ast.Name) and f.id in _LOADER_RETURNS:
            shape = _LOADER_RETURNS[f.id]
            return ROOTS if f.id in ("list_models", "find_model_by_mac_oui") else Taint({shape})
        if isinstance(f, ast.Attribute):
            tv = self.T(f.value)
            if f.attr in ("get", "pop", "setdefault", "__getitem__"):
                return self._child(tv, self._key_name(call.args[0]) if call.args else DYNAMIC)
            if f.attr in ("items", "values"):
                return Taint(elements=tv.child(ANY).singles)  # the children of each shape
            if f.attr in ("copy", "deepcopy"):
                return tv
        if isinstance(f, ast.Name) and f.id in ("dict", "deepcopy", "copy", "sorted", "list", "reversed"):
            out = Taint()
            for a in call.args:
                out.update(self.T(a))
            if f.id in ("dict", "deepcopy", "copy"):
                return out
            return Taint(elements=out.as_iterable().singles)
        callee = self._resolve(call)
        if callee is None:
            return EMPTY
        params = callee.params[1:] if callee.is_method and isinstance(f, ast.Attribute) else callee.params
        for i, arg in enumerate(call.args):
            tv = self.T(arg) if not isinstance(arg, ast.Starred) else EMPTY
            if tv and i < len(params):
                self.calls.append((callee, {params[i]: tv}))
        for kw in call.keywords:
            tv = self.T(kw.value) if kw.arg else EMPTY
            if tv:
                self.calls.append((callee, {kw.arg: tv}))
        return callee.returns

    # -- sinks ---------------------------------------------------------------
    def _keys_of(self, key: ast.expr) -> list[str]:
        """The key names a subscript / get() argument may spell out."""
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            return [key.value]
        if isinstance(key, ast.Name):
            vals = self._const(key.id)
            return sorted(vals) if vals else [DYNAMIC]
        if isinstance(key, ast.IfExp):
            return sorted(set(self._keys_of(key.body)) | set(self._keys_of(key.orelse)))
        return [DYNAMIC]

    def _record(self, receiver: ast.expr, keys: Iterable[str], kind: str, node: ast.AST) -> None:
        # a key is read off ONE model object; indexing or iterating a
        # container of models (a list, a dict keyed by OUI) names no key
        tv = self.T(receiver)
        if not tv.singles:
            return
        where = Site(
            self.module.path,
            getattr(node, "lineno", 0),
            self.fn.qualname if self.fn else "<module>",
            (),
            kind,
            ast.unparse(receiver),
        )
        for key in keys:
            named = ANY if key == DYNAMIC else key  # a computed key: whatever the object carries
            for p in sorted(tv.singles):
                self.reads.append(Site(where.file, where.line, where.func, p + (named,), kind, where.receiver))

    # -- statements ----------------------------------------------------------
    def visit_Assign(self, s: ast.Assign) -> None:
        value = s.value
        strings = self._string_elts(value) if not isinstance(value, ast.Constant) else None
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            for t in s.targets:
                self._bind_const(t, {value.value})
        elif strings:
            for t in s.targets:
                self._bind_const(t, strings)
        tv = self.T(value)
        for t in s.targets:
            self._bind(t, tv)
        self.generic_visit(s)

    def visit_AnnAssign(self, s: ast.AnnAssign) -> None:
        if s.value is not None:
            if isinstance(s.value, ast.Constant) and isinstance(s.value.value, str):
                self._bind_const(s.target, {s.value.value})
            self._bind(s.target, self.T(s.value))
        self.generic_visit(s)

    def visit_AugAssign(self, s: ast.AugAssign) -> None:
        self._bind(s.target, self.T(s.value))
        self.generic_visit(s)

    def visit_For(self, s: ast.For) -> None:
        iterated = self.T(s.iter)
        items_call = isinstance(s.iter, ast.Call) and isinstance(s.iter.func, ast.Attribute) and s.iter.func.attr == "items"
        if items_call and isinstance(s.target, ast.Tuple) and len(s.target.elts) >= 2:
            assert isinstance(s.iter, ast.Call) and isinstance(s.iter.func, ast.Attribute)
            # for key, value in x.items(): the key is a string, the value the child
            self._bind(ast.List(elts=list(s.target.elts[1:]), ctx=ast.Load()), iterated.as_iterable())
            self._record(s.iter.func.value, (ANY,), "walk", s)
        else:
            self._bind(s.target, iterated.as_iterable())
            self._record(s.iter, (ANY,), "walk", s)
            strings = self._string_elts(s.iter)
            if strings:
                self._bind_const(s.target, strings)
        self.generic_visit(s)

    def visit_AsyncFor(self, s: ast.AsyncFor) -> None:
        self._bind(s.target, self.T(s.iter).as_iterable())
        self._record(s.iter, (ANY,), "walk", s)
        self.generic_visit(s)

    def visit_With(self, s: ast.With) -> None:
        for item in s.items:
            if item.optional_vars is not None:
                self._bind(item.optional_vars, self.T(item.context_expr))
        self.generic_visit(s)

    def visit_Return(self, s: ast.Return) -> None:
        self.returns.update(self.T(s.value))
        self.generic_visit(s)

    def visit_Subscript(self, s: ast.Subscript) -> None:
        self._record(s.value, self._keys_of(s.slice), "read", s)
        self.generic_visit(s)

    def visit_Call(self, s: ast.Call) -> None:
        f = s.func
        if isinstance(f, ast.Attribute):
            if f.attr in ("get", "pop", "setdefault") and s.args:
                self._record(f.value, self._keys_of(s.args[0]), "read", s)
            elif f.attr in ("keys", "items", "values"):
                self._record(f.value, (ANY,), "walk", s)
        self.generic_visit(s)

    def visit_Compare(self, s: ast.Compare) -> None:
        left = s.left
        for op, right in zip(s.ops, s.comparators, strict=True):
            if isinstance(op, (ast.In, ast.NotIn)) and isinstance(left, ast.Constant) and isinstance(left.value, str):
                self._record(right, (left.value,), "read", s)
            left = right
        self.generic_visit(s)


class ModelReadScan:
    """Every model key read by every shipped Python file."""

    def __init__(self, shipped_py: list[Path], scripts_root: Path, repo_root: Path) -> None:
        self.modules: list[ModuleInfo] = []
        self.by_func_name: dict[str, list[FuncInfo]] = defaultdict(list)
        self.by_dotted: dict[str, ModuleInfo] = {}
        self.sites: list[Site] = []
        for path in sorted(shipped_py):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            parents = {id(child): parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
            mod = ModuleInfo(str(path.relative_to(repo_root)), tree, _canonical(path, scripts_root))
            _collect_imports(mod)
            _collect_funcs(mod, parents)
            self.modules.append(mod)
            for name, fn in mod.funcs.items():
                self.by_func_name[name].append(fn)
        # a module's own dotted name first; an alias (a bare name) only where
        # no real module owns it (`flash` the package beats conwrt/flash.py)
        for mod in self.modules:
            self.by_dotted.setdefault(mod.canonical, mod)
        for mod in self.modules:
            for alias in _aliases(mod.canonical):
                self.by_dotted.setdefault(alias, mod)
        self._fixpoint()

    def _fixpoint(self) -> None:
        for _ in range(8):
            changed = False
            new_taint: dict[int, dict[str, Taint]] = defaultdict(dict)
            sites: list[Site] = []
            for mod in self.modules:
                mod.globals_taint.clear()
                mod.globals_const.clear()
                _Analyzer(self, None, mod).run()
                for fn in mod.funcs.values():
                    an = _Analyzer(self, fn, mod)
                    an.run()
                    sites.extend(an.reads)
                    grew = not (
                        an.returns.singles <= fn.returns.singles and an.returns.elements <= fn.returns.elements
                    )
                    if grew:
                        fn.returns.singles |= an.returns.singles
                        fn.returns.elements |= an.returns.elements
                        changed = True
                    for callee, passed in an.calls:
                        bucket = new_taint[id(callee)]
                        for p, tv in passed.items():
                            bucket.setdefault(p, Taint()).update(tv)
            for mod in self.modules:
                for fn in mod.funcs.values():
                    for p, tv in new_taint.get(id(fn), {}).items():
                        if fn.param_taint.setdefault(p, Taint()).update(tv):
                            changed = True
            self.sites = sites
            if not changed:
                break
        self.sites = sorted(set(self.sites))

    # -- queries -------------------------------------------------------------
    def paths(self) -> set[Shape]:
        """Every path read (walks excluded)."""
        return {s.path for s in self.sites if s.kind == "read"}

    def top_level_keys(self) -> set[str]:
        return {p[0] for p in self.paths()}

    def readers_of(self, path: Shape) -> list[Site]:
        return [s for s in self.sites if s.path == path and s.kind == "read"]

    def files_reading(self, path: Shape) -> set[str]:
        return {s.file for s in self.readers_of(path)}

    def dynamic_sites(self) -> list[Site]:
        return [s for s in self.sites if ANY in s.path and s.kind == "read"]

    def walk_sites(self) -> list[Site]:
        return [s for s in self.sites if s.kind == "walk"]

    def callers_outside(self, module_path: str, name: str) -> list[str]:
        """Shipped files other than ``module_path`` that may call the function
        ``name`` of it: a ``from X import name`` of it, or a name reached
        through a module it imported (``tt.name(...)``). A bare name that
        merely looks alike (a local variable called ``census``) is not a
        caller."""
        target = next((m for m in self.modules if m.path == module_path), None)
        if target is None:
            return []
        names = {target.canonical, *_aliases(target.canonical)}
        out = []
        for m in self.modules:
            if m.path == module_path:
                continue
            if any(v.rpartition(".")[2] == name and v.rpartition(".")[0] in names for v in m.imports.values()):
                out.append(m.path)
            elif any(v in names for v in m.imports.values()) and name in m.references:
                out.append(m.path)
        return out


_SHELL_MODEL_READ = re.compile(r"conwrt/models")
_SHELL_JSON_TOOL = re.compile(r"\bjsonfilter\b|\bjq\b")


def shell_model_key_reads(shell_texts: dict[str, str]) -> list[str]:
    """Lines of the shell texts shipped in the package that both name the
    packed models directory and run a JSON tool over it. Expected: none."""
    hits = []
    for name, text in shell_texts.items():
        for n, line in enumerate(text.splitlines(), 1):
            if _SHELL_MODEL_READ.search(line) and _SHELL_JSON_TOOL.search(line):
                hits.append(f"{name}:{n}: {line.strip()}")
    return hits
