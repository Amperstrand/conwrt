"""Tests for build_ipk.sh — conwrt ipk packaging."""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
BUILD_SCRIPT = SCRIPTS_DIR / "build_ipk.sh"

IPK_SIZE_BUDGET_KB = 600
SHIPPED_PACKAGES = ("conwrt", "flash", "profile", "use_cases", "lib")
HOST_ONLY_CONWRT_MODULES = frozenset({"asu_preview.py", "cmd_flow.py", "kms.py", "cmd_fleet_derive.py"})


def _build_ipk(output_dir: str) -> str:
    result = subprocess.run(
        ["sh", str(BUILD_SCRIPT), "--output", output_dir],
        capture_output=True, text=True, check=True,
    )
    for line in result.stdout.splitlines():
        if line.startswith("==> Built:"):
            return line.split("==> Built:")[1].strip()
    raise RuntimeError(f"Could not find ipk path in output:\n{result.stdout}")


def _extract_tar(tf: tarfile.TarFile, dest: str) -> None:
    if hasattr(tarfile, "data_filter"):
        tf.extractall(dest, filter="data")
    else:
        tf.extractall(dest)


def _extract_ipk(ipk_path: str, extract_dir: str) -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        subprocess.run(["ar", "x", ipk_path], cwd=tmpdir, check=True, capture_output=True)

        with open(os.path.join(tmpdir, "debian-binary")) as f:
            assert f.read().strip() == "2.0"

        with tarfile.open(os.path.join(tmpdir, "control.tar.gz"), "r:gz") as tf:
            _extract_tar(tf, os.path.join(extract_dir, "control"))

        with tarfile.open(os.path.join(tmpdir, "data.tar.gz"), "r:gz") as tf:
            _extract_tar(tf, os.path.join(extract_dir, "data"))


def _parse_runtime_top_scripts() -> list[str]:
    text = BUILD_SCRIPT.read_text(encoding="utf-8")
    match = re.search(r'^RUNTIME_TOP_SCRIPTS="\s*(.*?)\s*"', text, re.S | re.M)
    if not match:
        raise AssertionError("RUNTIME_TOP_SCRIPTS block not found in scripts/build_ipk.sh")
    return match.group(1).split()


def _extract_top_level_imports(path: Path) -> list[tuple[int, str]]:
    """Return (lineno, root_module) for static and dynamic string-literal imports."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.append((node.lineno, alias.name.split(".")[0]))
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                found.append((node.lineno, node.module.split(".")[0]))
        elif isinstance(node, ast.Call):
            is_dyn = (
                isinstance(node.func, ast.Attribute) and node.func.attr == "import_module"
            ) or (
                isinstance(node.func, ast.Name) and node.func.id in ("import_module", "__import__")
            )
            if is_dyn and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str) and not arg0.value.startswith("."):
                    found.append((node.lineno, arg0.value.split(".")[0]))
    return found


def _find_missing_top_level_imports(allowlist: set[str]) -> list[str]:
    """Return human-readable violations where a shipped file imports a non-allowlisted scripts/*.py."""
    top_mods = {p.stem: p.name for p in SCRIPTS_DIR.glob("*.py")}
    # `import conwrt` / `from conwrt...` resolves to the scripts/conwrt/ package, not scripts/conwrt.py.
    top_mods.pop("conwrt", None)

    shipped_files: list[Path] = []
    for pkg in SHIPPED_PACKAGES:
        pkg_dir = SCRIPTS_DIR / pkg
        if not pkg_dir.is_dir():
            continue
        for py in sorted(pkg_dir.glob("*.py")):
            if pkg == "conwrt" and py.name in HOST_ONLY_CONWRT_MODULES:
                continue
            shipped_files.append(py)

    for name in sorted(allowlist):
        candidate = SCRIPTS_DIR / name
        if candidate.is_file():
            shipped_files.append(candidate)

    missing: list[str] = []
    for py in shipped_files:
        rel = py.relative_to(ROOT)
        for lineno, root_mod in _extract_top_level_imports(py):
            filename = top_mods.get(root_mod)
            if filename and filename not in allowlist:
                missing.append(f"{rel}:{lineno} imports {filename}")
    return missing


def _has_gnu_tar_and_ar() -> bool:
    try:
        tar_ver = subprocess.run(["tar", "--version"], capture_output=True, text=True, check=False).stdout
        ar_ver = subprocess.run(["ar", "--version"], capture_output=True, text=True, check=False).stdout
    except OSError:
        return False
    return "GNU tar" in tar_ver and "GNU ar" in ar_ver


def _ipk_size_diagnostic(ipk_path: str, budget_kb: int, top_n: int = 10) -> str:
    size_bytes = os.path.getsize(ipk_path)
    size_kb = size_bytes // 1024
    lines = [f"ipk too large: {size_kb}KB ({size_bytes} bytes; budget < {budget_kb}KB)"]
    with tempfile.TemporaryDirectory() as tmpdir:
        subprocess.run(["ar", "x", ipk_path], cwd=tmpdir, check=True, capture_output=True)
        member_parts = []
        for member in ("debian-binary", "control.tar.gz", "data.tar.gz"):
            mpath = os.path.join(tmpdir, member)
            if os.path.exists(mpath):
                member_parts.append(f"{member}={os.path.getsize(mpath)}B")
        lines.append("ar members: " + ", ".join(member_parts))
        data_tar = os.path.join(tmpdir, "data.tar.gz")
        if os.path.exists(data_tar):
            with tarfile.open(data_tar, "r:gz") as tf:
                entries = [(m.size, m.name) for m in tf.getmembers() if m.isfile()]
            entries.sort(reverse=True)
            lines.append(f"top {top_n} largest entries in data.tar.gz (uncompressed):")
            for sz, name in entries[:top_n]:
                lines.append(f"  {sz:7d}B  {name}")
    return "\n".join(lines)


class TestBuildIpk(unittest.TestCase):
    def setUp(self) -> None:
        self.output_dir = tempfile.mkdtemp()
        self.extract_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.output_dir, True)
        self.addCleanup(shutil.rmtree, self.extract_dir, True)

    def test_build_produces_ipk(self) -> None:
        ipk_path = _build_ipk(self.output_dir)
        self.assertTrue(os.path.exists(ipk_path))
        self.assertTrue(ipk_path.endswith("_all.ipk"))

    def test_ipk_naming_has_version(self) -> None:
        ipk_path = _build_ipk(self.output_dir)
        basename = os.path.basename(ipk_path)
        self.assertTrue(basename.startswith("conwrt_"))
        self.assertIn("alpha", basename)
        self.assertTrue(basename.endswith("_all.ipk"))
        parts = basename.replace("_all.ipk", "").split("+")
        self.assertGreaterEqual(len(parts), 2, f"Expected git hash in version: {basename}")

    def test_control_file_valid(self) -> None:
        ipk_path = _build_ipk(self.output_dir)
        _extract_ipk(ipk_path, self.extract_dir)
        control_path = os.path.join(self.extract_dir, "control", "control")
        self.assertTrue(os.path.exists(control_path))
        with open(control_path) as f:
            text = f.read()
        self.assertIn("Package: conwrt", text)
        self.assertIn("Architecture: all", text)
        self.assertIn("python3-base", text)
        self.assertIn("python3-light", text)
        self.assertIn("Version: 0.0.0-alpha", text)

    def test_data_has_conwrt_package(self) -> None:
        ipk_path = _build_ipk(self.output_dir)
        _extract_ipk(ipk_path, self.extract_dir)
        init_py = os.path.join(self.extract_dir, "data", "usr", "share", "conwrt", "conwrt", "__init__.py")
        self.assertTrue(os.path.exists(init_py))

    def test_data_has_wrapper(self) -> None:
        ipk_path = _build_ipk(self.output_dir)
        _extract_ipk(ipk_path, self.extract_dir)
        wrapper = os.path.join(self.extract_dir, "data", "usr", "bin", "conwrt")
        self.assertTrue(os.path.exists(wrapper))
        with open(wrapper) as f:
            text = f.read()
        self.assertIn("python3", text)
        self.assertIn("python3 -m conwrt", text)

    def test_data_has_models(self) -> None:
        ipk_path = _build_ipk(self.output_dir)
        _extract_ipk(ipk_path, self.extract_dir)
        models_dir = os.path.join(self.extract_dir, "data", "etc", "conwrt", "models")
        self.assertTrue(os.path.isdir(models_dir))
        jsons = [f for f in os.listdir(models_dir) if f.endswith(".json")]
        self.assertGreater(len(jsons), 0)

    def test_data_has_subpackages(self) -> None:
        ipk_path = _build_ipk(self.output_dir)
        _extract_ipk(ipk_path, self.extract_dir)
        for pkg in ("flash", "profile", "use_cases"):
            pkg_dir = os.path.join(self.extract_dir, "data", "usr", "share", "conwrt", pkg)
            self.assertTrue(os.path.isdir(pkg_dir), f"Missing sub-package: {pkg}")
            inits = [f for f in os.listdir(pkg_dir) if f.endswith(".py")]
            self.assertGreater(len(inits), 0, f"No .py files in {pkg}")

    def test_data_excludes_dev_scripts(self) -> None:
        ipk_path = _build_ipk(self.output_dir)
        _extract_ipk(ipk_path, self.extract_dir)
        share = os.path.join(self.extract_dir, "data", "usr", "share", "conwrt")
        for host_only in (
            "validate_models.py",
            "generate_matrix.py",
            "dlink_sge_sign.py",
            "zycast_wire_check.py",
            "erx_device_schedule.py",
            "erx_dhcp_guard.py",
            "dev_session_ledger.py",
            "dut_recover.py",
            "er6p_redeploy.py",
            "pi_boot.py",
            "maas_flash.py",
            "bench_switch.py",
            "overnight.py",
            "gs1920_repack_firmware.py",
            "extreme_ap391x_analyze.py",
            "configure_stock_switch.py",
        ):
            self.assertFalse(
                os.path.exists(os.path.join(share, host_only)),
                f"Host-only script should not ship in router ipk: {host_only}",
            )

    def test_data_top_level_scripts_equal_allowlist(self) -> None:
        """Default is NOT shipped (#1038): the packed top-level .py set must
        match RUNTIME_TOP_SCRIPTS exactly, with no wildcard glob left behind."""
        expected = set(_parse_runtime_top_scripts())
        ipk_path = _build_ipk(self.output_dir)
        _extract_ipk(ipk_path, self.extract_dir)
        share = os.path.join(self.extract_dir, "data", "usr", "share", "conwrt")
        packed = {
            f for f in os.listdir(share)
            if f.endswith(".py") and os.path.isfile(os.path.join(share, f))
        }
        self.assertEqual(packed, expected)

    def test_allowlist_covers_runtime_import_closure(self) -> None:
        """Every top-level scripts/*.py imported by any shipped package or
        allowlisted script (static or importlib.import_module) must be listed
        in RUNTIME_TOP_SCRIPTS (#1038)."""
        allowlist = _parse_runtime_top_scripts()
        self.assertGreater(len(allowlist), 0)
        self.assertEqual(allowlist, sorted(allowlist), "Keep RUNTIME_TOP_SCRIPTS sorted")
        self.assertEqual(len(allowlist), len(set(allowlist)), "Duplicate entry in RUNTIME_TOP_SCRIPTS")
        for name in allowlist:
            self.assertTrue(name.endswith(".py"), f"Unexpected non-.py allowlist entry: {name}")
            self.assertTrue((SCRIPTS_DIR / name).is_file(), f"Allowlisted file missing: scripts/{name}")

        allowlist_set = set(allowlist)
        missing = _find_missing_top_level_imports(allowlist_set)
        self.assertEqual(
            missing,
            [],
            "Shipped runtime modules import top-level scripts not in RUNTIME_TOP_SCRIPTS:\n  "
            + "\n  ".join(missing),
        )

        # Positive controls: removing a static, dynamic (importlib), or transitive
        # dependency must trip the guard.
        for required in ("model_loader.py", "router_probe.py", "oui.py"):
            self.assertTrue(
                _find_missing_top_level_imports(allowlist_set - {required}),
                f"Guard failed to flag removal of required module {required}",
            )

    def test_data_excludes_host_only_conwrt_modules(self) -> None:
        # asu_preview.py previews an ASU request from the operator's
        # workstation; cmd_flow.py generates and runs host-side flows
        # (scripts/flows/ is not shipped). The CLI registers both tolerantly.
        ipk_path = _build_ipk(self.output_dir)
        _extract_ipk(ipk_path, self.extract_dir)
        share = os.path.join(self.extract_dir, "data", "usr", "share", "conwrt")
        pkg = os.path.join(share, "conwrt")
        for excluded in sorted(HOST_ONLY_CONWRT_MODULES):
            self.assertFalse(os.path.exists(os.path.join(pkg, excluded)), excluded)
        self.assertFalse(os.path.exists(os.path.join(share, "flows")))
        for kept in ("firmware.py", "cli.py", "flash_dispatcher.py"):
            self.assertTrue(os.path.exists(os.path.join(pkg, kept)), kept)

    def test_extracted_ipk_cli_runs_isolated(self) -> None:
        """Prove the packaged CLI and its runtime modules work from the
        extracted ipk alone, without the rest of scripts/ on sys.path."""
        ipk_path = _build_ipk(self.output_dir)
        _extract_ipk(ipk_path, self.extract_dir)
        share = os.path.join(self.extract_dir, "data", "usr", "share", "conwrt")
        # `-S`: no site processing, so an editable install of this checkout
        # (`pip install -e .`, README) cannot leak its own `conwrt.*` modules
        # into the extracted package through setuptools' meta-path finder.
        # The interpreter's real site-packages stay reachable after `share`
        # for the third-party runtime dependencies the projected CLI imports.
        env = {
            "PATH": os.environ.get("PATH", ""),
            "PYTHONPATH": os.pathsep.join([share, sysconfig.get_paths()["purelib"]]),
            "PYTHONDONTWRITEBYTECODE": "1",
            "CONWRT_RUST_MIGRATION_DELAY": "0",
        }

        help_res = subprocess.run(
            [sys.executable, "-S", "-m", "conwrt", "--help"],
            cwd=self.extract_dir, env=env, capture_output=True, text=True,
        )
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        self.assertIn("conwrt", help_res.stdout)
        for subcmd in ("flash", "configure", "profile", "discover", "bench-doctor"):
            self.assertIn(subcmd, help_res.stdout)
        self.assertNotIn("asu-preview", help_res.stdout)
        # The fleet key service client is host-only too (kms.py is stripped with it).
        self.assertNotIn("fleet-derive", help_res.stdout)
        self.assertNotRegex(help_res.stdout, r"(?m)^\s+flow\b")
        self.assertNotRegex(help_res.stdout, r"\{[^}]*\bflow\b[^}]*\}")

        flow_res = subprocess.run(
            [sys.executable, "-S", "-m", "conwrt", "flow", "list"],
            cwd=self.extract_dir, env=env, capture_output=True, text=True,
        )
        self.assertEqual(flow_res.returncode, 2, flow_res.stderr)
        self.assertIn("invalid choice: 'flow'", flow_res.stderr)
        self.assertNotIn("Traceback", flow_res.stderr)
        self.assertNotIn("ModuleNotFoundError", flow_res.stderr)

        ver_res = subprocess.run(
            [sys.executable, "-S", "-m", "conwrt", "--version"],
            cwd=self.extract_dir, env=env, capture_output=True, text=True,
        )
        self.assertEqual(ver_res.returncode, 0, ver_res.stderr)
        self.assertIn("conwrt 0.0.0", ver_res.stdout)

        uc_res = subprocess.run(
            [sys.executable, "-S", "-m", "conwrt", "list-use-cases"],
            cwd=self.extract_dir, env=env, capture_output=True, text=True,
        )
        self.assertEqual(uc_res.returncode, 0, uc_res.stderr)
        self.assertIn("tollgate", uc_res.stdout)

        import_probe = (
            "import importlib, pathlib, sys\n"
            "share = pathlib.Path(sys.argv[1])\n"
            "for m in [\n"
            "    'conwrt', 'conwrt.cli', 'conwrt.firmware', 'conwrt.flash_dispatcher',\n"
            "    'conwrt.cmd_probe', 'conwrt.cmd_detect', 'conwrt.cmd_info',\n"
            "    'conwrt.discover', 'conwrt.postflash', 'conwrt.handlers_zycast',\n"
            "    'profile.builder', 'profile.apply', 'flash.serial_monitor', 'use_cases',\n"
            "]:\n"
            "    importlib.import_module(m)\n"
            "for py in sorted(share.glob('*.py')):\n"
            "    if py.name != 'conwrt.py':\n"
            "        importlib.import_module(py.stem)\n"
        )
        imp_res = subprocess.run(
            [sys.executable, "-S", "-c", import_probe, share],
            cwd=self.extract_dir, env=env, capture_output=True, text=True,
        )
        self.assertEqual(imp_res.returncode, 0, imp_res.stderr)

    def test_extracted_ipk_all_packed_modules_importable(self) -> None:
        """Every .py module shipped inside usr/share/conwrt must import cleanly
        from the extracted ipk alone, with cwd outside the repo (#1196)."""
        ipk_path = _build_ipk(self.output_dir)
        _extract_ipk(ipk_path, self.extract_dir)
        share = os.path.join(self.extract_dir, "data", "usr", "share", "conwrt")
        # `-S` + site-packages on PYTHONPATH: isolated the way
        # test_extracted_ipk_cli_runs_isolated explains (no editable-install leak).
        env = {
            "PATH": os.environ.get("PATH", ""),
            "PYTHONPATH": os.pathsep.join([share, sysconfig.get_paths()["purelib"]]),
            "PYTHONDONTWRITEBYTECODE": "1",
            "CONWRT_RUST_MIGRATION_DELAY": "0",
        }
        walk_probe = (
            "import importlib, pathlib, sys\n"
            "share = pathlib.Path(sys.argv[1])\n"
            "modules = []\n"
            "packages = []\n"
            "for py in sorted(share.rglob('*.py')):\n"
            "    rel = py.relative_to(share)\n"
            "    if rel.name == '__main__.py':\n"
            "        continue\n"
            "    if rel.as_posix() == 'conwrt.py':\n"
            "        continue\n"
            "    if rel.name == '__init__.py':\n"
            "        mod = '.'.join(rel.parts[:-1])\n"
            "        packages.append(mod)\n"
            "    else:\n"
            "        mod = '.'.join(rel.with_suffix('').parts)\n"
            "    if mod:\n"
            "        modules.append(mod)\n"
            "assert modules, 'no packed modules discovered'\n"
            "# Import every package tree before the top-level modules that\n"
            "# reference it (sorted order would otherwise import a sibling\n"
            "# module like cmd_multiwan before the multiwan package it needs).\n"
            "for pkg in packages:\n"
            "    importlib.import_module(pkg)\n"
            "for mod in modules:\n"
            "    prefixes = mod.split('.')[:-1]\n"
            "    for i in range(1, len(prefixes) + 1):\n"
            "        importlib.import_module('.'.join(prefixes[:i]))\n"
            "    importlib.import_module(mod)\n"
            "print(f'IMPORTED {len(modules)}')\n"
        )
        res = subprocess.run(
            [sys.executable, "-S", "-c", walk_probe, share],
            cwd=self.extract_dir, env=env, capture_output=True, text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("IMPORTED ", res.stdout)

    def test_extracted_ipk_list_finds_packed_models(self) -> None:
        """conwrt list from the extracted ipk must find the packed models in etc/conwrt/models."""
        ipk_path = _build_ipk(self.output_dir)
        _extract_ipk(ipk_path, self.extract_dir)
        share = os.path.join(self.extract_dir, "data", "usr", "share", "conwrt")
        # `-S` + site-packages on PYTHONPATH: isolated the way
        # test_extracted_ipk_cli_runs_isolated explains (no editable-install leak).
        env = {
            "PATH": os.environ.get("PATH", ""),
            "PYTHONPATH": os.pathsep.join([share, sysconfig.get_paths()["purelib"]]),
            "PYTHONDONTWRITEBYTECODE": "1",
            "CONWRT_RUST_MIGRATION_DELAY": "0",
        }

        res = subprocess.run(
            [sys.executable, "-S", "-m", "conwrt", "list"],
            cwd=self.extract_dir, env=env, capture_output=True, text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

        expected_ids = sorted(p.stem for p in (ROOT / "models").glob("*.json"))
        self.assertGreater(len(expected_ids), 0)
        listed_ids = sorted(
            line.split()[0]
            for line in res.stdout.splitlines()
            if line and not line.startswith(("Model ID", "-", f"{len(expected_ids)} model(s)"))
        )
        self.assertEqual(listed_ids, expected_ids)
        self.assertIn(f"{len(expected_ids)} model(s) valid in models", res.stdout)

    def test_ipk_byte_reproducible(self) -> None:
        """Two consecutive builds of the same tree must be byte-identical so
        the size gate cannot coin-flip on tar/ar timestamp jitter (#1023)."""
        if not _has_gnu_tar_and_ar():
            self.skipTest("Deterministic tar/ar flags require GNU tar and GNU ar")
        out1 = tempfile.mkdtemp()
        out2 = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out1, True)
        self.addCleanup(shutil.rmtree, out2, True)

        ipk1 = _build_ipk(out1)
        time.sleep(1.1)
        ipk2 = _build_ipk(out2)

        b1 = Path(ipk1).read_bytes()
        b2 = Path(ipk2).read_bytes()
        self.assertEqual(len(b1), len(b2), f"ipk sizes drifted across builds: {len(b1)} vs {len(b2)} bytes")
        self.assertEqual(
            hashlib.sha256(b1).hexdigest(),
            hashlib.sha256(b2).hexdigest(),
            "ipk SHA-256 drifted across consecutive builds of the same tree",
        )

    def test_ipk_size_reasonable(self) -> None:
        ipk_path = _build_ipk(self.output_dir)
        size_kb = os.path.getsize(ipk_path) // 1024
        # A regression guard against host-only code shipping in the package,
        # and the owner's number — met by shipping less, never by raising it.
        # Set 2026-12-13 (#1195, for #1038/#1023): replacing the scripts/*.py
        # glob with the explicit RUNTIME_TOP_SCRIPTS allowlist (29 vs 98
        # top-level scripts) plus deterministic tar/ar/Installed-Size dropped
        # the ipk from ~715KB (jittering at the 720KB cliff) to 492KB
        # (504,204 bytes), and the budget was re-tightened from 720KB to 600KB.
        # The models ship as a projection of what a device reads
        # (scripts/ipk_projection.py) for the same reason.
        self.assertLess(
            size_kb,
            IPK_SIZE_BUDGET_KB,
            _ipk_size_diagnostic(ipk_path, IPK_SIZE_BUDGET_KB),
        )
        self.assertGreater(size_kb, 50, f"ipk suspiciously small: {size_kb}KB")

    def test_size_diagnostic_reports_members_and_top_files(self) -> None:
        ipk_path = _build_ipk(self.output_dir)
        diag = _ipk_size_diagnostic(ipk_path, IPK_SIZE_BUDGET_KB, top_n=5)
        self.assertIn("bytes", diag)
        for member in ("debian-binary=", "control.tar.gz=", "data.tar.gz="):
            self.assertIn(member, diag)
        self.assertIn("top 5 largest entries in data.tar.gz", diag)

    def test_postinst_exists(self) -> None:
        ipk_path = _build_ipk(self.output_dir)
        _extract_ipk(ipk_path, self.extract_dir)
        postinst = os.path.join(self.extract_dir, "control", "postinst")
        self.assertTrue(os.path.exists(postinst))


class TestConwrtVersion(unittest.TestCase):
    def test_version_flag(self) -> None:
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "conwrt" / "__init__.py"), "--version"],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("conwrt", result.stdout)
        self.assertIn("0.0.0", result.stdout)

    def test_version_importable(self) -> None:
        spec = importlib.util.spec_from_file_location("conwrt", str(ROOT / "scripts" / "conwrt" / "__init__.py"))
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        sys_modules_key = "conwrt_test_version"
        sys.modules[sys_modules_key] = mod
        spec.loader.exec_module(mod)
        self.assertIsInstance(mod.__version__, str)
        self.assertTrue(mod.__version__.startswith("0.0.0"))


if __name__ == "__main__":
    unittest.main()
