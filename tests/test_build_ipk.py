"""Tests for build_ipk.sh — conwrt ipk packaging."""
from __future__ import annotations

import os
import re
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD_SCRIPT = ROOT / "scripts" / "build_ipk.sh"


def _build_ipk(output_dir: str) -> str:
    result = subprocess.run(
        ["sh", str(BUILD_SCRIPT), "--output", output_dir],
        capture_output=True, text=True, check=True,
    )
    for line in result.stdout.splitlines():
        if line.startswith("==> Built:"):
            return line.split("==> Built:")[1].strip()
    raise RuntimeError(f"Could not find ipk path in output:\n{result.stdout}")


def _extract_ipk(ipk_path: str, extract_dir: str) -> None:
    tmpdir = tempfile.mkdtemp()
    subprocess.run(["ar", "x", ipk_path], cwd=tmpdir, check=True, capture_output=True)

    with open(os.path.join(tmpdir, "debian-binary")) as f:
        assert f.read().strip() == "2.0"

    with tarfile.open(os.path.join(tmpdir, "control.tar.gz"), "r:gz") as tf:
        tf.extractall(os.path.join(extract_dir, "control"))

    with tarfile.open(os.path.join(tmpdir, "data.tar.gz"), "r:gz") as tf:
        tf.extractall(os.path.join(extract_dir, "data"))


class TestBuildIpk(unittest.TestCase):
    def setUp(self) -> None:
        self.output_dir = tempfile.mkdtemp()
        self.extract_dir = tempfile.mkdtemp()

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
        for skip in (
            "validate_models.py",
            "generate_matrix.py",
            "dlink_sge_sign.py",
            "erx_device_schedule.py",  # host-only: drives the router over ssh (2026-12-07, it also broke the size gate)
            "erx_dhcp_guard.py",  # host-only: ssh's into the ERX from the host (#1038)
            "dev_session_ledger.py",  # host-only: scripts/dev-session.sh's helper (#1038)
        ):
            self.assertFalse(
                os.path.exists(os.path.join(share, skip)),
                f"Dev script should be excluded: {skip}",
            )

    def test_no_skipped_script_has_an_importer(self) -> None:
        """A skipped file is gone from the router. If a shipped module
        imported it, the router would fail at import and nothing here would
        notice (#1038)."""
        text = BUILD_SCRIPT.read_text()
        block = text.split("for skip in validate_models.py", 1)[1].split("; do", 1)[0]
        skipped = re.findall(r"[A-Za-z0-9_]+\.py", block)
        self.assertIn("erx_dhcp_guard.py", skipped)
        self.assertIn("dev_session_ledger.py", skipped)
        for name in skipped:
            module = name[:-3]
            for path in (ROOT / "scripts").rglob("*.py"):
                if path.name == name:
                    continue
                imported = re.search(rf"^\s*(?:import|from)\s+{re.escape(module)}\b", path.read_text(), re.M)
                self.assertIsNone(imported, f"{name} is skipped from the ipk but {path} imports it")

    def test_data_excludes_host_only_conwrt_modules(self) -> None:
        # asu_preview.py previews an ASU request from the operator's
        # workstation and broke the size gate; the CLI imports it tolerantly.
        ipk_path = _build_ipk(self.output_dir)
        _extract_ipk(ipk_path, self.extract_dir)
        pkg = os.path.join(self.extract_dir, "data", "usr", "share", "conwrt", "conwrt")
        self.assertFalse(os.path.exists(os.path.join(pkg, "asu_preview.py")))
        for kept in ("firmware.py", "cli.py", "flash_dispatcher.py"):
            self.assertTrue(os.path.exists(os.path.join(pkg, kept)), kept)

    def test_ipk_size_reasonable(self) -> None:
        ipk_path = _build_ipk(self.output_dir)
        size_kb = os.path.getsize(ipk_path) // 1024
        # 650KB budget (2026-11-23): 600 tripped on the second consecutive
        # legitimate feature (four use-case presets + the listen classifier,
        # ~25KB compressed, gzip -9n deterministic). 675KB (2026-12-05): the
        # seat census (`conwrt seat`, ~12KB compressed) landed on top at 657.
        # The gate exists to catch bloat, not to force docstring-stripping on
        # every feature; re-tighten if the router ipk regains headroom.
        # 700KB (2026-12-08): the usteer preset (~5KB compressed) landed on
        # top at 675 on CI (672 locally; CI builds ~3KB larger, #1023). The
        # boundary had no margin left: master content alone is 668 / ~671.
        # 720KB (2026-12-11): the ASU request fix and its offline preview
        # landed on top and master read exactly 700 on CI against a limit of
        # "less than 700" (the PR head passed at 699, its merge commit failed
        # at 700): two consecutive commits on main were red on this line alone.
        # Twenty KB of headroom. The structural fix — a new script should not
        # ship to routers by default — is #1038; re-tighten once it lands.
        # 2026-12-12: twenty KB lasted a day. Two CI merge commits with
        # byte-identical packed files read 719 and 720 against this limit
        # (#1161 green, #1162 red): the build is not byte-reproducible (one
        # tree reads 735064 and 735112 bytes in two builds here), and master
        # sat inside that jitter. erx_dhcp_guard.py and dev_session_ledger.py,
        # host-only tools #1038 named, left the ipk for about 5.5KB of it.
        self.assertLess(size_kb, 720, f"ipk too large: {size_kb}KB")
        self.assertGreater(size_kb, 50, f"ipk suspiciously small: {size_kb}KB")

    def test_postinst_exists(self) -> None:
        ipk_path = _build_ipk(self.output_dir)
        _extract_ipk(ipk_path, self.extract_dir)
        postinst = os.path.join(self.extract_dir, "control", "postinst")
        self.assertTrue(os.path.exists(postinst))


class TestConwrtVersion(unittest.TestCase):
    def test_version_flag(self) -> None:
        result = subprocess.run(
            ["python3", str(ROOT / "scripts" / "conwrt" / "__init__.py"), "--version"],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("conwrt", result.stdout)
        self.assertIn("0.0.0", result.stdout)

    def test_version_importable(self) -> None:
        import importlib
        spec = importlib.util.spec_from_file_location("conwrt", str(ROOT / "scripts" / "conwrt" / "__init__.py"))
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        sys_modules_key = "conwrt_test_version"
        import sys
        sys.modules[sys_modules_key] = mod
        spec.loader.exec_module(mod)
        self.assertIsInstance(mod.__version__, str)
        self.assertTrue(mod.__version__.startswith("0.0.0"))


if __name__ == "__main__":
    unittest.main()
