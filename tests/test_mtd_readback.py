"""Tests for conwrt.mtd_readback — the classified readback gate (#776).

Pins the three verdicts as DISTINCT classes (erased-noop vs mismatch vs
match), the re-read-before-condemn contract, and the busybox-safe
on-device script shape (name-resolution via /proc/mtd, span-bounded
read, 0xFF probe). Also pins the flash.sh wiring by contract.
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
from pathlib import Path

import pytest

from conwrt.mtd_readback import (
    MtdReadbackVerdict,
    classify,
    parse_rb_line,
    should_condemn,
    verify_script_lines,
    verdict_message,
)

FLASH_SH = Path(__file__).resolve().parents[1] / "scripts" / "conwrt-lite" / "lib" / "flash.sh"

MATCH_SHA = "a" * 64
OTHER_SHA = "b" * 64


class TestClassify:
    def test_match(self):
        assert classify(MATCH_SHA, MATCH_SHA, 0) is MtdReadbackVerdict.MATCH

    def test_erased_noop_is_its_own_class(self):
        # The MF286D lockout class: not-the-image AND entirely 0xFF over the span.
        assert classify(MATCH_SHA, OTHER_SHA, 0) is MtdReadbackVerdict.ERASED_NOOP

    def test_mismatch(self):
        assert classify(MATCH_SHA, OTHER_SHA, 512) is MtdReadbackVerdict.MISMATCH

    def test_partial_write_span_semantics(self):
        # A partial-file write judges ONLY the image span — bytes past it
        # (legitimately 0xFF) never enter the verdict.
        assert classify(MATCH_SHA, MATCH_SHA, 0) is MtdReadbackVerdict.MATCH


class TestReReadContract:
    def test_match_never_condemns(self):
        assert should_condemn(MtdReadbackVerdict.MATCH, None) is False

    def test_erased_noop_condemns_immediately(self):
        # A clean erased span is deterministic evidence — waiting cannot improve it.
        assert should_condemn(MtdReadbackVerdict.ERASED_NOOP, None) is True

    def test_mismatch_requires_the_one_reread(self):
        assert should_condemn(MtdReadbackVerdict.MISMATCH, None) is False

    def test_mismatch_condemns_only_on_confirmed_reread(self):
        assert should_condemn(MtdReadbackVerdict.MISMATCH, MtdReadbackVerdict.MISMATCH) is True

    def test_mismatch_cleared_by_reread(self):
        # Transport corruption on the first read is not a flash defect.
        assert should_condemn(MtdReadbackVerdict.MISMATCH, MtdReadbackVerdict.MATCH) is False


class TestVerifyScript:
    def test_resolves_mtd_by_name_not_number(self):
        # AP3915i lesson: MTD numbering shifts between stock and OpenWrt.
        lines = verify_script_lines("CFG1", "/tmp/cfg1.bin")
        assert any('/proc/mtd' in ln and 'CFG1' in ln for ln in lines)
        assert not any(re.search(r"mtd\d", ln) for ln in lines)

    def test_busybox_only_and_span_bounded(self):
        lines = verify_script_lines("CFG1", "/tmp/cfg1.bin")
        joined = "\n".join(lines)
        assert 'head -c "$_span"' in joined          # span-bounded, not whole-partition
        assert 'tr -d "\\377"' in joined             # erased-pattern probe
        assert "sha256sum" in joined                 # BusyBox-baseline digest
        assert "md5sum" not in joined

    def test_emits_parseable_line(self):
        joined = "\n".join(verify_script_lines("CFG1", "/tmp/cfg1.bin"))
        assert "RB_SHA=" in joined and "RB_NONFF=" in joined

    def test_a_name_that_is_not_a_name_is_refused_here(self):
        # the name is interpolated into a shell line: anything but a
        # partition name is refused before it can become shell
        with pytest.raises(ValueError):
            verify_script_lines('CFG2"; rm -rf /', "/tmp/x.bin")

    @pytest.mark.skipif(not os.path.exists("/dev/null"), reason="needs a character device")
    def test_the_whole_name_is_matched_on_this_species_partition_table(self):
        # The WS-AP3915i in offset order (models/extreme-networks-ws-ap3915i.json):
        # WINGCFG2 is listed BEFORE CFG2, so a substring match for the
        # latter answered the former (#1426). The lines are RUN, with the
        # mtd table at another path: a test cannot write /proc.
        table = (
            'mtd0: 000e0000 00010000 "CFG1"\n'
            'mtd1: 000f0000 00070000 "BootBAK"\n'
            'mtd2: 00160000 00010000 "WINGCFG1"\n'
            'mtd5: 001f0000 00010000 "WINGCFG2"\n'
            'mtd10: 01fe0000 00010000 "CFG2"\n'
        )
        with tempfile.NamedTemporaryFile("w", suffix=".mtd", delete=False) as handle:
            handle.write(table)
            path = handle.name
        try:
            for name, number in (("CFG1", "mtd0"), ("CFG2", "mtd10"), ("WINGCFG2", "mtd5")):
                resolve = verify_script_lines(name, "/tmp/x.bin")[0].replace("/proc/mtd", path)
                found = subprocess.run(
                    ["sh", "-c", resolve + '; printf "%s" "$_mtd_dev"'],
                    capture_output=True, text=True, check=True,
                ).stdout
                assert found == f"/dev/{number}", f"{name} resolved to {found!r}"
        finally:
            os.unlink(path)

    @pytest.mark.skipif(not os.path.exists("/dev/null"), reason="needs a character device")
    def test_the_guard_takes_a_character_device_and_refuses_the_rest(self):
        # an MTD is a character device: a guard that asks for a block
        # device (the old `-b`) answered MTD-NAME-FAIL for every real one
        guard = verify_script_lines("CFG1", "/tmp/x.bin")[1]

        def answer(device: str) -> subprocess.CompletedProcess:
            return subprocess.run(
                ["sh", "-c", f'_mtd_dev="{device}"; {guard}; echo GUARD-PASSED'],
                capture_output=True, text=True,
            )

        passed = answer("/dev/null")          # a character device, like every MTD
        assert passed.returncode == 0 and "GUARD-PASSED" in passed.stdout, passed.stderr
        for not_a_device in ("/nonexistent", "/tmp", "/dev/"):
            refused = answer(not_a_device)
            assert refused.returncode == 1 and "MTD-NAME-FAIL: CFG1" in refused.stdout, (
                not_a_device, refused.stdout
            )


class TestParseRbLine:
    def test_roundtrip(self):
        sha, nonff = parse_rb_line(f"RB_SHA={MATCH_SHA} RB_NONFF=7 SPAN=1536 DEV=/dev/mtd4")
        assert sha == MATCH_SHA and nonff == 7

    def test_rejects_garbage(self):
        with pytest.raises(ValueError):
            parse_rb_line("WRITE_OK")


class TestMessages:
    def test_erased_noop_names_recovery_window(self):
        msg = verdict_message(MtdReadbackVerdict.ERASED_NOOP, "CFG1")
        assert "NO-OP" in msg and "Do NOT reboot" in msg

    def test_mismatch_names_reread(self):
        assert "re-read" in verdict_message(MtdReadbackVerdict.MISMATCH, "CFG1")


class TestFlashShWiring:
    """Contract test: the shell gate must carry the same classification."""

    def test_gate_present_with_all_three_classes(self):
        src = FLASH_SH.read_text()
        assert "grep -m1 CFG1 /proc/mtd" in src          # by NAME
        assert "tr -d '\\377'" in src                    # erased probe
        assert "NO-OP'D" in src                          # erased-noop class named
        assert "MISMATCH confirmed on re-read" in src    # re-read contract
        assert "transport corruption" in src

    def test_no_bare_mtd_write_write_ok_left(self):
        src = FLASH_SH.read_text()
        assert 'mtd write /tmp/$_cfg1_name CFG1 &&' not in src  # un-gated form gone
