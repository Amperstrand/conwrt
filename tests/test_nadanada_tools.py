"""Hardware-free tests for the nadanada tooling — the purchase tool
(nadanada-buy.py) and the provisioning scripts' testable logic.

No network, no router, no real server: the buy tool's api() is monkeypatched
to fixture responses, qrencode is PATH-shimmed, and the script logic under
test (activation-code parsing, ICCID-diff verdicts, op-id extraction) runs
against fixture files. ALL identifiers are placeholders — no real ICCIDs,
matching IDs, EIDs, invoices, or checkout IDs appear anywhere (the real
values live only in conwrt-bench data/, never in tests).

Pins the classes we actually hit on 2026-11-29:
- the LPA: activation-code forms (with/without prefix, the raw 1$ form)
- the purchase->invoice->complete->code extraction chain
- the paid-in-poll detection and the timeout path
- the "0 0" NOTIF_COUNT grep||echo bug class (integer-expression trap)
- the Gate-0 new-ICCID diff (the success verdict that a textual
  "DOWNLOAD FAILED" grep false-positived on)
- the eIM EnqueueResponse integer op-id extraction (the UUID-regex bug)
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parent.parent / "tools" / "nadanada"
BUY = TOOLS / "nadanada-buy.py"
REPO_ROOT = TOOLS.parent.parent

# Both nadanada tools default their evidence dir to a CWD-RELATIVE path —
# deliberately: a paid download's evidence (transcripts, activation-code.txt)
# must stay where the operator ran the tool, not in a tmp dir a reboot or a
# scratch sweeper removes. The cost of that default: any test that runs the
# tools from the repo root leaves `nadanada-lpac-<ts>/activation-code.txt`
# behind as untracked residue (#942). Harnesses pin cwd + NADANADA_EVIDIR;
# this module-wide guard is the regression test for the class.
_RESIDUE_GLOBS = ("nadanada-lpac-*", "nadanada-buy*")


def _evidence_residue_in_repo_root() -> set[str]:
    found: set[str] = set()
    for pattern in _RESIDUE_GLOBS:
        found.update(p.name for p in REPO_ROOT.glob(pattern) if p.is_dir())
    return found


@pytest.fixture(scope="module", autouse=True)
def _no_evidence_residue_in_repo_root():
    """Nothing in this module may leave an evidence dir in the repo root."""
    before = _evidence_residue_in_repo_root()
    yield
    new = _evidence_residue_in_repo_root() - before
    assert not new, (
        f"tests left nadanada evidence dirs in the repo root: {sorted(new)} "
        "— the harness must pin cwd and NADANADA_EVIDIR (#942)")


def _load_buy():
    """nadanada-buy.py has a dash in the name — load it via SourceFileLoader."""
    spec = importlib.util.spec_from_loader(
        "nadanada_buy", importlib.machinery.SourceFileLoader("nadanada_buy", str(BUY)))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------- fixtures
FAKE_CHECKOUT_ID = "00000000-0000-4000-8000-000000000000"
FAKE_BOLT11 = "lntest1fakeinvoiceplaceholder0000000000000000000000000000"
FAKE_CODE = "LPA:1$test-smdp.example$TEST-MATCHING-001"
FAKE_MANUAL = "1$test-smdp.example$TEST-MATCHING-001"


def _purchase_fixture():
    return {"success": True, "data": {
        "checkoutId": FAKE_CHECKOUT_ID, "productType": "esim",
        "bundleName": "fixed_1GB_7D_XX", "slug": "testland",
        "price": 0.94, "originalPrice": 0.99,
        "paymentHash": "00" * 32, "paymentRequest": FAKE_BOLT11,
        "expiresAt": "2026-01-01T00:00:00Z"}}


def _complete_fixture():
    return {"success": True, "data": {
        "iccid": "8900000000000000001", "orderReference": "ref-placeholder",
        "installationDetails": {"qrCode": FAKE_CODE, "manualCode": FAKE_MANUAL}}}


# ---------------------------------------------------------------- the buy tool
class TestBuyTool:
    def test_module_loads(self):
        mod = _load_buy()
        assert mod.BASE.endswith("/api/v2")

    def test_purchase_response_shape_extraction(self, monkeypatch, tmp_path, capsys):
        """The purchase call must surface checkoutId + paymentRequest + price,
        write the artifacts, and render the QR (qrencode shimmed + recorded)."""
        mod = _load_buy()
        calls = {"purchase": None}

        def fake_api(method, path, body=None):
            if path == "/esim/purchase":
                calls["purchase"] = (method, path, body)
                return _purchase_fixture()
            if path == "/esim/complete":
                return _complete_fixture()
            raise AssertionError(f"unexpected call {path}")

        monkeypatch.setattr(mod, "api", fake_api)
        monkeypatch.setattr(mod, "EVIDIR", tmp_path)
        monkeypatch.setattr(mod.sys, "argv", ["nadanada-buy.py", "--timeout-min", "1"])
        qr_inputs = []
        shim = tmp_path / "bin"; shim.mkdir()
        shim.joinpath("qrencode").write_text(
            "#!/bin/sh\n# record the bolt11 we were asked to render\necho \"$@\" >> " + str(tmp_path / "qr-inputs.txt") + "\n")
        shim.joinpath("qrencode").chmod(0o755)
        monkeypatch.setenv("PATH", str(shim) + ":" + __import__("os").environ["PATH"])

        # complete returns success on first poll -> the loop exits via payment
        monkeypatch.setattr(mod.time, "sleep", lambda s: None)
        rc = mod.main()
        out = capsys.readouterr().out
        assert rc == 0
        purchase = calls["purchase"]
        assert purchase is not None, "the purchase API call must have fired"
        assert purchase[0] == "POST"
        assert purchase[2]["paymentMethod"] == "lightning"
        assert FAKE_BOLT11 in out
        assert "8900000000000000001" in out
        assert FAKE_CODE in out
        # artifacts written
        assert json.loads((tmp_path / "purchase.json").read_text())["data"]["checkoutId"] == FAKE_CHECKOUT_ID
        assert (tmp_path / "invoice-bolt11.txt").read_text().startswith(FAKE_BOLT11)
        assert FAKE_CODE in (tmp_path / "activation-code.txt").read_text()
        # the QR render happened with the bolt11
        qr_log = (tmp_path / "qr-inputs.txt").read_text()
        assert FAKE_BOLT11 in qr_log

    def test_unpaid_poll_times_out(self, monkeypatch, tmp_path):
        """complete() returning non-success must NOT be treated as paid."""
        mod = _load_buy()

        def fake_api(method, path, body=None):
            if path == "/esim/purchase":
                return _purchase_fixture()
            return {"success": False, "error": "not paid yet"}

        monkeypatch.setattr(mod, "api", fake_api)
        monkeypatch.setattr(mod, "EVIDIR", tmp_path)
        monkeypatch.setattr(mod.sys, "argv", ["nadanada-buy.py", "--timeout-min", "0"])
        monkeypatch.setattr(mod.time, "time", lambda: 1e12)  # deadline always passed
        monkeypatch.setattr(mod.time, "sleep", lambda s: None)
        rc = mod.main()
        assert rc == 2  # timeout exit, NOT success

    def test_purchase_failure_aborts(self, monkeypatch, tmp_path):
        mod = _load_buy()
        monkeypatch.setattr(mod, "api", lambda m, p, b=None: {"success": False, "error": "bad bundle"})
        monkeypatch.setattr(mod, "EVIDIR", tmp_path)
        monkeypatch.setattr(mod.sys, "argv", ["nadanada-buy.py"])
        with pytest.raises(SystemExit) as e:
            mod.main()
        assert e.value.code == 1


# ---------------------------------------------------------------- the script logic
class TestActivationCodeParsing:
    """The bash cut -d'$' parser, exercised through the real script with
    everything else shimmed to abort-safe no-ops. The forms:
    LPA:1$smdp$mid  (user-facing),  1$smdp$mid  (raw §4.1)."""

    SCRIPT = TOOLS / "nadanada-provision-lpac.sh"

    def _run(self, code, tmp_path, evidence=None, cwd=None):
        # shims: everything the script calls before Phase 1 output
        shim = tmp_path / "bin"; shim.mkdir(exist_ok=True)
        for cmd in ("timeout", "ssh", "openssl", "getent", "nc", "docker"):
            shim.joinpath(cmd).write_text("#!/bin/sh\nexit 0\n")
            shim.joinpath(cmd).chmod(0o755)
        # The script writes its evidence bundle to NADANADA_EVIDIR and defaults
        # that to a cwd-relative dir. Pin BOTH, so nothing can land in the repo
        # root whatever pytest's own cwd is (#942). `evidence=None` deliberately
        # exercises the default — only test_default_evidence_dir_follows_cwd
        # may do that, and it pins cwd itself.
        env = {"PATH": f"{shim}:{__import__('os').environ['PATH']}",
               "HOME": str(tmp_path)}
        if evidence is not None:
            env["NADANADA_EVIDIR"] = str(evidence)
        r = subprocess.run(["bash", str(self.SCRIPT), code],
                           capture_output=True, text=True, env=env, timeout=20,
                           cwd=cwd or tmp_path)
        return r

    def test_lpa_prefix_form_parses(self, tmp_path):
        evidence = tmp_path / "evidence"
        r = self._run("LPA:1$test-smdp.example$TEST-MATCHING-001", tmp_path, evidence)
        assert "parsed OK: SM-DP+ = test-smdp.example" in r.stdout
        assert "ABORT: parse failed" not in r.stdout
        # the evidence bundle went where the harness said — never the cwd
        assert (evidence / "activation-code.txt").read_text().startswith(
            "smdp=test-smdp.example\n")
        assert (evidence / "run.log").exists()

    def test_raw_form_parses(self, tmp_path):
        r = self._run("1$test-smdp.example$TEST-MATCHING-001", tmp_path, tmp_path / "evidence")
        assert "parsed OK: SM-DP+ = test-smdp.example" in r.stdout

    def test_garbage_rejected(self, tmp_path):
        r = self._run("not-a-code", tmp_path, tmp_path / "evidence")
        # die() writes through tee >&2 — the abort message lands on stderr
        assert "not an activation code" in r.stderr + r.stdout
        assert "parsed OK" not in r.stderr + r.stdout

    def test_missing_matching_id_rejected(self, tmp_path):
        r = self._run("LPA:1$test-smdp.example", tmp_path, tmp_path / "evidence")
        assert "parse failed" in r.stderr + r.stdout

    def test_default_evidence_dir_follows_cwd(self, tmp_path):
        """With NADANADA_EVIDIR unset the script writes its evidence under the
        CURRENT DIRECTORY. This pins the production default (evidence stays
        where the operator ran the tool) AND the reason every harness must pin
        cwd: run from a repo root, this default is untracked residue."""
        run_here = tmp_path / "run-here"
        run_here.mkdir()
        r = self._run("LPA:1$test-smdp.example$TEST-MATCHING-001", tmp_path,
                      evidence=None, cwd=run_here)
        assert "parsed OK" in r.stdout
        created = sorted(p for p in run_here.iterdir() if p.is_dir())
        assert [p.name.rsplit("-", 2)[0] for p in created] == ["nadanada-lpac"]
        assert (created[0] / "activation-code.txt").exists()


class TestNotifCountBug:
    """Pin the '0 0' class: grep -c with no match exits 1, so
    `$(grep -c ... || echo 0)` yields TWO lines ("0\n0") and the [ -gt ]
    test explodes with 'integer expression expected'. The fixed script
    must produce a single integer. We test the exact fixed idiom."""

    SCRIPT = TOOLS / "nadanada-provision-lpac.sh"

    def test_notif_count_idiom_yields_one_integer(self, tmp_path):
        f = tmp_path / "list.json"
        f.write_text('{"type":"lpa","payload":{"code":0,"data":[]}}\n')
        r = subprocess.run(
            ["bash", "-c",
             'NOTIF_COUNT="$(grep -c \'"seq"\' ' + str(f) + ' 2>/dev/null || true)"; '
             'NOTIF_COUNT=${NOTIF_COUNT:-0}; echo "count=$NOTIF_COUNT"'],
            capture_output=True, text=True)
        # the || true variant (the fix) collapses to empty -> default 0
        assert "count=0" in r.stdout
        assert "integer expression" not in r.stderr


class TestGateZeroIccidDiff:
    """The Gate-0 verdict: a new ICCID present after but not before = success.
    This is the check that correctly said SUCCESS when the textual
    'DOWNLOAD FAILED' grep false-positived on the word 'error' in a
    successful JSON payload."""

    def _iccids(self, tmp_path, before, after):
        b, a = tmp_path / "before.txt", tmp_path / "after.txt"
        b.write_text("\n".join(f'"iccid":"{i}' for i in before) + "\n")
        a.write_text("\n".join(f'"iccid":"{i}' for i in after) + "\n")
        r = subprocess.run(
            ["bash", "-c", f'''
            BEFORE_ICCIDS="$(grep -oE '"iccid":"[0-9]+' {b} | sort -u)"
            AFTER_ICCIDS="$(grep -oE '"iccid":"[0-9]+' {a} | sort -u)"
            NEW_ICCID="$(comm -13 <(printf '%s\\n' "$BEFORE_ICCIDS") <(printf '%s\\n' "$AFTER_ICCIDS") | head -1 | grep -oE '[0-9]+')"
            echo "new=${{NEW_ICCID:-none}}"'''],
            capture_output=True, text=True)
        return r.stdout.strip()

    def test_new_profile_detected(self, tmp_path):
        out = self._iccids(tmp_path, ["8900000000000000001", "8900000000000000002"],
                           ["8900000000000000001", "8900000000000000002", "8900000000000000003"])
        assert "new=8900000000000000003" in out

    def test_no_change_no_new(self, tmp_path):
        out = self._iccids(tmp_path, ["8900000000000000001"], ["8900000000000000001"])
        assert "new=none" in out

    def test_removal_is_not_new(self, tmp_path):
        out = self._iccids(tmp_path, ["8900000000000000001", "8900000000000000002"],
                           ["8900000000000000001"])
        assert "new=none" in out


class TestEimOperationIdExtraction:
    """The eIM-path op-id: EnqueueResponse.operations[0].id is an INTEGER —
    the first draft used a UUID regex and non-existent endpoints. Pin the
    working extraction."""

    def test_integer_id_extracted(self):
        import json
        d = {"operations": [{"id": 42, "eid": "00" * 16,
                             "kind": "profile-download-trigger", "status": "pending"}]}
        out = subprocess.run(["python3", "-c",
                              f"import json;d=json.loads('''{json.dumps(d)}''');"
                              "ops=d.get('operations') or [];"
                              "print(ops[0]['id'] if ops else '')"],
                             capture_output=True, text=True).stdout.strip()
        assert out == "42"

    def test_short_integer_id_extracted(self):
        """The UUID-regex draft would MISS a short id like 7 — pin that the
        python extraction handles it."""
        import json
        d = {"operations": [{"id": 7, "status": "pending"}]}
        out = subprocess.run(["python3", "-c",
                              f"import json;d=json.loads('''{json.dumps(d)}''');"
                              "ops=d.get('operations') or [];"
                              "print(ops[0]['id'] if ops else '')"],
                             capture_output=True, text=True).stdout.strip()
        assert out == "7"


class TestOperationStatusEnum:
    """The eIM op-watch terminal states: 'done'/'failed' (NOT
    'ok'/'success'/'completed' — the first draft grepped for those and
    would never terminate)."""

    @pytest.mark.parametrize("status,expected", [
        ("pending", None), ("in-flight", None),
        ("done", "ok"), ("failed", "failed")])
    def test_case_mapping(self, status, expected):
        r = subprocess.run(["bash", "-c", f'''
            STATUS="{status}"
            FINAL=""
            case "$STATUS" in
              done)   FINAL=ok ;;
              failed) FINAL=failed ;;
            esac
            echo "${{FINAL:-pending}}"'''], capture_output=True, text=True)
        assert r.stdout.strip() == (expected or "pending")


# ---------------------------------------------------------------- the quota watcher
class TestQuotaWatcher:
    """The expiry math must come from the BUNDLE NAME (the top-up footgun:
    a hardcoded 7-day window silently breaks on a 30-day top-up)."""

    @staticmethod
    def _mod():
        spec = importlib.util.spec_from_loader(
            "nadanada_quota",
            importlib.machinery.SourceFileLoader(
                "nadanada_quota", str(TOOLS / "nadanada-quota.py")))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    @pytest.mark.parametrize("name,days", [
        ("esimc_1GB_7D_NO_V2", 7), ("esimc_5GB_30D_NO", 30),
        ("esimc_1GB_1D_X", 1), ("", 7), ("nadanada_global", 7)])
    def test_validity_from_bundle_name(self, name, days):
        mod = self._mod()
        assert mod.bundle_validity_days(name) == days

    def test_expiry_uses_bundle_validity(self, monkeypatch, capsys):
        """A 30-day bundle must expire 30 days after install, not 7.

        The install date is 15 days BEFORE now, so the fixture stays
        un-expired forever: the original hard-coded 2026-11-29 install
        time-bombed on 2026-12-30, when the bundle really had expired and
        main() rightly returned 3 ("expired") — the rc assert is part of
        the contract under test, not a crash check.
        """
        import datetime
        mod = self._mod()
        installed = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=15)
        ms = int(installed.timestamp() * 1000)
        fixture = {"data": {
            "iccid": "8900000000000000001", "profileStatus": "Installed",
            "firstInstalledDateTime": ms,
            "usageSummary": {"totalUsedQuantity": 0, "totalInitialQuantity": 10**9,
                             "totalRemainingQuantity": 10**9, "usagePercent": 0},
            "bundles": [{"name": "esimc_1GB_30D_TEST", "active": True,
                         "assignments": []}]}}
        monkeypatch.setattr(mod, "fetch", lambda iccid: fixture)
        monkeypatch.setattr(mod.sys, "argv", ["nadanada-quota.py",
                                              "--iccid", "8900000000000000001"])
        rc = mod.main()
        out = capsys.readouterr().out
        # 30 days after the install, NOT 7 (a 7-day read is 2026-12-06 in
        # the original fixture's terms) — computed from the same instant,
        # so it cannot drift.
        assert (installed + datetime.timedelta(days=30)).strftime("%Y-%m-%d") in out
        assert rc in (0, 1, 2)


class TestConsumptionRuleWording:
    """Operator-facing text must carry the consumption rule that was MEASURED,
    in both places an operator reads right after a failed run.

    The 2026-11-29 draft said "a failed install does NOT consume the code" and
    "retry freely". That holds only for failures BEFORE
    ``getBoundProfilePackage``: the 2026-12-01 probe of an order whose load
    had failed after the BPP fetch answered ``8.2.6/3.8`` — spent (conwrt
    #933) — while the vendor dashboard still showed the order as queued. An
    unconditional "not consumed" in the final RESULT line or the playbook is
    read exactly when it can cost a second purchase (conwrt #919).

    Source-text pins: the rule reaches the operator AS text, so the test
    asserts text — the stale phrases must not return, and the conditional rule
    must be present.
    """

    SCRIPT = TOOLS / "nadanada-provision-lpac.sh"
    PLAYBOOK = REPO_ROOT / "docs" / "nr7101" / "NADANADA-NR7101-PLAYBOOK.md"
    # The exact stale claims — NOT every "not consumed": the script's TLS
    # pre-check comment ("no ES9+ message is sent — the matching ID is NOT
    # consumed") is true and must stay sayable.
    STALE = ("install does NOT consume", "the code is NOT consumed",
             "retry freely", "transitions the SM-DP+ order to Installed",
             "CancelSession fires on err")

    def test_stale_unconditional_claims_are_gone(self):
        for path in (self.SCRIPT, self.PLAYBOOK):
            text = path.read_text()
            for stale in self.STALE:
                assert stale not in text, f"{path.name} still says {stale!r}"

    def test_final_result_line_carries_the_conditional_rule(self):
        lines = [ln for ln in self.SCRIPT.read_text().splitlines()
                 if "RESULT: $FINAL" in ln]
        assert len(lines) == 1, "exactly one final RESULT line"
        assert "getBoundProfilePackage" in lines[0]
        assert "assume spent" in lines[0]

    def test_playbook_states_the_rule_and_its_evidence(self):
        doc = self.PLAYBOOK.read_text()
        assert "getBoundProfilePackage" in doc
        assert "assume spent" in doc
        assert "#933" in doc  # the probe that disproved the broad claim


class TestOfflineReplayWording:
    """What the docs say ``profile download -b`` reports must match lpac.

    Until 2026-12-04 two documents said a synthetic package "reports the
    card's actual rejection stage" and that a malformed input proves the run
    "reaches the card". Both read one artifact: a file lpac cannot parse
    leaves the zero-initialised result in place, and ``0`` is
    ``INITIALISE_SECURE_CHANNEL`` with reason ``0`` (no name) — while
    nothing is sent to the card. A week of such runs was read as a card
    latch on the strength of it (conwrt #912, #919; measured on an ECP eUICC).

    Source-text pins, like the consumption rule above.
    """

    REPLAY = REPO_ROOT / "docs" / "nr7101" / "OFFLINE-BPP-REPLAY.md"
    ORDER = REPO_ROOT / "docs" / "nr7101" / "ESIM-ORDER-SAFETY-AND-REPLAY.md"
    PLAYBOOK = REPO_ROOT / "docs" / "nr7101" / "NADANADA-NR7101-PLAYBOOK.md"

    # whitespace-normalised, so re-wrapping a paragraph does not dodge the pin
    STALE = {
        REPLAY: [
            "It reaches the card.** Verified with a deliberately malformed input",
            "Debug the load offline with `-b`.",
            "kill -9 $P",
        ],
        ORDER: [
            "replay as often as needed",
            "reports the card's actual rejection stage",
            "names the card's actual rejection stage",
            "the order SURVIVES (the gate)",
            "kill -9 the process after `getBoundProfilePackage` returns",
        ],
        PLAYBOOK: [
            "A single `authenticateClient` with that matching ID fetches no BPP",
            "| the MSS bug |",
            "orphaned APDU channel",
            "a latched load session survives reads",
        ],
    }
    REQUIRED = {
        REPLAY: [
            "nothing was sent to the card",
            "**direct child** of `BF36`",
            "A captured package is bound to one card session",
            "Correction (2026-12-04)",
        ],
        ORDER: ["assume the order spent", "Never `kill -9`"],
        PLAYBOOK: ["stops before `getBoundProfilePackage`", "is NOT that check"],
    }

    # sha256 of the four probe files as they ran on the card (2026-12-04):
    # garbage, zeros184, plausible184, plausible400
    MEASURED = {
        "garbage.b64": "cbef43dab9356b53457ad3b403ba45a26fe64351dcc392948c523d8931c5c347",
        "zeros184.b64": "572bf9ed5e55b061a3b9666a398475de79ae518aa3507130be1314264bbf8867",
        "plausible184.b64": "2c3a82ac1dc236e0148b407c37380bdfadcfd133dad3ae5eb3c1d8e7596f99f1",
        "plausible400.b64": "d9bf60a7b5e56fd02a84c9e8bab95ed959243d8794241d00a9e1469d86d3bc81",
    }

    @staticmethod
    def _norm(path):
        return " ".join(path.read_text().split())

    @pytest.mark.parametrize("path", [REPLAY, ORDER, PLAYBOOK], ids=lambda p: p.name)
    def test_stale_readings_are_gone(self, path):
        text = self._norm(path)
        for stale in self.STALE[path]:
            assert stale not in text, f"{path.name} still says {stale!r}"

    @pytest.mark.parametrize("path", [REPLAY, ORDER, PLAYBOOK], ids=lambda p: p.name)
    def test_corrected_readings_are_present(self, path):
        text = self._norm(path)
        for phrase in self.REQUIRED[path]:
            assert phrase in text, f"{path.name} lost {phrase!r}"

    def test_probe_generator_matches_the_files_that_ran_on_the_card(self, tmp_path):
        """The snippet in the doc must stay runnable and reproduce the exact
        inputs behind the result table — not a near copy of them."""
        doc = self.REPLAY.read_text()
        blocks = re.findall(r"```sh\n(.*?)\n```", doc, flags=re.S)
        scripts = [b for b in blocks if "import base64" in b and "def tlv" in b]
        assert len(scripts) == 1, "exactly one probe generator in the doc"
        heredoc = re.search(r"<<'PY'\n(.*?)\nPY(?:\n|$)", scripts[0], flags=re.S)
        assert heredoc, "the generator is a <<'PY' heredoc"
        body = heredoc.group(1) + "\n"
        cwd = Path.cwd()
        try:
            os.chdir(tmp_path)
            exec(compile(body, str(self.REPLAY), "exec"), {"__name__": "__main__"})
        finally:
            os.chdir(cwd)
        produced = sorted(p.name for p in tmp_path.iterdir())
        assert produced == sorted(self.MEASURED)
        for name, digest in self.MEASURED.items():
            assert hashlib.sha256((tmp_path / name).read_bytes()).hexdigest() == digest, name


class TestAtPortWording:
    """What the docs say about the AT port on a wwand unit must match what
    was measured on 2026-12-04 (conwrt #977).

    lpac and wwand share ``/dev/ttyUSB2``. A session that overlaps a daemon
    poll starves for its whole 30 s deadline and, if it had already sent its
    MANAGE CHANNEL open, leaks that channel; two leaks and every open answers
    ``6A81``. Until that evening rung 1 of the recovery ladder was
    ``AT+CCHC``, which this modem does not have, and the ``at`` driver was
    named as the cause of a replication's failed load with no status word
    captured.

    Source-text pins, whitespace-normalised, like the classes above.
    """

    PLAYBOOK = REPO_ROOT / "docs" / "NR7101-ESIM-PLAYBOOK.md"
    NADANADA = REPO_ROOT / "docs" / "nr7101" / "NADANADA-NR7101-PLAYBOOK.md"
    REPLAY = REPO_ROOT / "docs" / "nr7101" / "OFFLINE-BPP-REPLAY.md"
    MEASUREMENTS = REPO_ROOT / "docs" / "nr7101" / "ESIM-TRANSPORT-MEASUREMENTS.md"

    CLOSE = '`AT+CSIM=10,"0070800NN00"`'

    STALE = {
        PLAYBOOK: [
            "A replication using `at` for the same install",
            "the RG502Q's CGLA path is not the verified carrier for those blocks",
            "1. `AT+CCHC=<n>` — close an orphaned logical channel",
            "Recovery: the SIM slot toggle (slot 2",
        ],
        REPLAY: ["# 0. one owner of the modem, ports free"],
    }
    REQUIRED = {
        PLAYBOOK: [
            CLOSE,
            "ONE reader per AT port (#977)",
            "it leaks that channel",
            "Close only the ids lpac opened",
            "not live-verified here",
            "**Withdrawn.**",
        ],
        NADANADA: [
            CLOSE,
            "`6A81` at every MANAGE CHANNEL open",
            "leaked logical channels",
            "never in a loop",
        ],
        REPLAY: ["no lpac, no uqmi, no other AT reader", "leaks that channel"],
        MEASUREMENTS: ["Second cause, same state", CLOSE, "0.129 s", "0.119 s"],
    }

    @staticmethod
    def _norm(path):
        return " ".join(path.read_text().split())

    @pytest.mark.parametrize("path", sorted(STALE), ids=lambda p: p.name)
    def test_stale_readings_are_gone(self, path):
        text = self._norm(path)
        for stale in self.STALE[path]:
            assert stale not in text, f"{path.name} still says {stale!r}"

    @pytest.mark.parametrize("path", sorted(REQUIRED), ids=lambda p: p.name)
    def test_measured_readings_are_present(self, path):
        text = self._norm(path)
        for phrase in self.REQUIRED[path]:
            assert phrase in text, f"{path.name} lost {phrase!r}"

    def test_the_close_line_is_a_manage_channel_close(self):
        """``0070800NN00``: CLA 00, INS 70 (MANAGE CHANNEL), P1 80 (close), P2
        the channel, Lc 00 — the line that ran on the card for channels 3 and
        2. Pinned so the repair cannot drift into an open (P1 00) or another
        channel's close."""
        for channel in (2, 3):
            apdu = bytes.fromhex(f"007080{channel:02d}00")
            assert len(apdu) == 5
            assert apdu[:3] == b"\x00\x70\x80"
            assert apdu[3] == channel
            assert apdu[4:] == b"\x00"
        for path in (self.PLAYBOOK, self.NADANADA, self.MEASUREMENTS, self.REPLAY):
            assert self.CLOSE in self._norm(path), path.name
