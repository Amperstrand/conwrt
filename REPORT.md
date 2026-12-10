# PR957 bounded recovery report

## Changed
- `scripts/esim/download_gate.py`
  - `check_cold_reset` now parses JSON objects and requires exact
    `card_application_state == "ready"` before/after and exactly `{}` during
    power-off. Substrings like `not ready`, error text, empty output, lists and
    null no longer satisfy any phase.
  - `check_bundle_loaded` treats `missing_sonames=None` (unmeasured closure)
    as blocking.
  - Detail text no longer claims the gate proves a reset is safe; provenance
    must be verified by the caller.
- `scripts/esim-preflight.py`
  - Failed SSH probe (rc != 0) discards all output; no fact is salvaged.
  - Statuses read from single anchored `binary_rc`/`ldd_rc`/`control_rc`/
    `preload_rc` lines; missing or ambiguous status => `None` => blocking.
    ldd failure => closure unmeasured => blocking.
  - `uqmi --help` failure yields empty help (verbs fail closed).
  - External `--g3-state` file is no longer read; `sim_state_*` are always
    `None`, so readiness authorization is disabled. Exit 0 is not reachable
    for cold-reset evidence until an owned, target/boot/attempt-bound
    measurement exists.
- `scripts/esim/runbook.sh` g3: query status checked (not piped through `tr`),
  exact ready match, state file written as compact JSON (advisory only).
- `tests/test_esim_preflight_fail_closed.py`: 20 offline regressions.

## Verified
- RED before fix: 20 failed, 28 passed (`reports/reviews/pr957-red.log`).
- GREEN: 48 passed (`test_download_gate.py` + new file).
- `ruff --config pyproject.toml` clean; `sh -n` and `shellcheck -S warning`
  clean on runbook.

## Limits
- No SSH, router, modem, APDU, reset, install or paid operation was run.
- The gate does not prove install safety; it only fails closed on unknown
  measurements and no longer authorizes readiness from external state.

## Remaining (out of this scope)
- Runbook paid pipeline `rsh | tee | tail` still loses the paid step's status.
- No owned live cold-reset collector bound to host/boot/attempt; until it
  exists the CLI always reports BLOCKED.
- Non-discriminating-preload (musl) path still rejects even with a working
  binary probe; no discriminating replacement.
- Secrets/redaction, `/tmp/tmo`, `/usr/lib/lpac` layout, and #968 findings
  untouched.
