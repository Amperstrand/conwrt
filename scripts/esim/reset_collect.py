"""Attempt-scoped cold-reset collection for the eSIM download gate.

WHY THIS EXISTS
---------------
`check_cold_reset()` in `download_gate.py` is a pure predicate: it wants three
*uqmi* samples (ready -> gone -> ready) and refuses to accept a file it did not
produce. `scripts/esim-preflight.py` therefore hardcodes `None` for all three
and always reports BLOCKED. Correct — but it means the gate can never pass,
which makes it useless as a pre-flight and pushes an operator to ignore it.

This module produces that evidence *in the same invocation that consumes it*,
so the three properties the gate needs hold by construction:

  * **attempt-scoped** — the samples are taken now, not read from a file that
    might be days old;
  * **target-scoped** — bound to the boot id of the unit that produced them, so
    evidence from another unit (or the same unit before a reboot) cannot be
    replayed;
  * **observed, not assumed** — every step's exit status is checked, and the
    card being *gone* while powered off is the thing that proves the power-off
    was real. A card that still reports `ready` means wrong slot or a no-op.

MUTATING: this power-cycles the SIM. It is never implicit. The CLI requires
`--collect-cold-reset`, and it takes no activation code, writes no profile and
performs no download.

SAFETY NOTES (each one paid for on real hardware)
-------------------------------------------------
* `--uim-slot` is the **QMI/logical** slot number. AT numbers the *physical*
  slot; the same card is 2 to `AT+QUIMSLOT` and 1 to `uqmi`. Powering off the
  wrong namespace toggles the other card.
* A `uqmi` query that errors must not be mistaken for "card gone". An error is
  an *unknown*, and unknown is not evidence.
* The card takes seconds to come back; polling with a bounded timeout is
  required and a timeout is a failure, not a "probably fine".
"""

from __future__ import annotations

import json
import shlex
import time
from dataclasses import dataclass, field
from typing import Callable, Protocol


class Runner(Protocol):
    """Minimal ssh surface: run a command, return (rc, stdout)."""

    def __call__(self, command: str) -> tuple[int, str]: ...


# Answers the gates' `qmi_owners`: "free\n", "held\n<holder>...", or
# "unknown\n<reason>". A cold reset is only attempted on the literal answer
# "free" — one reader per QMI control device (conwrt#970).
OwnersCheck = Callable[[], str]

# Used when a caller passes no check. None means no scan is available, which is
# never "free".
_DEFAULT_OWNERS: OwnersCheck | None = None


@dataclass
class ColdResetEvidence:
    """The three samples the gate consumes, plus provenance."""

    before: str | None = None
    during_off: str | None = None
    after: str | None = None
    boot_id: str | None = None
    collected_at: float = 0.0
    steps: list[dict] = field(default_factory=list)
    error: str | None = None

    def as_gate_inputs(self) -> dict:
        """Shape expected by `evaluate_download_gate(**facts)`."""
        return {
            "sim_state_before": self.before,
            "sim_state_powered_off": self.during_off,
            "sim_state_after": self.after,
        }

    @property
    def ok(self) -> bool:
        return (
            self.error is None
            and self.before is not None
            and self.during_off is not None
            and self.after is not None
        )


def _uqmi_base(wdm: str, slot: int) -> str:
    return f"uqmi -t 20000 -d {shlex.quote(wdm)} --uim-slot={slot}"


def _sample(runner: Runner, wdm: str, slot: int) -> tuple[int, str]:
    """One `--uim-get-sim-state` read. Returns (rc, stdout)."""
    rc, out = runner(f"{_uqmi_base(wdm, slot)} --uim-get-sim-state 2>&1")
    return rc, out.strip()


def _is_ready(sample: str) -> bool:
    """True only for a successful, parsed, ready card.

    A failed or unparseable query is NOT ready and NOT gone — it is unknown.
    Conflating the two is how an error becomes false evidence of a reset.
    """
    try:
        parsed = json.loads(sample)
    except (ValueError, TypeError):
        return False
    if not isinstance(parsed, dict):
        return False
    if "error" in parsed:
        return False
    return parsed.get("card_application_state") == "ready"


def _is_gone(sample: str) -> bool:
    """True only for a successful query returning an empty object.

    `{}` is what uqmi prints when the slot holds no active card. Anything else —
    including an error object — is not proof the card is gone.
    """
    try:
        parsed = json.loads(sample)
    except (ValueError, TypeError):
        return False
    return isinstance(parsed, dict) and parsed == {}


def collect_cold_reset(
    runner: Runner,
    wdm: str = "/dev/cdc-wdm0",
    slot: int = 1,
    settle_s: int = 5,
    return_timeout_s: int = 60,
    poll_s: int = 5,
    now: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    owners: OwnersCheck | None = None,
) -> ColdResetEvidence:
    """Perform and observe a cold reset, returning gate-ready evidence.

    Returns evidence with `.error` set (and samples possibly None) on any
    failure. Never raises for an operational failure — the caller wants a
    verdict, not an exception.

    Nothing touches the QMI device until the holder scan answers "free": the
    check passed as `owners`, else the module's `_DEFAULT_OWNERS`. Without a
    scan the device counts as not free.
    """
    ev = ColdResetEvidence(collected_at=now())

    # One reader per QMI control device (#970): uqmi and a daemon such as wwand
    # both open the device directly, and the driver hands each reply to whichever
    # reader reads first. Held, unknown or missing scan all stop here, before
    # anything is sent to the unit.
    check = owners if owners is not None else _DEFAULT_OWNERS
    answer = (check() if check is not None else "unknown\nno holder scan was provided").strip()
    ev.steps.append({"step": "qmi_owners", "rc": 0, "value": answer[:160]})
    if answer.splitlines()[:1] != ["free"]:
        ev.error = f"uqmi not run — {wdm} is not known to be free: {answer[:120] or 'empty answer'}"
        return ev

    # Bind to this unit's boot, so the samples cannot be replayed later.
    rc, boot = runner("cat /proc/sys/kernel/random/boot_id 2>/dev/null")
    ev.boot_id = boot.strip() or None
    ev.steps.append({"step": "boot_id", "rc": rc, "value": ev.boot_id})
    if rc != 0 or not ev.boot_id:
        ev.error = "could not read boot_id — evidence would not be target-scoped"
        return ev

    rc, before = _sample(runner, wdm, slot)
    ev.before = before
    ev.steps.append({"step": "sample_before", "rc": rc, "value": before})
    if rc != 0 or not _is_ready(before):
        ev.error = f"card not ready at baseline (rc={rc}, {before[:80]})"
        return ev

    rc, out = runner(f"{_uqmi_base(wdm, slot)} --uim-power-off 2>&1")
    ev.steps.append({"step": "power_off", "rc": rc, "value": out.strip()[:120]})
    if rc != 0:
        ev.error = f"power-off rejected (rc={rc}, {out.strip()[:120]})"
        return ev

    sleep(settle_s)

    rc, during = _sample(runner, wdm, slot)
    ev.during_off = during
    ev.steps.append({"step": "sample_off", "rc": rc, "value": during})
    if rc != 0:
        # An unreadable state while off is unknown, not proof of absence.
        ev.error = f"could not sample while powered off (rc={rc}) — power-off unproven"
        return ev
    if not _is_gone(during):
        ev.error = (
            f"card still present while powered off ({during[:80]}) — "
            "wrong slot or a no-op, not a reset"
        )
        # Try to leave the card powered, then stop.
        runner(f"{_uqmi_base(wdm, slot)} --uim-power-on 2>&1")
        return ev

    rc, out = runner(f"{_uqmi_base(wdm, slot)} --uim-power-on 2>&1")
    ev.steps.append({"step": "power_on", "rc": rc, "value": out.strip()[:120]})
    if rc != 0:
        ev.error = f"power-on rejected (rc={rc}, {out.strip()[:120]})"
        return ev

    deadline = now() + return_timeout_s
    after = None
    while now() < deadline:
        sleep(poll_s)
        rc, sample = _sample(runner, wdm, slot)
        ev.steps.append({"step": "sample_after", "rc": rc, "value": sample})
        if rc == 0 and _is_ready(sample):
            after = sample
            break
    if after is None:
        ev.error = (
            f"card did not return to ready within {return_timeout_s}s — "
            "reboot the router (the modem re-powers the UIM at boot)"
        )
        return ev

    ev.after = after
    return ev
