"""Pre-flight gate for any eSIM profile download.

Every check in this module exists because a specific mistake was made at least
once on real hardware. The module is deliberately PURE: it reads facts and
returns verdicts, it never touches a modem, never sends an APDU and never
contacts an SM-DP+. Callers gather the facts, the gate decides.

The failures this encodes, each of which costs either a paid activation code or
an undiagnosable run:

1. Using the AT+CGLA backend (``LPAC_APDU=at``) for the download. Reads succeed
   on it, so the mistake is invisible until the paid step. The proven install
   carrier is ``at_csim`` (AT+CSIM) with uppercase AT hex payloads.
2. Downloading with neither debug switch set, so a failed load reports only
   ``unknown,unknown`` and the attempt is spent without a diagnosis.
3. Believing a release bundle is complete because ``lpac version`` runs. A
   bundle can ship dangling sonames or omit ``libatomic.so.1`` and still answer
   ``version``; only the curl driver's own load proves HTTP works.
4. Treating successful reads as proof that the card's load session is clean. It
   is not. The session latch is invisible to reads and is only cleared by a card
   cold reset.
5. Trusting a documented gate command that does not exist in the installed
   binary (``--uim-switch-slot`` was never a uqmi verb).
6. Believing a fetched BPP leaves the order retryable.
7. Downloading from a unit whose path to the SM-DP+ cannot answer. A unit with
   no installed profile has no WAN, so on-router HTTPS cannot reach a production
   DP; and a relay that speaks the wrong protocol parses but never replies. Both
   surface as ``es9p_initiate_authentication: HTTP transport failed``, which
   reads like a server fault and is really a prerequisite the operator skipped.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

# The only backend a download may use. AT+CGLA mangles a 255-byte STORE DATA
# block into a ~530-character command line; reads survive it, the load does not.
REQUIRED_APDU_BACKEND = "at_csim"
REQUIRED_AT_HEX = "UPPER"

# Both must be set ON THE ROUTER. They do not cross ssh.
REQUIRED_DEBUG_ENV = ("LPAC_APDU_DEBUG", "LPAC_DEBUG_ES10B")

# The card cold-reset verbs that DO exist in stock feeds/base uqmi. A slot
# SWITCH is a wwand QMI operation (message 0x0046), not a uqmi CLI verb.
CARD_RESET_VERBS = ("--uim-power-off", "--uim-power-on")


@dataclass
class GateResult:
    """Outcome of one gate. ``ok`` is the only thing a caller may act on."""

    name: str
    ok: bool
    detail: str
    blocking: bool = True

    def __str__(self) -> str:  # pragma: no cover - formatting only
        mark = "PASS" if self.ok else ("FAIL" if self.blocking else "WARN")
        return f"[{mark}] {self.name}: {self.detail}"


@dataclass
class GateReport:
    results: list[GateResult] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True only when no blocking gate failed."""
        return all(r.ok for r in self.results if r.blocking)

    @property
    def blockers(self) -> list[GateResult]:
        return [r for r in self.results if r.blocking and not r.ok]

    def require(self) -> None:
        """Raise if any blocking gate failed. Callers MUST call this before
        spending an activation code."""
        if not self.ok:
            lines = "\n".join(str(r) for r in self.blockers)
            raise DownloadNotReady(
                "refusing to spend an activation code; blocking gate(s) failed:\n"
                + lines
            )


class DownloadNotReady(RuntimeError):
    """Raised when a blocking pre-flight gate failed."""


def check_backend(env: dict[str, str]) -> GateResult:
    """The download must use AT+CSIM with uppercase hex payloads."""
    backend = (env.get("LPAC_APDU") or "").strip()
    hexmode = (env.get("LPAC_APDU_AT_HEX") or "").strip().upper()
    if backend == REQUIRED_APDU_BACKEND and hexmode == REQUIRED_AT_HEX:
        return GateResult("backend", True, f"{backend} + hex={hexmode}")
    return GateResult(
        "backend",
        False,
        f"have LPAC_APDU={backend or '<unset>'} "
        f"LPAC_APDU_AT_HEX={hexmode or '<unset>'}; "
        f"a download requires {REQUIRED_APDU_BACKEND} + hex={REQUIRED_AT_HEX} "
        f"(reads pass on 'at', the load does not)",
    )


def check_diagnostics(env: dict[str, str]) -> GateResult:
    """Both debug switches must be present, else a failure is undiagnosable."""
    missing = [k for k in REQUIRED_DEBUG_ENV if not (env.get(k) or "").strip()]
    if not missing:
        return GateResult("diagnostics", True, "both debug switches set")
    return GateResult(
        "diagnostics",
        False,
        f"missing on the router: {', '.join(missing)} — without them a failed "
        f"load reports only unknown,unknown and the code is spent blind",
    )


def check_bundle_loaded(
    driver_preload_rc: int | None,
    missing_sonames: list[str] | None,
    preload_is_discriminating: bool = True,
    binary_runs: bool | None = None,
) -> GateResult:
    """The stack must actually run: rc 0, no unresolved sonames, binary works.

    ``lpac version`` answering is NOT evidence — a bundle with dangling
    libcurl/nghttp2 symlinks or a missing libatomic.so.1 can still print a
    version.

    ``preload_is_discriminating`` exists because ``LD_PRELOAD=<driver> /bin/true``
    is NOT a working check on musl: preloading a **nonexistent** file also
    returns 0, so the gate can never fail. Callers must prove the mechanism can
    report a failure (positive control) before trusting a pass; until then the
    result is rejected as unmeasurable.
    """
    if driver_preload_rc is None:
        # The LD_PRELOAD path was not used. That is legitimate when the caller
        # measured the closure a different, sound way — `ldd` on the driver does
        # report unresolved sonames, and unlike LD_PRELOAD it CAN report failure
        # on this image (busybox re-execs; musl-ld ignores LD_PRELOAD, so a bogus
        # .so also returns 0). Require the ldd measurement to be present, and
        # keep refusing when neither measurement exists.
        if binary_runs is None and missing_sonames is None:
            return GateResult(
                "bundle",
                False,
                "driver load not measured (neither LD_PRELOAD nor ldd produced a result)",
            )
        if binary_runs is None:
            return GateResult(
                "bundle", False, "lpac binary not exercised — build may still be unloadable"
            )
        if not binary_runs:
            return GateResult("bundle", False, "lpac binary fails to run")
        if missing_sonames is None:
            return GateResult("bundle", False, "dependency closure not measured")
        if missing_sonames:
            return GateResult(
                "bundle",
                False,
                "unresolved sonames: " + ", ".join(sorted(set(missing_sonames))),
            )
        return GateResult(
            "bundle", True, "binary runs, ldd closure complete (0 unresolved sonames)"
        )
    if not preload_is_discriminating:
        return GateResult(
            "bundle",
            False,
            "LD_PRELOAD cannot report a failed load on this build, so a rc=0 "
            "result is not evidence — use the run-the-binary check instead",
        )
    if binary_runs is None:
        return GateResult(
            "bundle",
            False,
            "lpac binary not exercised — build may still be unloadable",
        )
    if not binary_runs:
        return GateResult("bundle", False, "lpac binary fails to run")
    if driver_preload_rc != 0:
        return GateResult(
            "bundle", False, f"curl driver failed to preload (rc {driver_preload_rc})"
        )
    if missing_sonames is None:
        return GateResult("bundle", False, "dependency closure not measured")
    if missing_sonames:
        return GateResult(
            "bundle",
            False,
            "unresolved sonames: " + ", ".join(sorted(set(missing_sonames))),
        )
    return GateResult(
        "bundle", True, "binary runs, driver loads, no unresolved sonames"
    )


def check_cold_reset(
    state_before: str | None,
    state_during_off: str | None,
    state_after: str | None,
) -> GateResult:
    """A card cold reset is only proven if the card was observed GONE between
    off and on. Without that observation, "ready" proves nothing: the command
    may have been a no-op on the wrong slot.

    Only parsed uqmi objects are accepted: ready application state, then an
    empty object, then ready again. Callers must also verify query statuses.
    This pure predicate does not authenticate evidence or authorize an install.
    """
    def parse(value: str | None) -> dict | None:
        try:
            parsed = json.loads(value) if isinstance(value, str) else None
        except (ValueError, TypeError):
            return None
        return parsed if isinstance(parsed, dict) else None

    before, during, after = map(parse, (state_before, state_during_off, state_after))
    if before is None or after is None:
        return GateResult(
            "cold_reset", False, "SIM state not sampled before and after"
        )
    if before.get("card_application_state") != "ready" or "error" in before:
        return GateResult(
            "cold_reset",
            False,
            f"card not ready at baseline ({state_before.strip()[:60]})",
        )
    if during is None:
        return GateResult(
            "cold_reset",
            False,
            "card state not sampled while powered off — the power-off is "
            "unproven; reads working does not show the load session is clean",
        )
    if during != {}:
        return GateResult(
            "cold_reset",
            False,
            "card still reported ready while powered off — wrong slot or a "
            "no-op, not a reset",
        )
    if after.get("card_application_state") != "ready" or "error" in after:
        return GateResult(
            "cold_reset",
            False,
            f"card did not return to ready ({state_after.strip()[:60]})",
        )
    return GateResult(
        "cold_reset", True, "state sequence matches; query provenance must be verified by caller"
    )


def check_gate_verb_exists(help_text: str, verb: str) -> GateResult:
    """Verify a documented gate command exists in the installed build.

    A checklist naming a verb the binary does not have turns a required
    recovery step into a silent nothing.
    """
    if verb in help_text:
        return GateResult(f"verb:{verb}", True, "present in installed build")
    return GateResult(
        f"verb:{verb}",
        False,
        f"{verb} absent from the installed build's usage — the documented gate "
        f"cannot run here",
    )


def check_smdp_reachable(
    relay_present: bool,
    relay_protocol_ok: bool,
    dp_probe_rc: int | None,
    dp_probe_detail: str = "",
    *,
    relay_side: str = "host",
) -> GateResult:
    """The SM-DP+ must be reachable by the path lpac will actually use.

    HARD RULE, and the one that cost a live attempt: a unit with no installed
    profile has no WAN, so on-router HTTPS to an SM-DP+ cannot work. The failure
    surfaces as `es9p_initiate_authentication: HTTP transport failed` — which
    reads like a server problem but is a *prerequisite* problem. `initiate_authentication`
    is before the BPP exists, so the code is not consumed, but the attempt still
    wastes a paid authorisation's freshness and teaches nothing.

    This gate is checked BEFORE the cold reset and long before the download. A
    transport that cannot answer must block here, not at the DP.

    WHERE THE RELAY RUNS — this is the part I got wrong first.
    The reference implementation (tools/nadanada/esim-http-relay/relay.py) is
    HOST-side: it runs lpac ON the router over ssh with `LPAC_HTTP=stdio` and
    serves the HTTP requests from the operator's machine, which has the WAN.
    A gate that looks for a relay FILE ON THE ROUTER therefore fails on a
    perfectly working setup — measured: the host-side relay completed
    initiateAuthentication -> 200 and authenticateClient -> 200 while this gate
    still reported "no HTTP relay in the path".

    So the relay is a *side* (host or router), and the probe must be run from
    the side that will actually make the request.

    Three things must hold, and each was wrong at some point:
      * a relay exists in the path, on the side that has the WAN (normally the
        host: the router cannot do it alone without an installed profile);
      * the relay speaks lpac's real stdio protocol, `{"type":"http",
        "payload":{"url","tx","headers"}}` -> `{"rcode","rx"}` — a relay with
        base64 keys and different field names parses but never replies, and
        lpac reports exactly the same "HTTP transport failed";
      * the DP answered *something* when probed through that path. A TLS error,
        a CA rejection or a timeout is not a pass. An HTTP status of any kind
        (including 403) proves reachability; a transport exception does not.
    """
    if not relay_present:
        where = "on the router" if relay_side == "router" else "on the host"
        return GateResult(
            "smdp",
            False,
            f"no HTTP relay {where} — a unit with no installed profile has no "
            "WAN, so the request has to be relayed from a machine that does; "
            "the reference relay runs on the host and drives lpac over ssh",
        )
    if not relay_protocol_ok:
        return GateResult(
            "smdp",
            False,
            "relay does not speak lpac's stdio protocol "
            '({"type":"http","payload":{"url","tx","headers"}} -> {"rcode","rx"}); '
            "it would parse and then never reply",
        )
    if dp_probe_rc is None:
        return GateResult(
            "smdp",
            False,
            "SM-DP+ was not probed — reachability is unproven, and this is the "
            "gate that must not be assumed",
        )
    # rc 0 means "an HTTP status came back", whatever it was. 403 from a
    # production DP is the normal answer to a bare GET and proves the path.
    if dp_probe_rc != 0:
        return GateResult(
            "smdp",
            False,
            f"SM-DP+ probe failed (rc={dp_probe_rc}){': ' + dp_probe_detail if dp_probe_detail else ''}"
            " — a TLS/CA/timeout error is not reachability",
        )
    return GateResult(
        "smdp",
        True,
        f"DP answered through the {relay_side}-side relay path"
        f"{': ' + dp_probe_detail if dp_probe_detail else ''}",
    )


def evaluate_download_gate(
    *,
    env: dict[str, str],
    driver_preload_rc: int | None,
    missing_sonames: list[str] | None,
    sim_state_before: str | None,
    preload_is_discriminating: bool = True,
    binary_runs: bool | None = None,
    sim_state_powered_off: str | None,
    sim_state_after: str | None,
    uqmi_help: str,
    relay_present: bool,
    relay_protocol_ok: bool,
    dp_probe_rc: int | None,
    dp_probe_detail: str = "",
    relay_side: str = "host",
) -> GateReport:
    """Full pre-flight for a paid download. Callers must call ``require()``."""
    report = GateReport()
    report.results.append(check_backend(env))
    report.results.append(check_diagnostics(env))
    report.results.append(
        check_bundle_loaded(
            driver_preload_rc,
            missing_sonames,
            preload_is_discriminating=preload_is_discriminating,
            binary_runs=binary_runs,
        )
    )
    # Reachability comes before the card work: if the path to the DP cannot
    # answer, nothing later matters and no code should be touched.
    report.results.append(
        check_smdp_reachable(
            relay_present, relay_protocol_ok, dp_probe_rc, dp_probe_detail,
            relay_side=relay_side,
        )
    )
    for verb in CARD_RESET_VERBS:
        report.results.append(check_gate_verb_exists(uqmi_help, verb))
    report.results.append(
        check_cold_reset(sim_state_before, sim_state_powered_off, sim_state_after)
    )
    return report