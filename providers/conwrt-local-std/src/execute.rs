//! Plan execution over the SSH provider: render → apply → verify.
//!
//! Safety shape (AGENTS.md): the whole plan renders as **one** script and
//! runs in a single exec; verification is a separate, read-only pass whose
//! results are reported per check. Callers are expected to have confirmed
//! the device's OpenWrt identity (fingerprint) before applying — the CLI
//! layer enforces that gate.
//!
//! Deadman/recovery window (#555): a plan that restarts networking —
//! or wireless, on a unit managed over one of its radios (#1356) — can
//! sever the SSH channel mid-script (`/etc/init.d/network restart` inside
//! the single `sh -s` exec), leaving the plan half-applied and the
//! executor with no feedback path. For those plans the executor arms a
//! DEVICE-SIDE deadman before the first mutation: uci snapshots of every
//! config the plan commits, plus a detached revert script that restores
//! the snapshots and restarts networking again if the window expires
//! without a cancel. The cancel is sent by the executor once the apply
//! is verified good — and must be CONFIRMED by the device (an
//! unconfirmed cancel is a pending revert, never a success); a
//! channel-losing apply instead enters a bounded
//! reconnect-and-verify loop (`apply_plan_with_recovery`) so the
//! no-feedback period is bounded and the recovery entry is defined.

use std::future::Future;
use std::time::Duration;

use conwrt_core::plan::{Plan, VerificationCheck};

// The deadman machinery is device-side SCRIPT generation — it lives in
// conwrt-core now, beside render_shell, so every apply renderer (SSH
// executor, provision.v1 envelope builder) seals the same guarded
// lifecycle. Re-exported here for the historical paths.
pub use conwrt_core::plan::{
    DEADMAN_DIR, DEADMAN_WINDOW_ENV, deadman_cancel_cmd, deadman_complete_probe_cmd,
    deadman_window_secs, render_apply_script_windowed,
};

use crate::ssh::{SshError, SshSession};

/// Result of one verification check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyResult {
    /// What was being checked (from the plan).
    pub description: String,
    /// Whether the output contained the expected marker (and exited 0).
    pub passed: bool,
    /// The command's stdout, for the operator transcript.
    pub stdout: String,
}

/// Outcome of applying a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyOutcome {
    /// The exact script that was (or would be) executed.
    pub script: String,
    /// Whether the apply script ran to success (exit 0). On the recovered
    /// path (`channel_lost`) this is set only when every verification
    /// check passed on the reconnected device — the evidence the apply
    /// actually landed.
    pub applied: bool,
    /// The apply script's stderr transcript (failure diagnostics). On the
    /// recovered path this carries the channel-loss cause instead.
    pub stderr: String,
    /// Per-check verification results (empty when apply failed).
    pub verification: Vec<VerifyResult>,
    /// Whether the deadman window was armed (a plan that restarts
    /// networking or reloads wifi and commits a uci config — #555, #1356).
    pub deadman_armed: bool,
    /// The apply channel died before an exit status was collected — the
    /// script's fate was unknown at transport level.
    pub channel_lost: bool,
    /// The device-side deadman was cancelled after a verified-good apply.
    pub deadman_cancelled: bool,
}

impl ApplyOutcome {
    /// Apply + every verification check passed. On a deadman-armed plan
    /// this ALSO requires a device-confirmed cancel: readbacks alone do
    /// not make the configuration persist while rollback stays armed —
    /// an unconfirmed cancel means the device reverts at window expiry
    /// (Codex #597 P1), which is not a success.
    #[must_use]
    pub fn fully_verified(&self) -> bool {
        self.applied
            && self.verification.iter().all(|v| v.passed)
            && (!self.deadman_armed || self.deadman_cancelled)
    }
}

/// The recovery-loop poll cadence in seconds (env-tunable so tests can
/// run a short window without sleeping the production cadence). The
/// device-side revert script's own cadence is baked at render time by
/// [`conwrt_core::plan::render_apply_script_windowed`]; this one paces
/// the HOST-side reconnect loop.
fn recovery_poll_secs() -> u64 {
    const DEFAULT_RECOVERY_POLL_SECS: u64 = 5;
    std::env::var(conwrt_core::plan::RECOVERY_POLL_ENV)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|secs| *secs > 0)
        .unwrap_or(DEFAULT_RECOVERY_POLL_SECS)
}

/// The exact script `apply_plan` runs:
/// [`conwrt_core::plan::render_apply_script_windowed`] with the env
/// window. The windowed form and the deadman protocol live in core now
/// (one guarded lifecycle, every renderer); this wrapper keeps the
/// env-overridden default for the executor's callers.
#[must_use]
pub fn render_apply_script(plan: &Plan) -> String {
    render_apply_script_windowed(plan, deadman_window_secs())
}

/// Apply a plan with no recovery path: run the rendered script, then the
/// read-only verification checks. The script aborts on first failure
/// (`set -e`), which surfaces as `applied == false` with the script's
/// stderr already streamed to the session transcript. A channel that
/// dies before an exit status on a network-restarting plan surfaces as
/// `applied == false` with `channel_lost == true` (the deadman stays
/// armed on the device and will revert at window expiry).
///
/// # Errors
/// Transport-level SSH failures (`SshError`). A failing script or a failing
/// verification check is **data**, not an error — inspect the outcome.
pub async fn apply_plan(session: &SshSession, plan: &Plan) -> Result<ApplyOutcome, SshError> {
    let script = render_apply_script(plan);
    let armed = plan.arms_deadman();
    let output = session.exec_stdin("sh -s", &script).await?;
    // A channel that closed before delivering an exit status on a
    // network-restarting plan means the script's fate is UNKNOWN — it may
    // still be running device-side. That is the #555 wedge class: report
    // it as fate-unknown (never as a clean failure); the armed deadman
    // bounds the damage at window expiry.
    if armed && output.exit_code.is_none() {
        return Ok(fate_unknown_outcome(
            script,
            "apply channel closed before exit status (network-restart class)",
        ));
    }
    finish_apply(session, plan, script, armed, &output).await
}

/// Apply a plan with a deadman recovery path (#555): like [`apply_plan`],
/// but a channel that dies on a network-restarting plan — transport error
/// or missing exit status — enters a bounded reconnect-and-verify loop
/// (the same window the device-side deadman waits). If the device comes
/// back and every verification check passes, the deadman is cancelled and
/// the outcome reports the recovery; if the window expires, the error
/// names the revert the device is about to perform. `reconnect` should
/// build a FRESH session to the same device (connection parameters may
/// not be reused from a dead channel).
///
/// # Errors
/// Transport-level SSH failures. A failing script or verification check
/// is data (inspect the outcome); a lost channel that never recovers
/// within the window is an `SshError` whose message names the deadman
/// revert.
pub async fn apply_plan_with_recovery<F, Fut>(
    session: &SshSession,
    plan: &Plan,
    reconnect: F,
) -> Result<ApplyOutcome, SshError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<SshSession, SshError>>,
{
    apply_plan_inner(
        session,
        plan,
        reconnect,
        deadman_window_secs(),
        recovery_poll_secs(),
    )
    .await
}

/// Explicit-window variant for tests and callers that derive the window
/// from their own policy (same semantics as [`apply_plan_with_recovery`]).
pub async fn apply_plan_with_recovery_windowed<F, Fut>(
    session: &SshSession,
    plan: &Plan,
    reconnect: F,
    window_secs: u64,
    poll_secs: u64,
) -> Result<ApplyOutcome, SshError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<SshSession, SshError>>,
{
    apply_plan_inner(session, plan, reconnect, window_secs, poll_secs).await
}

async fn apply_plan_inner<F, Fut>(
    session: &SshSession,
    plan: &Plan,
    mut reconnect: F,
    window_secs: u64,
    poll_secs: u64,
) -> Result<ApplyOutcome, SshError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<SshSession, SshError>>,
{
    let script = render_apply_script_windowed(plan, window_secs);
    let armed = plan.arms_deadman();
    // The protected window starts when the apply script arms the
    // device-side deadman (the first thing `sh -s` runs). Recovery must
    // respect the SAME deadline (Codex #597 P1): whatever part of the
    // window the apply/tail consumed is gone — the recovery budget is
    // the REMAINDER at routing time, never a fresh full window, so the
    // host never keeps verifying/cancelling after the device has
    // already reverted.
    let armed_at = tokio::time::Instant::now();
    let remaining = || window_secs.saturating_sub(armed_at.elapsed().as_secs());
    // stdin transport, not exec-command: Dropbear caps the command
    // length and large plans (pia: 9.2KB) die channel-level — see
    // SshSession::exec_stdin. `sh -s` reads the script from stdin;
    // the script's own `set -e` keeps fail-fast semantics identical.
    let output = match session.exec_stdin("sh -s", &script).await {
        Ok(output) => output,
        Err(e) if armed => {
            return channel_lost_path(
                plan,
                script,
                e,
                &mut reconnect,
                window_secs,
                remaining(),
                poll_secs,
            )
            .await;
        }
        Err(e) => return Err(e),
    };
    // A channel that closed before delivering an exit status on a
    // network-restarting plan means the script's fate is UNKNOWN — it may
    // still be running device-side. That is the #555 wedge class.
    if armed && output.exit_code.is_none() {
        let cause = SshError::Transport(
            "apply channel closed before exit status (network-restart class)".into(),
        );
        return channel_lost_path(
            plan,
            script,
            cause,
            &mut reconnect,
            window_secs,
            remaining(),
            poll_secs,
        )
        .await;
    }
    // The verification tail is part of the protected window too (Codex
    // #597 P1): a channel that dies during the checks (transport error
    // propagated from finish_apply), or a cancel that stays unconfirmed
    // on the dying apply channel, routes through the same bounded
    // reconnect-and-verify path — a fresh session can still verify and
    // cancel within the remaining window instead of leaving a good
    // apply armed for rollback.
    match finish_apply(session, plan, script.clone(), armed, &output).await {
        Ok(outcome)
            if armed
                && outcome.applied
                && !outcome.verification.is_empty()
                && outcome.verification.iter().all(|v| v.passed)
                && !outcome.deadman_cancelled =>
        {
            let cause = SshError::Transport(
                "deadman cancel unconfirmed on the apply channel (network-restart class)".into(),
            );
            channel_lost_path(
                plan,
                script,
                cause,
                &mut reconnect,
                window_secs,
                remaining(),
                poll_secs,
            )
            .await
        }
        Err(e) if armed => {
            channel_lost_path(
                plan,
                script,
                e,
                &mut reconnect,
                window_secs,
                remaining(),
                poll_secs,
            )
            .await
        }
        result => result,
    }
}

/// Send the deadman cancel and require the DEVICE to confirm it (exit 0
/// — the `touch` through the `current` symlink succeeded). A transport
/// blip or a failed touch must not doom a verified apply to rollback,
/// so the cancel is retried a bounded number of times on the live
/// channel. Returns false only when the cancel stays unconfirmed —
/// callers must then treat the outcome as NOT successful: the device
/// reverts at window expiry (Codex #597 P1).
async fn confirm_deadman_cancel(session: &SshSession) -> bool {
    const CANCEL_ATTEMPTS: u32 = 3;
    for _ in 0..CANCEL_ATTEMPTS {
        let confirmed = session
            .exec(&deadman_cancel_cmd())
            .await
            .map(|o| o.exit_code.unwrap_or(1) == 0)
            .unwrap_or(false);
        if confirmed {
            return true;
        }
    }
    false
}

/// Shared tail of both apply entry points: run the read-only verification
/// pass, cancel an armed deadman when the apply is verified good.
async fn finish_apply(
    session: &SshSession,
    plan: &Plan,
    script: String,
    armed: bool,
    output: &crate::ssh::ExecOutput,
) -> Result<ApplyOutcome, SshError> {
    let applied = output.exit_code.unwrap_or(1) == 0;
    let mut verification = Vec::new();
    if applied {
        for check in &plan.verification {
            verification.push(run_check(session, check).await?);
        }
    }
    let mut cancelled = false;
    if armed && !verification.is_empty() && verification.iter().all(|v| v.passed) {
        cancelled = confirm_deadman_cancel(session).await;
    }

    Ok(ApplyOutcome {
        script,
        applied,
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        verification,
        deadman_armed: armed,
        channel_lost: false,
        deadman_cancelled: cancelled,
    })
}

fn fate_unknown_outcome(script: String, cause: &str) -> ApplyOutcome {
    ApplyOutcome {
        script,
        applied: false,
        stderr: format!("{cause} — deadman armed, reverts at window expiry"),
        verification: Vec::new(),
        deadman_armed: true,
        channel_lost: true,
        deadman_cancelled: false,
    }
}

/// The #555 bounded no-feedback window: poll for the device (reconnect),
/// and once reachable re-run the read-only verification pass. Verified
/// good → cancel the deadman (confirmed — retried through the window if
/// the cancel write fails; an unconfirmed cancel is a pending revert,
/// not a success) and report recovery; window exhausted → an error
/// naming the revert. A plan with no verification checks cannot prove
/// the apply landed, so it never takes the verified-good exit — the
/// deadman reverts (conservative by construction).
///
/// `budget_secs` is the REMAINING part of the advertised `window` at
/// entry (Codex #597 P1: the apply/tail may have consumed most of it —
/// the host's deadline stays synchronized with the device's; a fresh
/// full window here would keep verifying/cancelling after the device
/// already reverted). Zero → the revert-naming error immediately.
#[allow(clippy::too_many_arguments)]
async fn channel_lost_path<F, Fut>(
    plan: &Plan,
    script: String,
    cause: SshError,
    reconnect: &mut F,
    window: u64,
    budget_secs: u64,
    poll_secs: u64,
) -> Result<ApplyOutcome, SshError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<SshSession, SshError>>,
{
    let poll = Duration::from_secs(poll_secs);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(budget_secs);
    // Immediate first reconnect attempt: a brief interface bounce may be
    // over already; each further attempt waits one poll interval. Every
    // await — reconnect, checks, cancel — is bounded by the SAME
    // deadline (Codex #597 P1): a stalled operation can no longer run
    // the loop past the advertised window; the bound is the contract.
    while tokio::time::Instant::now() < deadline {
        let session = match tokio::time::timeout_at(deadline, reconnect()).await {
            Ok(Ok(session)) => session,
            Err(_elapsed) => break, // the reconnect itself consumed the window
            Ok(Err(_attempt)) => {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                tokio::time::sleep(poll.min(remaining)).await;
                continue;
            }
        };
        let mut verification = Vec::new();
        let mut transport_ok = true;
        for check in &plan.verification {
            match tokio::time::timeout_at(deadline, run_check(&session, check)).await {
                Ok(Ok(result)) => verification.push(result),
                _ => {
                    // transport error OR deadline consumed by the check
                    transport_ok = false;
                    break;
                }
            }
        }
        // Completion evidence (Codex #597 P1): the checks may read state
        // committed before the channel died; only the apply's own last
        // line proves it ran to the end. No marker → not verified-good.
        let complete =
            match tokio::time::timeout_at(deadline, session.exec(&deadman_complete_probe_cmd()))
                .await
            {
                Ok(Ok(output)) => output.exit_code.unwrap_or(1) == 0,
                _ => false,
            };
        // Verified-good exit requires completion evidence AND a CONFIRMED
        // cancel: if the cancel write fails we fall through and retry the
        // whole reachable→verify→cancel cycle until the deadline — an
        // unconfirmed cancel is a pending revert, not a success
        // (Codex #597 P1).
        if complete
            && transport_ok
            && !verification.is_empty()
            && verification.iter().all(|v| v.passed)
            && tokio::time::timeout_at(deadline, confirm_deadman_cancel(&session))
                .await
                .unwrap_or(false)
        {
            return Ok(ApplyOutcome {
                script,
                applied: true,
                stderr: format!("{cause} — reconnected within the window"),
                verification,
                deadman_armed: true,
                channel_lost: true,
                deadman_cancelled: true,
            });
        }
        // Reachable but not verified-good (or cancel still unconfirmed):
        // a just-restarted network may still be converging — sleep one
        // poll interval (never past the deadline) and retry.
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        tokio::time::sleep(poll.min(remaining)).await;
    }
    Err(SshError::Transport(format!(
        "{cause}; deadman armed — the device re-imports its pre-apply uci \
         snapshots and restarts networking when the {window}s window expires"
    )))
}

async fn run_check(
    session: &SshSession,
    check: &VerificationCheck,
) -> Result<VerifyResult, SshError> {
    let output = session.exec(&check.command).await?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let passed =
        output.exit_code.unwrap_or(1) == 0 && stdout.contains(check.expect_contains.as_str());
    Ok(VerifyResult {
        description: check.description.clone(),
        passed,
        stdout,
    })
}
