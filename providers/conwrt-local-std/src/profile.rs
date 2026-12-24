//! Declared-state profiles over the SSH provider (ADR-0006).
//!
//! One path from a `profile.v1` file to a converged device, and none of
//! it takes the caller's word for the device's state:
//!
//! 1. [`identity`] — the fingerprint gates: a confirmed OpenWrt unit,
//!    and (in [`inspect`]) the board the model names.
//! 2. [`collect`] — the read-only collector script, parsed into a
//!    [`LiveState`].
//! 3. [`conwrt_profiles::compile`] against that state.
//! 4. [`apply`] — only a plan compiled from a state this module has just
//!    read. Unresolved secret references, staged uci changes the plan
//!    would commit, and placeholders left after instantiation each stop
//!    it before anything is sent. After the executor has run, the device
//!    is read AGAIN and must show no drift: a write proves nothing.
//!
//! The executor's transcript holds real secret values (the script it
//! ran). It is scrubbed here and never leaves this module.

use std::future::Future;

use conwrt_core::{DeviceState, confirm};
use conwrt_profiles::{
    CompileError, Compiled, DesiredProfile, DriftItem, LiveState, SecretStore,
    carries_placeholders, compile, render_collect_script, staged_the_apply_would_commit,
};
use conwrt_types::DeviceModel;

use crate::execute::{VerifyResult, apply_plan_with_recovery};
use crate::fingerprint::{board_matches, board_name_or_device, fingerprint};
use crate::ssh::{SshError, SshSession};

/// What the device said about itself, through the gates this module ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIdentity {
    /// `DISTRIB_RELEASE` from the authenticated `/etc/openwrt_release`.
    pub release: Option<String>,
    /// `/tmp/sysinfo/board_name`, when the device has one.
    pub board_name: Option<String>,
    /// The kernel hostname.
    pub hostname: Option<String>,
}

/// Everything one look at the device produced. Nothing here can hold a
/// secret value: the plan is the redacted one.
#[derive(Debug)]
pub struct ProfileInspection {
    /// The device, as the fingerprint gates saw it.
    pub identity: DeviceIdentity,
    /// The state the collector read.
    pub live: LiveState,
    /// The delta between that state and the profile.
    pub compiled: Compiled,
}

/// The executor's outcome, without the script (it holds real secret
/// values) and with every other string redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedSummary {
    /// The apply script ran to its end (exit 0).
    pub applied: bool,
    /// The apply script's stderr, redacted.
    pub stderr: String,
    /// Per-check verification results.
    pub verification: Vec<VerifyResult>,
    /// A device-side deadman was armed (a plan that restarts networking
    /// or reloads wifi and commits a uci config — #555, #1356).
    pub deadman_armed: bool,
    /// The apply channel died before an exit status came back.
    pub channel_lost: bool,
    /// The device-side deadman was cancelled after a verified apply.
    pub deadman_cancelled: bool,
}

impl AppliedSummary {
    /// The apply ran and every check passed — and on a deadman-armed
    /// plan the cancel was confirmed (same contract as the executor's
    /// `fully_verified`).
    #[must_use]
    pub fn fully_verified(&self) -> bool {
        self.applied
            && self.verification.iter().all(|check| check.passed)
            && (!self.deadman_armed || self.deadman_cancelled)
    }
}

/// The apply ran, and the device is still not in the declared state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyFailure {
    /// What the executor reported.
    pub summary: AppliedSummary,
    /// Drift still present when the device was read again.
    pub after: Vec<DriftItem>,
    /// Secret references that did not resolve on the second read.
    pub unresolved: Vec<String>,
    /// Why the device could not be read again, when it could not. The
    /// state after the apply is then unknown — not "unchanged".
    pub reread: Option<String>,
}

/// A completed apply: the drift it started from, what was done, and what
/// a fresh read of the device shows now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileApply {
    /// The device, as the fingerprint gates saw it.
    pub identity: DeviceIdentity,
    /// Drift found before the apply.
    pub before: Vec<DriftItem>,
    /// The executor's scrubbed outcome. `None` when the device was
    /// already in the declared state and nothing was sent.
    pub applied: Option<AppliedSummary>,
    /// Whether the after-state was read through a NEW connection (a
    /// failed reconnect falls back to the original session).
    pub rechecked_on_fresh_session: bool,
}

/// Why a profile run stopped. Nothing here can carry a secret value.
#[derive(Debug, thiserror::Error)]
pub enum ProfileRunError {
    /// The SSH transport failed. During [`apply`] the script's fate is
    /// then unknown: read the device again before doing anything else.
    #[error("ssh: {0}")]
    Transport(SshError),
    /// The device did not confirm an OpenWrt identity.
    #[error(
        "refused: the device is not a confirmed OpenWrt unit (release {release:?}; \
         fingerprint: {notes})"
    )]
    NotOpenWrt {
        /// The release the fingerprint found, if any.
        release: Option<String>,
        /// The fingerprint's own notes, joined.
        notes: String,
    },
    /// The device's `board_name` is not one the model names.
    #[error("refused: board_name {board:?} does not match model {model} (expected {expected:?})")]
    BoardMismatch {
        /// What the device reported.
        board: String,
        /// The model's board name.
        expected: String,
        /// The model that was given.
        model: String,
    },
    /// The profile names a model, and another one was given.
    #[error("refused: the profile is written for model {profile_model:?}, not {device_model:?}")]
    ModelMismatch {
        /// The model id in the profile.
        profile_model: String,
        /// The model id that was given.
        device_model: String,
    },
    /// The collector script did not run to its end.
    #[error("the collector did not complete: {0}")]
    Collector(String),
    /// Two reads of `/etc/openwrt_release` through the same channel
    /// disagreed, or the collector lost a release the fingerprint found.
    #[error(
        "the collector and the fingerprint read different releases \
         ({collector:?} / {fingerprint:?})"
    )]
    ReleaseDisagreement {
        /// What the collector read.
        collector: Option<String>,
        /// What the fingerprint read.
        fingerprint: Option<String>,
    },
    /// The profile does not compile for this device or model.
    #[error("{0}")]
    Compile(CompileError),
    /// Secret references that did not resolve. Nothing was sent.
    #[error(
        "refused: {count} secret reference(s) did not resolve, so nothing was sent to the \
         device: {references}"
    )]
    Unresolved {
        /// How many.
        count: usize,
        /// The references, by URI.
        references: String,
    },
    /// Staged uci changes an apply would commit for good. Nothing was sent.
    #[error(
        "refused: {count} staged uci change(s) would be committed for good by this plan — \
         commit or revert them first (`uci changes`, `uci revert <config>`): {lines}"
    )]
    Staged {
        /// How many.
        count: usize,
        /// The staged option PATHS (`uci changes` minus the values: a
        /// staged value is device data and can be a credential).
        lines: String,
    },
    /// The instantiated plan still carries a secret URI or a digest
    /// placeholder. Nothing was sent.
    #[error("refused: the plan still carries placeholders: {0}")]
    Placeholders(String),
    /// The apply ran and did not converge.
    #[error("the apply did not converge: {0}")]
    Apply(Box<ApplyFailure>),
}

impl std::fmt::Display for ApplyFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "applied={}, ", self.summary.applied)?;
        for check in &self.summary.verification {
            write!(
                f,
                "[{}] {}, ",
                if check.passed { "ok" } else { "FAILED" },
                check.description
            )?;
        }
        if !self.summary.stderr.trim().is_empty() {
            write!(f, "stderr: {:?}, ", self.summary.stderr.trim())?;
        }
        match &self.reread {
            Some(why) => write!(
                f,
                "the device could not be read again ({why}) — its state now is unknown"
            )?,
            None => write!(f, "remaining drift: {:?}", self.after)?,
        }
        if !self.unresolved.is_empty() {
            write!(f, ", unresolved: {:?}", self.unresolved)?;
        }
        Ok(())
    }
}

impl From<CompileError> for ProfileRunError {
    fn from(why: CompileError) -> Self {
        Self::Compile(why)
    }
}

impl From<SshError> for ProfileRunError {
    fn from(why: SshError) -> Self {
        Self::Transport(why)
    }
}

/// Run the fingerprint gates: the session must be talking to a device
/// whose authenticated `/etc/openwrt_release` confirms OpenWrt.
///
/// # Errors
/// [`ProfileRunError::Transport`] for SSH failures,
/// [`ProfileRunError::NotOpenWrt`] for anything unconfirmed.
pub async fn identity(session: &SshSession) -> Result<DeviceIdentity, ProfileRunError> {
    let report = fingerprint(session).await?;
    let release = report
        .release
        .as_ref()
        .and_then(|release| release.release.clone())
        .filter(|release| !release.is_empty());
    if confirm(DeviceState::SshOnly, report.release.as_ref()) != DeviceState::OpenWrt {
        return Err(ProfileRunError::NotOpenWrt {
            release,
            notes: report.notes.join("; "),
        });
    }
    Ok(DeviceIdentity {
        release,
        board_name: report.board_name,
        hostname: report.hostname,
    })
}

fn gate_model(
    profile: &DesiredProfile,
    model: &DeviceModel,
    identity: &DeviceIdentity,
) -> Result<(), ProfileRunError> {
    if let Some(board) = identity
        .board_name
        .as_deref()
        .filter(|board| !board.is_empty())
    {
        if !board_matches(model, board) {
            return Err(ProfileRunError::BoardMismatch {
                board: board.to_string(),
                expected: board_name_or_device(model).to_string(),
                model: model.id.clone(),
            });
        }
    }
    if let Some(declared) = profile.model.as_deref() {
        if declared != model.id {
            return Err(ProfileRunError::ModelMismatch {
                profile_model: declared.to_string(),
                device_model: model.id.clone(),
            });
        }
    }
    Ok(())
}

/// Run the read-only collector script and parse its output.
///
/// The state is returned as read, parse errors included: they are the
/// compiler's to refuse on ([`conwrt_profiles::compile`]).
///
/// # Errors
/// [`ProfileRunError::Transport`] for SSH failures,
/// [`ProfileRunError::Collector`] when the script did not exit 0.
pub async fn collect(
    session: &SshSession,
    profile: &DesiredProfile,
) -> Result<LiveState, ProfileRunError> {
    let script = render_collect_script(profile);
    let output = session.exec_stdin("sh -s", &script).await?;
    if output.exit_code != Some(0) {
        // the collector prints no secret value, on either stream
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(ProfileRunError::Collector(format!(
            "exit status {:?}{}",
            output.exit_code,
            if stderr.is_empty() {
                String::new()
            } else {
                format!("; stderr: {stderr}")
            }
        )));
    }
    Ok(LiveState::parse(&String::from_utf8_lossy(&output.stdout)))
}

/// Gates, collector and compiler, in that order.
///
/// # Errors
/// Every [`ProfileRunError`] except the apply ones.
pub async fn inspect(
    session: &SshSession,
    profile: &DesiredProfile,
    model: &DeviceModel,
    secrets: &dyn SecretStore,
) -> Result<ProfileInspection, ProfileRunError> {
    let identity = identity(session).await?;
    gate_model(profile, model, &identity)?;
    let live = collect(session, profile).await?;
    // two reads of one file through one channel must agree; a collector
    // that loses a release the fingerprint found is a broken collector
    match (&live.release, &identity.release) {
        (Some(from_collector), Some(from_fingerprint)) if from_collector != from_fingerprint => {
            return Err(ProfileRunError::ReleaseDisagreement {
                collector: live.release.clone(),
                fingerprint: identity.release.clone(),
            });
        }
        (None, Some(_)) => {
            return Err(ProfileRunError::ReleaseDisagreement {
                collector: None,
                fingerprint: identity.release.clone(),
            });
        }
        _ => {}
    }
    let compiled = compile(
        profile,
        Some(&live),
        &DeviceState::OpenWrt,
        model,
        Some(secrets),
    )?;
    Ok(ProfileInspection {
        identity,
        live,
        compiled,
    })
}

/// Bring the device to the declared state.
///
/// Nothing is sent until the plan has passed the refusals in the module
/// notes. `reconnect` must build a FRESH session to the same device
/// (the executor needs one if its channel dies; this module needs one to
/// read the device again afterwards).
///
/// # Errors
/// [`ProfileRunError::Apply`] when the apply ran and a second read still
/// shows drift, unresolved references, or a failed check; the refusal
/// variants when nothing was sent. A [`ProfileRunError::Transport`]
/// after the script went out leaves its fate unknown — read the device
/// again ([`inspect`]) before retrying.
pub async fn apply<F, Fut>(
    session: &SshSession,
    profile: &DesiredProfile,
    model: &DeviceModel,
    secrets: &dyn SecretStore,
    mut reconnect: F,
) -> Result<ProfileApply, ProfileRunError>
where
    F: FnMut() -> Fut + Clone,
    Fut: Future<Output = Result<SshSession, SshError>>,
{
    let before = inspect(session, profile, model, secrets).await?;
    let unresolved = &before.compiled.unresolved;
    if !unresolved.is_empty() {
        return Err(ProfileRunError::Unresolved {
            count: unresolved.len(),
            references: unresolved.join(", "),
        });
    }
    let staged = staged_the_apply_would_commit(&before.live, &before.compiled.plan);
    if !staged.is_empty() {
        return Err(ProfileRunError::Staged {
            count: staged.len(),
            lines: staged.join(", "),
        });
    }
    let drift = before.compiled.drift.clone();
    let identity = before.identity.clone();
    if before.compiled.in_sync() {
        return Ok(ProfileApply {
            identity,
            before: drift,
            applied: None,
            rechecked_on_fresh_session: false,
        });
    }

    let plan = before.compiled.instantiate();
    let placeholders = carries_placeholders(&plan);
    if !placeholders.is_empty() {
        return Err(ProfileRunError::Placeholders(placeholders.join(", ")));
    }
    let secrets_to_redact: Vec<String> = before
        .compiled
        .secret_values()
        .map(std::string::ToString::to_string)
        .collect();

    let outcome = apply_plan_with_recovery(session, &plan, reconnect.clone()).await?;
    let crate::execute::ApplyOutcome {
        // the script holds real secret values: it ends here
        script: _script,
        applied,
        stderr,
        verification,
        deadman_armed,
        channel_lost,
        deadman_cancelled,
    } = outcome;
    let summary = AppliedSummary {
        applied,
        stderr: redact(&stderr, &secrets_to_redact),
        verification: verification
            .into_iter()
            .map(|check| VerifyResult {
                description: check.description,
                passed: check.passed,
                stdout: redact(&check.stdout, &secrets_to_redact),
            })
            .collect(),
        deadman_armed,
        channel_lost,
        deadman_cancelled,
    };

    // the write proves nothing: read the device again, through a new
    // connection when one can be made
    let fresh = reconnect().await.ok();
    let after_session = fresh.as_ref().unwrap_or(session);
    let after = match inspect(after_session, profile, model, secrets).await {
        Ok(after) => after,
        // what the executor reported is the more urgent fact: carry it,
        // and say that the second read failed
        Err(why) => {
            return Err(ProfileRunError::Apply(Box::new(ApplyFailure {
                summary,
                after: Vec::new(),
                unresolved: Vec::new(),
                reread: Some(why.to_string()),
            })));
        }
    };
    let converged = after.compiled.in_sync()
        && after.compiled.unresolved.is_empty()
        && summary.fully_verified();
    if !converged {
        return Err(ProfileRunError::Apply(Box::new(ApplyFailure {
            summary,
            after: after.compiled.drift.clone(),
            unresolved: after.compiled.unresolved.clone(),
            reread: None,
        })));
    }
    Ok(ProfileApply {
        identity,
        before: drift,
        applied: Some(summary),
        rechecked_on_fresh_session: fresh.is_some(),
    })
}

/// What stands in for a secret value in a scrubbed transcript.
pub const REDACTED: &str = "<redacted>";

/// Replace every occurrence of each secret value in a transcript. A
/// shell that echoes a command line may print the value raw,
/// single-quoted with `'\''` escapes, or double-quoted with backslash
/// escapes; all three forms are removed.
#[must_use]
pub fn redact(text: &str, secrets: &[String]) -> String {
    let mut forms: Vec<String> = Vec::new();
    for secret in secrets {
        forms.push(secret.clone());
        if secret.contains('\'') {
            forms.push(secret.replace('\'', "'\\''"));
        }
        if secret.contains('"') || secret.contains('\\') {
            forms.push(secret.replace('\\', "\\\\").replace('"', "\\\""));
        }
    }
    // longest first: an escaped form contains the pieces of the raw one
    forms.sort_by_key(|form| std::cmp::Reverse(form.len()));
    let mut out = text.to_string();
    for form in forms {
        if !form.is_empty() {
            out = out.replace(&form, REDACTED);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUOTED: &str = "pa'ss\"w\\ord";

    #[test]
    fn redact_removes_the_raw_and_the_quoted_forms() {
        let secrets = vec![QUOTED.to_string(), "plain-secret".to_string()];
        let single = format!("uci set x.y='{}'", QUOTED.replace('\'', "'\\''"));
        let double = format!(
            "uci set x.y=\"{}\"",
            QUOTED.replace('\\', "\\\\").replace('"', "\\\"")
        );
        for text in [
            format!("sh: line 3: {QUOTED}: not found"),
            format!("sh: line 3: {single}: not found"),
            format!("sh: line 3: {double}: not found"),
            "echo 'plain-secret'".to_string(),
            format!("{QUOTED} {single} {double} plain-secret"),
        ] {
            let out = redact(&text, &secrets);
            // no fragment of either value survives, at either quoting
            for fragment in ["pa'ss", "pa'\\''ss", "ss\"w", "\\ord", "plain-secret"] {
                assert!(!out.contains(fragment), "{fragment:?} survived in {out:?}");
            }
            assert!(out.contains(REDACTED), "{out}");
        }
        // text without a secret is left alone
        assert_eq!(redact("all good", &secrets), "all good");
    }
}
