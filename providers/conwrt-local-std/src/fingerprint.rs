//! Authenticated fingerprint gathering over the SSH provider — read-only
//! exec of well-known identity files (see `conwrt_core::fingerprint`).

use conwrt_core::fingerprint::{FingerprintReport, OpenwrtRelease, parse_openwrt_release};

use crate::ssh::{ExecOutput, SshError, SshSession};

const RELEASE_FILE: &str = "/etc/openwrt_release";
const BOARD_NAME_FILE: &str = "/tmp/sysinfo/board_name";
const HOSTNAME_FILE: &str = "/proc/sys/kernel/hostname";

/// Gather the authenticated device fingerprint: OpenWrt release, board
/// name, hostname. Every source is optional — a stock device answers the
/// exec but has no `/etc/openwrt_release`, which is itself signal.
///
/// # Errors
/// Only transport-level SSH failures propagate (`SshError`); per-file
/// absence (non-zero exit / empty output) is recorded as `None`.
pub async fn fingerprint(session: &SshSession) -> Result<FingerprintReport, SshError> {
    let mut report = FingerprintReport::default();

    if let Ok(output) = session.exec(&format!("cat {RELEASE_FILE}")).await {
        if let Some(release) = release_from(&output) {
            report.release = Some(release);
        } else {
            report.notes.push(format!(
                "{RELEASE_FILE} absent or unparseable — not OpenWrt, or very old"
            ));
        }
    }

    if let Ok(output) = session.exec(&format!("cat {BOARD_NAME_FILE}")).await {
        if let Some(board) = text_from(&output) {
            report.board_name = Some(board);
        }
    }

    if let Ok(output) = session.exec(&format!("cat {HOSTNAME_FILE}")).await {
        if let Some(hostname) = text_from(&output) {
            report.hostname = Some(hostname);
        }
    }

    Ok(report)
}

/// The modeled board name: `/tmp/sysinfo/board_name` reports the
/// `openwrt.board_name` value (e.g. `AAOB`), NOT the image/DTS `device`
/// id — older models without a modeled board name fall back to `device`.
#[must_use]
pub fn board_name_or_device(model: &conwrt_types::DeviceModel) -> &str {
    model
        .openwrt
        .board_name
        .as_deref()
        .map(str::trim)
        .filter(|board| !board.is_empty())
        .unwrap_or(&model.openwrt.device)
}

/// Live board_name acceptance: the modeled `board_name` when present,
/// with the DTS `device` id accepted as an alias (some builds report
/// the DTS name where board.json uses a short board id).
#[must_use]
pub fn board_matches(model: &conwrt_types::DeviceModel, board: &str) -> bool {
    board == board_name_or_device(model)
        || board == model.openwrt.device
        || model
            .openwrt
            .board_names
            .as_deref()
            .is_some_and(|names| names.iter().any(|name| name == board))
}

fn succeeded(output: &ExecOutput) -> bool {
    output.exit_code.unwrap_or(1) == 0
}

fn text_from(output: &ExecOutput) -> Option<String> {
    if !succeeded(output) {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

fn release_from(output: &ExecOutput) -> Option<OpenwrtRelease> {
    if !succeeded(output) {
        return None;
    }
    parse_openwrt_release(&String::from_utf8_lossy(&output.stdout))
}

/// Key-authenticated board read for the diagnose refinement
/// (`conwrt_core::refine_with_authenticated_board`): connect TOFU with a
/// memory trust store (a read-only probe never persists trust), gather
/// the fingerprint, convert to the classifier's evidence type.
///
/// Returns `None` on any failure (key refused, transport down) — the
/// unauthenticated verdict then simply stands.
pub async fn authenticated_board(
    addr: &str,
    key_path: &std::path::Path,
) -> Option<conwrt_core::capability::AuthenticatedBoard> {
    use conwrt_core::ssh::{MemoryTrustStore, TrustMode};

    use crate::ssh::{SshAuth, SshOptions, SshTarget, connect};

    let target = SshTarget {
        addr: addr.to_string(),
        user: "root".into(),
        auth: SshAuth::KeyFile {
            path: key_path.to_path_buf(),
            passphrase: None,
        },
    };
    let mut store = MemoryTrustStore::new();
    let session = connect(
        &target,
        &mut store,
        &SshOptions {
            mode: TrustMode::TrustOnFirstUse,
            ..Default::default()
        },
    )
    .await
    .ok()?;
    let report = fingerprint(&session).await.ok()?;
    Some(conwrt_core::capability::AuthenticatedBoard {
        board_name: report.board_name.unwrap_or_default(),
        distrib_id: report
            .release
            .and_then(|release| release.id)
            .unwrap_or_default(),
    })
}
