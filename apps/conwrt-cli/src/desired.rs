//! `conwrt profile` — a `profile.v1` file against one device (ADR-0006).
//!
//! - `render` — offline. The plan for a confirmed unit of the model,
//!   secrets shown as their references. Nothing is contacted.
//! - `check` — reads the device (fingerprint gates, then the read-only
//!   collector) and prints the delta. Exit 0 when the device is in the
//!   declared state, 1 when it differs.
//! - `apply` — the same; with `--execute` it sends the plan and then
//!   reads the device AGAIN: exit 0 only when the second read shows no
//!   drift.
//!
//! Host keys are STRICT here — a pin (`--trust-host-key`) or a key
//!   already in the store — because this is the command an unattended
//!   agent runs. First-use trust is opt-in (`--learn-host-key`).
//!
//! Exit codes: 0 in the declared state (or converged), 1 drift / refused
//! / did not converge, 2 could not run.
//!
//! `check` (and `apply` without `--execute`) also reports whether the AP
//! interfaces the profile declares beacon on addresses nobody else
//! beacons on (#1278): the declared `macaddr`s, the device's own
//! addresses (read by the collector), and — with `--neighbors <scan>` —
//! the neighbours. A finding is a WARNING and never changes the exit
//! code: the radios are not drift. Whatever could not be compared is
//! printed as `not checked`, never as `ok`.

use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitCode;

use clap::Subcommand;
use conwrt_core::DeviceState;
use conwrt_core::plan::Plan;
use conwrt_core::ssh::{TrustMode, TrustStore};
use conwrt_local_std::execute::render_apply_script;
use conwrt_local_std::profile::{self, ProfileApply, ProfileInspection, ProfileRunError};
use conwrt_local_std::ssh::{SshError, SshOptions, SshSession, SshTarget, connect, resolve_auth};
use conwrt_local_std::trust::FileTrustStore;
use conwrt_profiles::{DesiredProfile, LiveState, Neighbours, Scan, bssid, compile, parse_profile};
use conwrt_types::DeviceModel;

use crate::{load_registry, persist_new_host_key, store_forget};

/// What `conwrt profile` does with the file.
#[derive(Subcommand, Debug)]
pub(crate) enum ProfileAction {
    /// Print the plan for a confirmed unit of this model. Contacts nothing.
    Render {
        #[command(flatten)]
        target: ProfileTarget,
    },
    /// Read the device and print how it differs. Changes nothing.
    Check {
        #[command(flatten)]
        target: ProfileTarget,
    },
    /// Bring the device to the declared state. Without --execute, same as
    /// `check`.
    Apply {
        #[command(flatten)]
        target: ProfileTarget,
        /// Send the plan. Without it the device is read and nothing is
        /// changed.
        #[arg(long)]
        execute: bool,
    },
}

impl ProfileAction {
    /// The verb, its target, and whether `--execute` was given.
    pub(crate) fn split(self) -> (ProfileVerb, ProfileTarget, bool) {
        match self {
            Self::Render { target } => (ProfileVerb::Render, target, false),
            Self::Check { target } => (ProfileVerb::Check, target, false),
            Self::Apply { target, execute } => (ProfileVerb::Apply, target, execute),
        }
    }
}

/// The verb alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProfileVerb {
    /// Offline plan.
    Render,
    /// Read and diff.
    Check,
    /// Bring the device to the declared state.
    Apply,
}

/// The profile file, the model, and how to reach the device.
#[derive(clap::Args, Debug)]
pub(crate) struct ProfileTarget {
    /// The `profile.v1` TOML file.
    #[arg(long)]
    pub(crate) profile: PathBuf,
    /// Model to plan for (id from `conwrt models`).
    #[arg(long)]
    pub(crate) model_id: String,
    /// Target address of the device. Not read by `render`.
    #[arg(long)]
    pub(crate) ip: Option<IpAddr>,
    /// SSH port.
    #[arg(long, default_value_t = 22)]
    pub(crate) port: u16,
    /// Login user (OpenWrt default: root).
    #[arg(long, default_value = "root")]
    pub(crate) user: String,
    /// Private key file for auth (omit to use password auth).
    #[arg(long)]
    pub(crate) key: Option<PathBuf>,
    /// Password for auth (ignored when --key is given; env
    /// CONWRT_SSH_PASSWORD as fallback).
    #[arg(long)]
    pub(crate) password: Option<String>,
    /// Host key the device must present (`SHA256:…`, as `conwrt
    /// fingerprint` prints it). With neither a pin nor a stored key the
    /// connection is refused.
    #[arg(long)]
    pub(crate) trust_host_key: Option<String>,
    /// Accept the device's host key on first use and remember it. Off by
    /// default: an unattended agent must not trust an unknown endpoint.
    #[arg(long)]
    pub(crate) learn_host_key: bool,
    /// Forget the stored host key for this device before connecting (the
    /// reflash/reimage escape hatch). Logged, never silent.
    #[arg(long)]
    pub(crate) relearn_host_key: bool,
    /// A scan of the neighbours, to compare the device's BSSIDs against:
    /// `iw dev <if> scan` for each radio, concatenated into one file.
    /// Not read by `render`, nor by `apply` when it sends the plan.
    #[arg(long)]
    pub(crate) neighbors: Option<PathBuf>,
    /// Directory containing `*.json` model files.
    #[arg(long, default_value = "models")]
    pub(crate) dir: PathBuf,
}

/// Everything `conwrt profile` was asked to do.
#[derive(Debug)]
pub(crate) struct ProfileFileArgs {
    /// Which of the three.
    pub action: ProfileVerb,
    /// The `profile.v1` TOML file.
    pub file: PathBuf,
    /// Registry model id.
    pub model_id: String,
    /// Device address. `None` only for `render`.
    pub ip: Option<IpAddr>,
    /// SSH port.
    pub port: u16,
    /// Login user.
    pub user: String,
    /// Private key file for auth.
    pub key: Option<PathBuf>,
    /// Password for auth.
    pub password: Option<String>,
    /// Host key fingerprint the device must present.
    pub trust_host_key: Option<String>,
    /// Accept the device's host key on first use and remember it.
    pub learn_host_key: bool,
    /// Forget the stored host key for this device before connecting.
    pub relearn_host_key: bool,
    /// A scan of the neighbours to compare BSSIDs against.
    pub neighbors: Option<PathBuf>,
    /// `apply` only: send the plan.
    pub execute: bool,
    /// Directory containing `*.json` model files.
    pub dir: PathBuf,
}

type Fresh = Pin<Box<dyn Future<Output = Result<SshSession, SshError>>>>;

fn reconnect_as(
    target: SshTarget,
    options: SshOptions,
    known_hosts: PathBuf,
) -> impl FnMut() -> Fresh + Clone {
    move || {
        let target = target.clone();
        let options = options.clone();
        let known_hosts = known_hosts.clone();
        Box::pin(async move {
            // a fresh handle: a key learned since must be honoured
            let mut store = FileTrustStore::new(known_hosts);
            connect(&target, &mut store, &options).await
        }) as Fresh
    }
}

/// The plan's warnings, on stderr, once. The callers print them, not
/// `print_plan`: `check` has warnings to print when there is no
/// operation to show, and printed them twice when both did it (#1373).
fn show_warnings(plan: &Plan) {
    for warning in &plan.warnings {
        eprintln!("WARNING: {warning}");
    }
}

fn print_plan(plan: &Plan) {
    // one operation can print several lines (a section and its options)
    let lines: usize = plan
        .ops
        .iter()
        .map(|op| op.to_string().lines().count())
        .sum();
    println!(
        "plan:       {lines} line(s) to run, {} verification check(s)",
        plan.verification.len()
    );
    for op in &plan.ops {
        println!("  {op}");
    }
    println!("--- script (secrets shown as references) ---");
    print!("{}", render_apply_script(plan));
    println!("--- end of script ---");
}

fn show_inspection(look: &ProfileInspection) -> bool {
    let identity = &look.identity;
    println!(
        "device:     release {}  board {}  hostname {}",
        identity.release.as_deref().unwrap_or("?"),
        identity.board_name.as_deref().unwrap_or("?"),
        identity.hostname.as_deref().unwrap_or("?")
    );
    let compiled = &look.compiled;
    show_warnings(&compiled.plan);
    for reference in &compiled.unresolved {
        eprintln!("UNRESOLVED: {reference}");
    }
    if compiled.drift.is_empty() && compiled.unresolved.is_empty() {
        println!(
            "in sync:    the device matches the profile ({} item(s) declared)",
            compiled.declared
        );
        return true;
    }
    println!("drift:      {} item(s)", compiled.drift.len());
    for item in &compiled.drift {
        println!("  {item}");
    }
    if !compiled.plan.ops.is_empty() {
        print_plan(&compiled.plan);
    }
    false
}

/// What `--neighbors` holds once the file was read.
#[derive(Debug)]
enum NeighborsFile {
    /// No flag.
    None,
    /// A scan that parsed.
    Parsed(Scan),
    /// Given, and not usable: why. Said in the report — never read as
    /// "no neighbours".
    Unusable(String),
}

fn load_neighbors(path: Option<&Path>) -> NeighborsFile {
    let Some(path) = path else {
        return NeighborsFile::None;
    };
    let shown = path.display();
    match std::fs::read_to_string(path) {
        Err(e) => NeighborsFile::Unusable(format!("--neighbors {shown} cannot be read: {e}")),
        Ok(text) => match Scan::parse(&text) {
            Ok(scan) => NeighborsFile::Parsed(scan),
            Err(e) => NeighborsFile::Unusable(format!("--neighbors {shown} cannot be used: {e}")),
        },
    }
}

fn neighbours(loaded: &NeighborsFile) -> Neighbours<'_> {
    match loaded {
        NeighborsFile::None => Neighbours::NotGiven,
        NeighborsFile::Parsed(scan) => Neighbours::Scan(scan),
        NeighborsFile::Unusable(why) => Neighbours::Unusable(why),
    }
}

/// The BSSID report (#1278): stdout gets the line(s), stderr the findings
/// again as warnings. Nothing is printed for a profile that declares no
/// AP interface, and nothing here touches the exit code.
fn show_bssid(profile: &DesiredProfile, live: Option<&LiveState>, neighbours: Neighbours<'_>) {
    let report = bssid::check(profile, live, neighbours);
    for line in report.lines() {
        println!("{line}");
    }
    for warning in report.warnings() {
        eprintln!("{warning}");
    }
}

fn show_applied(result: &ProfileApply) {
    match &result.applied {
        None => println!("in sync:    the device already matched; nothing was sent"),
        Some(summary) => {
            println!(
                "applied:    the plan ran to its end; {} verification check(s) passed",
                summary
                    .verification
                    .iter()
                    .filter(|check| check.passed)
                    .count()
            );
            println!("changed:    {} item(s)", result.before.len());
            for item in &result.before {
                println!("  {item}");
            }
            println!(
                "re-read:    {} — no drift",
                if result.rechecked_on_fresh_session {
                    "fresh session"
                } else {
                    "the original session (reconnect failed)"
                }
            );
            if summary.deadman_armed {
                println!(
                    "deadman:    cancelled by the device: {}",
                    summary.deadman_cancelled
                );
            }
        }
    }
}

/// 0 in the declared state, 1 refused or differing, 2 could not run.
fn exit_for(error: &ProfileRunError) -> ExitCode {
    match error {
        ProfileRunError::Transport(_)
        | ProfileRunError::Collector(_)
        | ProfileRunError::ReleaseDisagreement { .. } => ExitCode::from(2),
        ProfileRunError::NotOpenWrt { .. }
        | ProfileRunError::BoardMismatch { .. }
        | ProfileRunError::ModelMismatch { .. }
        | ProfileRunError::Compile(_)
        | ProfileRunError::Unresolved { .. }
        | ProfileRunError::Staged { .. }
        | ProfileRunError::Placeholders(_)
        | ProfileRunError::Apply(_) => ExitCode::from(1),
    }
}

fn is_transport(error: &ProfileRunError) -> bool {
    matches!(error, ProfileRunError::Transport(_))
}

/// `conwrt profile <action> …`
pub(crate) fn cmd_profile(args: ProfileFileArgs) -> ExitCode {
    let text = match std::fs::read_to_string(&args.file) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("cannot read {}: {e}", args.file.display());
            return ExitCode::from(2);
        }
    };
    let profile = match parse_profile(&text) {
        Ok(profile) => profile,
        Err(e) => {
            eprintln!("{}: {e}", args.file.display());
            return ExitCode::from(2);
        }
    };
    let (registry, _) = load_registry(&args.dir);
    let Some(model) = registry
        .models()
        .iter()
        .find(|model| model.id == args.model_id)
    else {
        eprintln!(
            "unknown model {:?} in {} — `conwrt models` lists them",
            args.model_id,
            args.dir.display()
        );
        return ExitCode::from(2);
    };
    if let Some(declared) = profile.model.as_deref() {
        if declared != model.id {
            eprintln!(
                "refused: the profile is written for model {declared:?}, not {:?}",
                model.id
            );
            return ExitCode::from(2);
        }
    }
    if args.trust_host_key.is_some() && args.learn_host_key {
        eprintln!("--trust-host-key and --learn-host-key are alternatives: pass one of them");
        return ExitCode::from(2);
    }
    if args.action == ProfileVerb::Render {
        if args.ip.is_some() {
            eprintln!("# --ip is not read by `render`: the plan is offline");
        }
        if args.neighbors.is_some() {
            eprintln!("# --neighbors is not read by `render`: nothing is compared offline");
        }
        return render(&profile, model);
    }
    let Some(ip) = args.ip else {
        eprintln!("--ip is required for `check` and `apply` (only `render` works offline)");
        return ExitCode::from(2);
    };
    let execute = args.action == ProfileVerb::Apply && args.execute;

    let auth = match resolve_auth(args.key.as_deref(), args.password.as_deref()) {
        Ok(auth) => auth,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    let target = SshTarget {
        addr: format!("{ip}:{}", args.port),
        user: args.user.clone(),
        auth,
    };
    if args.relearn_host_key {
        eprintln!(
            "# relearn-host-key: forgetting stored key for {ip}:{}",
            args.port
        );
        store_forget(&target.addr);
    }
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cannot start async runtime: {e}");
            return ExitCode::from(2);
        }
    };
    let known_hosts = FileTrustStore::default_path();
    let mut store = FileTrustStore::new(known_hosts.clone());
    // Fail closed on store errors (Codex P1 on #207): an unreadable or
    // corrupt known-hosts store must abort, never degrade to first-use.
    let known_before = store.entries(&target.addr).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
    // Strict unless first-use was asked for: an unattended run must not
    // trust an endpoint nobody vouched for
    let options = SshOptions {
        pin: args.trust_host_key.clone(),
        mode: if args.learn_host_key {
            TrustMode::TrustOnFirstUse
        } else {
            TrustMode::Strict
        },
        ..Default::default()
    };
    let session = match runtime.block_on(connect(&target, &mut store, &options)) {
        Ok(session) => session,
        Err(e) => {
            eprintln!("connect failed: {e}");
            return ExitCode::from(2);
        }
    };
    println!("host key:   {}", session.presented_key.fingerprint);
    println!("target:     {ip}:{}", args.port);
    if args.learn_host_key {
        persist_new_host_key(
            &known_hosts,
            &target.addr,
            &session.presented_key,
            &known_before,
        );
    }

    let secrets = conwrt_profiles::HostSecretStore;
    if !execute {
        return match runtime.block_on(profile::inspect(&session, &profile, model, &secrets)) {
            Ok(look) => {
                let in_sync = show_inspection(&look);
                let neighbors = load_neighbors(args.neighbors.as_deref());
                show_bssid(&profile, Some(&look.live), neighbours(&neighbors));
                if args.action == ProfileVerb::Apply {
                    println!();
                    println!(
                        "# dry-run: nothing was sent. Re-run with --execute to apply this plan."
                    );
                }
                ExitCode::from(u8::from(!in_sync))
            }
            Err(e) => {
                eprintln!("{e}");
                exit_for(&e)
            }
        };
    }
    if args.neighbors.is_some() {
        eprintln!(
            "# --neighbors is not read by `apply --execute`: `conwrt profile check --neighbors …` \
             compares BSSIDs"
        );
    }

    let reconnect = reconnect_as(target.clone(), options, known_hosts.clone());
    match runtime.block_on(profile::apply(
        &session, &profile, model, &secrets, reconnect,
    )) {
        Ok(result) => {
            show_applied(&result);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            if is_transport(&e) {
                eprintln!(
                    "if this happened after the script went out, its fate is unknown: run \
                     `conwrt profile check` before retrying"
                );
            } else if matches!(e, ProfileRunError::Apply(_)) {
                eprintln!(
                    "the device may hold part of the plan: `conwrt profile check` reads it \
                     again and shows what is left"
                );
            }
            exit_for(&e)
        }
    }
}

/// `conwrt profile render` — no device, no secrets, no I/O beyond the
/// registry.
fn render(profile: &DesiredProfile, model: &DeviceModel) -> ExitCode {
    // offline there is no live state to diff against: every declared
    // item is planned, and nothing can be judged about the device
    match compile(profile, None, &DeviceState::OpenWrt, model, None) {
        Ok(compiled) => {
            println!("profile:    {} (offline render)", compiled.profile_id);
            println!(
                "model:      {} — assumes a confirmed OpenWrt unit of it",
                model.id
            );
            show_warnings(&compiled.plan);
            print_plan(&compiled.plan);
            // the declared half works offline; the rest is said to be
            // not checked rather than left unsaid
            show_bssid(
                profile,
                None,
                Neighbours::NotRead("offline render: nothing was read"),
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("planning refused: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_exit_one_and_failures_to_run_exit_two() {
        // (error, exit code, "the script's fate may be unknown")
        let cases: Vec<(ProfileRunError, u8, bool)> = vec![
            (
                ProfileRunError::Unresolved {
                    count: 1,
                    references: "secret://env/X".into(),
                },
                1,
                false,
            ),
            (
                ProfileRunError::Staged {
                    count: 1,
                    lines: "a.b='c'".into(),
                },
                1,
                false,
            ),
            (
                ProfileRunError::NotOpenWrt {
                    release: None,
                    notes: String::new(),
                },
                1,
                false,
            ),
            (
                ProfileRunError::BoardMismatch {
                    board: "x".into(),
                    expected: "y".into(),
                    model: "m".into(),
                },
                1,
                false,
            ),
            (
                ProfileRunError::ModelMismatch {
                    profile_model: "a".into(),
                    device_model: "b".into(),
                },
                1,
                false,
            ),
            (
                ProfileRunError::Placeholders("secret://env/X".into()),
                1,
                false,
            ),
            (ProfileRunError::Collector("exit 127".into()), 2, false),
            (
                ProfileRunError::Transport(SshError::Connect("x".into())),
                2,
                true,
            ),
            (
                ProfileRunError::ReleaseDisagreement {
                    collector: None,
                    fingerprint: Some("25.12.6".into()),
                },
                2,
                false,
            ),
            (
                ProfileRunError::Apply(Box::new(conwrt_local_std::profile::ApplyFailure {
                    summary: conwrt_local_std::profile::AppliedSummary {
                        applied: false,
                        stderr: "<redacted>".into(),
                        verification: Vec::new(),
                        deadman_armed: false,
                        channel_lost: false,
                        deadman_cancelled: false,
                    },
                    after: Vec::new(),
                    unresolved: Vec::new(),
                    reread: None,
                })),
                1,
                false,
            ),
        ];
        for (error, expected, fate_unknown) in cases {
            assert_eq!(
                exit_for(&error),
                ExitCode::from(expected),
                "wrong exit code for {error:?}"
            );
            assert_eq!(
                is_transport(&error),
                fate_unknown,
                "wrong fate hint for {error:?}"
            );
            // no variant's text can carry a secret value: there is none
            // in any of them to print
            assert!(error.to_string().len() < 400, "{error}");
        }
    }

    #[test]
    fn a_scan_file_that_cannot_be_used_is_said_so_never_read_as_no_neighbours() {
        // #1278: an unreadable file, a file that is not a scan — each is
        // a reason in the report; only no flag at all is "not given"
        let dir = std::env::temp_dir().join(format!("conwrt-neighbors-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let missing = dir.join("missing.txt");
        let NeighborsFile::Unusable(why) = load_neighbors(Some(&missing)) else {
            panic!("an absent file is unusable");
        };
        assert!(
            why.starts_with("--neighbors ") && why.contains("cannot be read: "),
            "{why}"
        );
        let not_a_scan = dir.join("iwinfo.txt");
        std::fs::write(&not_a_scan, "Cell 01 - Address: 02:00:00:00:00:05\n").expect("write");
        let NeighborsFile::Unusable(why) = load_neighbors(Some(&not_a_scan)) else {
            panic!("iwinfo output is not a scan");
        };
        assert!(
            why.ends_with(
                "cannot be used: no BSS line in it (expected the output of `iw dev <if> scan`)"
            ),
            "{why}"
        );
        let scan = dir.join("scan.txt");
        std::fs::write(&scan, "BSS 02:00:00:00:00:05\n\tSSID: home\n").expect("write");
        let parsed = load_neighbors(Some(&scan));
        let NeighborsFile::Parsed(loaded) = &parsed else {
            panic!("a scan that parses is a scan: {parsed:?}");
        };
        assert_eq!(loaded.bsses.len(), 1);
        assert_eq!(neighbours(&parsed), Neighbours::Scan(loaded));
        assert!(matches!(
            neighbours(&load_neighbors(None)),
            Neighbours::NotGiven
        ));
        std::fs::remove_dir_all(&dir).expect("clean up");
    }
}
