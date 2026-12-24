//! `conwrt provision` — the host half of `provision.v1`
//! (docs/PROVISION-V1.md): build a sealed envelope from a profile, run
//! the serving store, read the ack ledger, generate a fleet key.
//!
//! The envelope builder is the only place where the fleet salt, the
//! fleet signing seed and a profile's secret references meet: the
//! payload is an instantiated plan (ADR-0006 — the value never enters a
//! plan, a log or an error), sealed per device and signed. The serving
//! store holds ciphertext only.

use std::path::PathBuf;
use std::process::ExitCode;

use conwrt_core::DeviceState;
use conwrt_core::plan::{deadman_window_secs, render_apply_script_windowed};
use conwrt_profiles::{carries_placeholders, compile, parse_profile};
use conwrt_provision::agent::now_unix;
use conwrt_provision::envelope::{Envelope, Payload};
use conwrt_provision::keys::{
    clean_mac, device_key, fleet_public_hex, hex, mac_is_valid, parse_key32, random32,
};
use conwrt_provision::server::Store;
use sha2::Digest as _;

use crate::load_registry;

/// Which `conwrt provision` action to run.
#[derive(Debug, Clone, clap::Subcommand)]
pub enum ProvisionAction {
    /// Build one device's sealed envelope from a profile (offline, like
    /// `profile render` — the device is not contacted).
    Envelope {
        #[command(flatten)]
        args: EnvelopeArgs,
    },
    /// Serve envelopes and record acks (ciphertext only; no keys are
    /// read or held here).
    Serve {
        /// The store directory (`envelope --out DIR` wrote there).
        #[arg(long)]
        dir: PathBuf,
        /// `ip:port` to bind — the provisioning VLAN interface.
        #[arg(long)]
        bind: String,
    },
    /// Print the ack ledger.
    Acks {
        /// The store directory.
        #[arg(long)]
        dir: PathBuf,
    },
    /// Place a content-addressed artifact into the store: computes its
    /// sha256, stores it as `artifacts/<sha256>`, and prints the
    /// `--artifact` reference for the envelope builder. The bytes are
    /// public CI output; their integrity rides the fleet-signed digest
    /// inside the envelope.
    Artifact {
        /// The artifact file (a binary, an image, any public build
        /// output).
        #[arg(long)]
        file: PathBuf,
        /// The store directory.
        #[arg(long)]
        out: PathBuf,
    },
    /// Generate a fresh fleet signing seed (a 0600 file; keep it
    /// SOPS-encrypted in the private store, never in this repo).
    Keygen {
        /// Where to write the seed (hex).
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Clone, clap::Args)]
pub struct EnvelopeArgs {
    /// The profile.v1 file.
    #[arg(long)]
    profile: PathBuf,
    /// The model registry directory.
    #[arg(long, default_value = "models")]
    dir: PathBuf,
    /// The model the profile compiles for.
    #[arg(long)]
    model_id: String,
    /// The target device's MAC (`AA:BB:…` or mac12).
    #[arg(long)]
    mac: String,
    /// The epoch of this desired state: strictly greater than what the
    /// device already applied. `auto` = one past the store's current
    /// envelope for this device.
    #[arg(long)]
    epoch: Option<String>,
    /// The fleet salt (8-128 chars), read from this file's first line.
    #[arg(long)]
    fleet_salt_file: PathBuf,
    /// The fleet signing seed (64 hex chars), read from this file.
    #[arg(long)]
    signing_key_file: PathBuf,
    /// The store directory; the envelope lands in `envelopes/<mac12>.json`.
    #[arg(long)]
    out: PathBuf,
    /// The deadman window (seconds) baked into a network-restarting
    /// payload's revert timer; the device reverts at expiry unless the
    /// agent cancels after verification (default: the
    /// CONWRT_DEADMAN_WINDOW env, else 300).
    #[arg(long)]
    deadman_window: Option<u64>,
    /// A content-addressed artifact to deliver with the payload:
    /// `<sha256>:<name>:<dest>:<mode>` (repeatable). The artifact must
    /// already be in the store (`conwrt provision artifact`); the
    /// device-side script fetches it from the provisioning server,
    /// verifies the digest, and installs it at `<dest>/<name>` with
    /// `<mode>` (octal) — the digest check is a payload verification
    /// check, so convergence proves the artifact too.
    #[arg(long = "artifact")]
    artifacts: Vec<String>,
}

/// Dispatch one action.
pub(crate) fn cmd_provision(action: ProvisionAction) -> ExitCode {
    match action {
        ProvisionAction::Envelope { args } => build(args),
        ProvisionAction::Serve { dir, bind } => serve(dir, bind),
        ProvisionAction::Acks { dir } => acks(dir),
        ProvisionAction::Artifact { file, out } => artifact(file, out),
        ProvisionAction::Keygen { out } => keygen(out),
    }
}

fn build(args: EnvelopeArgs) -> ExitCode {
    let text = match std::fs::read_to_string(&args.profile) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("cannot read {}: {e}", args.profile.display());
            return ExitCode::from(2);
        }
    };
    let profile = match parse_profile(&text) {
        Ok(profile) => profile,
        Err(e) => {
            eprintln!("{}: {e}", args.profile.display());
            return ExitCode::from(2);
        }
    };
    let (registry, _) = load_registry(&args.dir);
    let Some(model) = registry.models().iter().find(|m| m.id == args.model_id) else {
        eprintln!(
            "unknown model {:?} in {} — `conwrt models` lists them",
            args.model_id,
            args.dir.display()
        );
        return ExitCode::from(2);
    };
    if let Some(declared) = profile.model.as_deref()
        && declared != model.id
    {
        eprintln!(
            "refused: the profile is written for model {declared:?}, not {:?}",
            model.id
        );
        return ExitCode::from(2);
    }

    let mac12 = clean_mac(&args.mac);
    if !mac_is_valid(&mac12) {
        eprintln!("--mac must be a MAC address, got {:?}", args.mac);
        return ExitCode::from(2);
    }
    let salt = match read_secret_line(&args.fleet_salt_file) {
        Ok(salt) => salt,
        Err(e) => {
            eprintln!("--fleet-salt-file: {e}");
            return ExitCode::from(2);
        }
    };
    let seed = match read_key32(&args.signing_key_file) {
        Ok(seed) => seed,
        Err(e) => {
            eprintln!("--signing-key-file: {e}");
            return ExitCode::from(2);
        }
    };
    let key = match device_key(&mac12, &salt) {
        Ok(key) => key,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(2);
        }
    };

    // compile with the host secret store, like `profile render`, but
    // instantiate: the envelope carries the resolved plan, and an
    // unresolvable secret refuses before anything is sealed
    let compiled = match compile(
        &profile,
        None,
        &DeviceState::OpenWrt,
        model,
        Some(&conwrt_profiles::HostSecretStore),
    ) {
        Ok(compiled) => compiled,
        Err(e) => {
            eprintln!("planning refused: {e}");
            return ExitCode::from(1);
        }
    };
    let plan = compiled.instantiate();
    let unresolved = carries_placeholders(&plan);
    if !unresolved.is_empty() {
        eprintln!(
            "refused: the plan still carries placeholders: {}",
            unresolved.join(", ")
        );
        return ExitCode::from(1);
    }
    for warning in &plan.warnings {
        eprintln!("WARNING: {warning}");
    }

    let store = match Store::new(&args.out) {
        Ok(store) => store,
        Err(e) => {
            eprintln!("--out {}: {e}", args.out.display());
            return ExitCode::from(2);
        }
    };
    let epoch = match resolve_epoch(&args.epoch, &store, &mac12) {
        Ok(epoch) => epoch,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };

    // the guarded lifecycle, the SAME script the SSH executor would
    // run: staged-uci revert before mutation, and — when the plan
    // restarts networking — the deadman arm. The agent cancels after
    // verification; a severed channel leaves the deadman armed and the
    // device reverts at window expiry instead of staying wedged.
    let window = args.deadman_window.unwrap_or_else(deadman_window_secs);
    // the SAME answer the sealed script acts on: a plan that restarts
    // networking without committing a config arms nothing (there is
    // nothing to restore), and a payload that claimed otherwise would
    // wait for a cancel that never comes
    let deadman = plan.arms_deadman();
    let mut script = render_apply_script_windowed(&plan, window);
    let mut checks: Vec<conwrt_provision::envelope::PayloadCheck> = plan
        .verification
        .iter()
        .map(|check| conwrt_provision::envelope::PayloadCheck {
            description: check.description.clone(),
            command: check.command.clone(),
        })
        .collect();
    // the artifacts ride the SAME guarded script (still under `set -e`
    // and the deadman trap): fetch from the provisioning server — the
    // script's CONWRT_PROVISION_SERVER is the transport's base URL —
    // verify the fleet-signed digest, install, prove by digest. The
    // steps splice in BEFORE the service block: the plan's service ops
    // reference the very files the artifacts place (a service enable
    // for an init the artifact has not installed yet would die under
    // set -e — the ordering bug the VM e2e found).
    let mut artifact_block = String::new();
    let mut artifacts = Vec::new();
    for spec in &args.artifacts {
        match artifact_steps(spec) {
            Ok((name, steps, check)) => {
                artifact_block.push_str(&steps);
                checks.push(check);
                artifacts.push(name);
            }
            Err(message) => {
                eprintln!("--artifact {spec:?}: {message}");
                return ExitCode::from(2);
            }
        }
    }
    if !artifact_block.is_empty() {
        let at = script
            .find("\n# service ")
            .map(|i| i + 1)
            .unwrap_or(script.len());
        script.insert_str(at, &artifact_block);
    }
    let payload = Payload {
        profile_id: compiled.profile_id.clone(),
        model_id: model.id.clone(),
        epoch,
        script,
        deadman,
        checks,
    };
    let envelope = Envelope::seal(&payload, &mac12, &key, &seed, now_unix());
    let bytes = match serde_json::to_vec_pretty(&envelope) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("serialize: {e}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = store.put_envelope(&mac12, &bytes) {
        eprintln!("write {}: {e}", args.out.display());
        return ExitCode::from(2);
    }
    let pub_hex = fleet_public_hex(&seed);
    println!(
        "sealed epoch {epoch} for {mac12} into {} ({} checks{}, {} artifact(s)) — fleet pub {pub_hex}",
        args.out
            .join("envelopes")
            .join(format!("{mac12}.json"))
            .display(),
        payload.checks.len(),
        if deadman {
            format!(", deadman armed: {window}s revert window")
        } else {
            String::new()
        },
        artifacts.len()
    );
    ExitCode::SUCCESS
}

fn serve(dir: PathBuf, bind: String) -> ExitCode {
    let store = match Store::new(&dir) {
        Ok(store) => store,
        Err(e) => {
            eprintln!("--dir {}: {e}", dir.display());
            return ExitCode::from(2);
        }
    };
    match bind.parse() {
        Ok(address) => {
            let server = match conwrt_provision::server::Server::bind(store, address) {
                Ok(server) => server,
                Err(e) => {
                    eprintln!("bind {bind:?}: {e}");
                    return ExitCode::from(2);
                }
            };
            let address = server
                .local_addr()
                .map_err(|e| {
                    eprintln!("local_addr: {e}");
                    ExitCode::from(2)
                })
                .expect("just bound");
            eprintln!(
                "serving {} (ciphertext only) on {address} — Ctrl-C to stop",
                dir.display()
            );
            match server.serve_forever() {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("serve: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Err(_) => {
            eprintln!("--bind must be ip:port, got {bind:?}");
            ExitCode::from(2)
        }
    }
}

fn acks(dir: PathBuf) -> ExitCode {
    let store = match Store::new(&dir) {
        Ok(store) => store,
        Err(e) => {
            eprintln!("--dir {}: {e}", dir.display());
            return ExitCode::from(2);
        }
    };
    let acks_dir = dir.join("acks");
    let mut devices: Vec<String> = std::fs::read_dir(&acks_dir)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .filter_map(|entry| {
                    entry
                        .path()
                        .file_stem()
                        .map(|s| s.to_string_lossy().into_owned())
                })
                .collect()
        })
        .unwrap_or_default();
    devices.sort();
    if devices.is_empty() {
        println!("no acks yet");
        return ExitCode::SUCCESS;
    }
    for device in devices {
        match store.get_ack(&device) {
            Some(ack) => {
                let pass = ack.checks.iter().filter(|c| c.pass).count();
                // `deadman_cancelled` is false only when the payload armed
                // recovery and the cancel was never confirmed — a payload
                // without one reports true. The checks can all pass and
                // the device still reverts when the window ends.
                let status = match (ack.applied, pass == ack.checks.len(), ack.deadman_cancelled) {
                    (false, _, _) => "apply script FAILED",
                    (_, false, _) => "checks FAILED",
                    (_, _, false) => {
                        "RECOVERY PENDING: the deadman was armed and its cancel was not confirmed"
                    }
                    (true, true, true) => "complete",
                };
                println!(
                    "{device}: epoch {} — {}/{} checks pass, {status}",
                    ack.epoch,
                    pass,
                    ack.checks.len()
                );
                for check in &ack.checks {
                    if !check.pass {
                        println!("  FAILED: {}", check.description);
                    }
                }
                if !ack.deadman_cancelled {
                    println!(
                        "  PENDING REVERT: recovery stays armed; the device restores its \
                         previous configuration when the window ends"
                    );
                }
            }
            None => println!("{device}: unreadable ack"),
        }
    }
    ExitCode::SUCCESS
}

/// `conwrt provision artifact`: content-address a file into the store.
fn artifact(file: PathBuf, out: PathBuf) -> ExitCode {
    let bytes = match std::fs::read(&file) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("--file {}: {e}", file.display());
            return ExitCode::from(2);
        }
    };
    let store = match Store::new(&out) {
        Ok(store) => store,
        Err(e) => {
            eprintln!("--out {}: {e}", out.display());
            return ExitCode::from(2);
        }
    };
    let digest = hex(&sha2::Sha256::digest(&bytes));
    if let Err(e) = store.put_artifact(&digest, &bytes) {
        eprintln!("store: {e}");
        return ExitCode::from(2);
    }
    println!(
        "artifact {} ({}) stored — reference it with:",
        digest,
        file.display()
    );
    println!("  --artifact {digest}:<name>:<dest>:<mode>");
    ExitCode::SUCCESS
}

/// One `sha256:name:dest:mode` spec → (name, script steps, check).
///
/// The name must be a plain token (`[A-Za-z0-9._-]`) and the dest an
/// absolute path without quotes — anything else is refused rather
/// than quoted into a device-side script (fail-closed, no shell
/// injection surface at all).
fn artifact_steps(
    spec: &str,
) -> Result<(String, String, conwrt_provision::envelope::PayloadCheck), String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 4 {
        return Err(format!(
            "expected sha256:name:dest:mode ({} parts)",
            parts.len()
        ));
    }
    let [sha, name, dest, mode] = [parts[0], parts[1], parts[2], parts[3]];
    if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("the digest must be 64 hex characters".into());
    }
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err("the name must be [A-Za-z0-9._-]".into());
    }
    if !dest.starts_with('/') || dest.contains('\'') || dest.contains(' ') {
        return Err("the dest must be an absolute path without quotes or spaces".into());
    }
    let mode: u32 = u32::from_str_radix(mode, 8)
        .map_err(|_| format!("the mode must be octal digits, got {mode:?}"))?;
    if mode > 0o777 {
        return Err("the mode must be <= 0o777".into());
    }
    let temp = format!("/tmp/conwrt-provision.{name}");
    let target = format!("{dest}/{name}");
    // BusyBox has no `install` applet on OpenWrt: mv + chmod (the
    // digest was already verified in place, so the move cannot smuggle
    // different bytes)
    let steps = format!(
        "\n# --- artifact {name}: fleet-signed digest {sha} ---\n\
         \x20mkdir -p '{dest}'\n\
         \x20uclient-fetch -q -O '{temp}' \"$CONWRT_PROVISION_SERVER/artifact/{sha}\" 2>/dev/null \\\n\
         \x20 || wget -q -O '{temp}' \"$CONWRT_PROVISION_SERVER/artifact/{sha}\" \\\n\
         \x20 || curl -fsS -o '{temp}' \"$CONWRT_PROVISION_SERVER/artifact/{sha}\"\n\
         \x20echo '{sha}  {temp}' | sha256sum -c -\n\
         \x20mv '{temp}' '{target}'\n\
         \x20chmod {mode:o} '{target}'\n"
    );
    let check = conwrt_provision::envelope::PayloadCheck {
        description: format!("{target} is the fleet-signed artifact"),
        command: format!("test \"$(sha256sum '{target}' | cut -d' ' -f1)\" = '{sha}'"),
    };
    Ok((name.to_string(), steps, check))
}

fn keygen(out: PathBuf) -> ExitCode {
    let seed = random32();
    let text = conwrt_provision::keys::hex(&seed);
    // create 0600 BEFORE any secret byte is written (a 0644-then-chmod
    // window leaks the seed on umask-022 hosts), and propagate failures
    #[cfg(unix)]
    let write = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&out)
            .and_then(|mut file| std::io::Write::write_all(&mut file, text.as_bytes()))
    };
    #[cfg(not(unix))]
    let write = std::fs::write(&out, &text);
    if let Err(e) = write {
        eprintln!("write {}: {e}", out.display());
        return ExitCode::from(2);
    }
    println!(
        "fleet seed written to {} (0600) — keep it SOPS-encrypted in the private store, never in this repo",
        out.display()
    );
    let pub_hex = fleet_public_hex(&seed);
    println!("fleet pub (bake on devices): {pub_hex}");
    ExitCode::SUCCESS
}

fn resolve_epoch(epoch: &Option<String>, store: &Store, mac12: &str) -> Result<u64, String> {
    let current = store
        .get_envelope(mac12)
        .and_then(|bytes| serde_json::from_slice::<Envelope>(&bytes).ok())
        .map(|envelope| envelope.epoch)
        .unwrap_or(0);
    match epoch.as_deref() {
        None | Some("auto") => Ok(current + 1),
        Some(text) => text
            .parse()
            .map_err(|_| format!("--epoch must be a number or `auto`, got {text:?}"))
            .and_then(|epoch: u64| {
                if epoch <= current {
                    Err(format!(
                        "epoch {epoch} is not newer than the store's {current} — the device would refuse it as stale"
                    ))
                } else {
                    Ok(epoch)
                }
            }),
    }
}

/// Read a secret from a one-line file (never a CLI argument).
fn read_secret_line(path: &std::path::Path) -> Result<String, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let line = text.lines().next().unwrap_or_default().trim().to_string();
    if line.is_empty() {
        return Err(format!("{} is empty", path.display()));
    }
    Ok(line)
}

fn read_key32(path: &std::path::Path) -> Result<[u8; 32], String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    parse_key32(text.trim()).map_err(|e| format!("{}: {e}", path.display()))
}
