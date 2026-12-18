//! `conwrt recovery-flash`: a D-Link tinytcp recovery flash over kernel
//! sockets — the paced upload, then the connection that starts the write.
//!
//! Everything here is host-side orchestration of
//! [`conwrt_local_std::dlink`]. What makes it safe to point at a unit:
//! the model must *declare* the recipe this build implements (the model
//! JSON's `paced_upload` block), the image is checked against the pinned
//! sha256 and the factory envelope before any packet leaves, and one
//! recovery session takes one upload (a marker in the state directory,
//! cleared only by a confirmed flash or `--ack-power-cycled`).

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{Args, ValueEnum};
use conwrt_local_std::dlink::{
    DEFAULT_CHUNK_BYTES, FACTORY_MAGIC, FlashObserver, LinkSetup, Outcome, RecoveryConfig,
    SessionMarker, TRIGGER_PATH, TriggerChoice, flash, parse_sha256, preflight, trigger_armed,
};
use conwrt_types::model::DeviceModel;
use conwrt_types::registry::ModelRegistry;

/// The flash method this command implements.
pub const METHOD: &str = "recovery-http";

/// The upload route the recovery server is known to take.
const UPGRADE_ENDPOINT: &str = "/upgrade.cgi";

/// Which connection shape starts the flash after an accepted upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TriggerArg {
    /// Request and FIN in one segment (`TCP_CORK`).
    LastAck,
    /// The start page, then a FIN into the server's `FINWT2`.
    Dance,
    /// `lastack`, then `dance`, then our FIN on the upload connection.
    Auto,
}

impl From<TriggerArg> for TriggerChoice {
    fn from(arg: TriggerArg) -> Self {
        match arg {
            TriggerArg::LastAck => TriggerChoice::LastAck,
            TriggerArg::Dance => TriggerChoice::Dance,
            TriggerArg::Auto => TriggerChoice::Auto,
        }
    }
}

/// `conwrt recovery-flash` arguments.
#[derive(Debug, Args)]
pub struct RecoveryFlashArgs {
    /// Model id whose recovery-http recipe to use (e.g. dlink-covr-c1200-a1).
    #[arg(long)]
    pub model: String,
    /// Directory of model JSON files.
    #[arg(long, default_value = "models")]
    pub models_dir: PathBuf,
    /// Factory image for the recovery loader (its first bytes must be the
    /// model's recovery envelope). Required unless `--trigger-only`.
    #[arg(long)]
    pub image: Option<PathBuf>,
    /// Expected sha256 of the image, hex. There is no unpinned flash.
    #[arg(long)]
    pub sha256: Option<String>,
    /// Egress interface toward the unit.
    #[arg(long)]
    pub iface: String,
    /// Recovery server address (default: the model's recovery_ip).
    #[arg(long)]
    pub server: Option<Ipv4Addr>,
    /// Client address for the link (default: the model's client_ip).
    #[arg(long)]
    pub client_ip: Option<Ipv4Addr>,
    /// Add the client address (/32) and a host route with ip(8) before,
    /// and remove them after (CAP_NET_ADMIN). Without it the link must
    /// already be addressed and routed.
    #[arg(long)]
    pub setup_link: bool,
    /// Pre-seed a permanent neighbor entry for the recovery address.
    /// Off by default: the bootloader answers ARP itself, and this path
    /// is not field-verified.
    #[arg(long)]
    pub neigh_mac: Option<String>,
    /// Connection shape that starts the flash (default: the model's).
    #[arg(long, value_enum)]
    pub trigger: Option<TriggerArg>,
    /// Confirm the unit was power-cycled into recovery since the last
    /// attempt: clears the one-upload-per-session marker.
    #[arg(long)]
    pub ack_power_cycled: bool,
    /// Only send the trigger: the unit's session already holds an
    /// accepted image (an earlier run ended "armed, not triggered").
    /// Nothing is uploaded, and `--image`/`--sha256` have no place here.
    #[arg(long)]
    pub trigger_only: bool,
    /// After the flash starts, wait for this address to accept a TCP
    /// connection (the new firmware up).
    #[arg(long)]
    pub expect_ip: Option<Ipv4Addr>,
    /// Port `--expect-ip` is probed on.
    #[arg(long, default_value_t = 22)]
    pub expect_port: u16,
    /// How long to wait for `--expect-ip` (default: the model's
    /// flash_time_seconds plus a minute).
    #[arg(long)]
    pub expect_timeout: Option<u64>,
    /// Directory for the session markers (default: XDG state home).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Evaluate every gate — model, image, marker — and print the plan.
    /// No packet, no marker.
    #[arg(long)]
    pub dry_run: bool,
    /// Proceed without the typed confirmation.
    #[arg(long)]
    pub yes: bool,
}

/// What the model declares for this uploader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipe {
    /// The model id.
    pub model: String,
    /// The recovery server.
    pub server: Ipv4Addr,
    /// The client address the model documents.
    pub client_ip: Ipv4Addr,
    /// Upload chunk size in bytes.
    pub chunk_bytes: usize,
    /// Wait for one chunk's acknowledgement.
    pub ack_timeout: Duration,
    /// Wait for the trailer's acknowledgement (the verify block).
    pub final_ack_timeout: Duration,
    /// The model's default trigger ladder.
    pub trigger: TriggerChoice,
    /// Seconds the model expects the flash and reboot to take.
    pub flash_time_seconds: u64,
}

/// Read the recipe this command implements out of a model.
///
/// Every value the crate holds as a constant is checked against the
/// model's declaration: a model JSON that drifts from the implementation
/// fails here, before any socket exists.
pub fn resolve_recipe(model: &DeviceModel) -> Result<Recipe, String> {
    let method = model
        .flash_methods
        .as_ref()
        .and_then(|m| m.get(METHOD))
        .ok_or_else(|| format!("model {} has no `{METHOD}` method", model.id))?;

    let server = |what: &str, value: &Option<String>| {
        value
            .as_deref()
            .and_then(|v| v.parse::<Ipv4Addr>().ok())
            .ok_or_else(|| {
                format!(
                    "model {}: `{METHOD}.{what}` is missing or not IPv4",
                    model.id
                )
            })
    };
    let server_ip = server("recovery_ip", &method.recovery_ip)?;
    let client_ip = server("client_ip", &method.client_ip)?;
    if server_ip == client_ip {
        return Err(format!(
            "model {}: recovery_ip and client_ip are the same address",
            model.id
        ));
    }
    match method.upload_endpoint.as_deref() {
        Some(UPGRADE_ENDPOINT) => {}
        other => {
            return Err(format!(
                "model {}: upload_endpoint {other:?} is not {UPGRADE_ENDPOINT:?}; this uploader only speaks the tinytcp route",
                model.id
            ));
        }
    }

    let magic = method
        .extras
        .get("recovery_image_magic")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            format!(
                "model {} does not declare `{METHOD}.recovery_image_magic`: its recovery envelope is unknown, so no image can be checked",
                model.id
            )
        })?;
    if magic.as_bytes() != FACTORY_MAGIC {
        return Err(format!(
            "model {}: recovery_image_magic {magic:?} is not the {:?} envelope this build checks",
            model.id,
            String::from_utf8_lossy(FACTORY_MAGIC)
        ));
    }

    let paced = method
        .extras
        .get("paced_upload")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            format!(
                "model {} does not declare `{METHOD}.paced_upload`: the kernel-socket recovery flash is not proven on it",
                model.id
            )
        })?;
    let number = |key: &str| -> Result<u64, String> {
        paced
            .get(key)
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| {
                format!(
                    "model {}: `paced_upload.{key}` is missing or not a number",
                    model.id
                )
            })
    };
    let chunk_bytes = usize::try_from(number("chunk_bytes")?).map_err(|_| {
        format!(
            "model {}: `paced_upload.chunk_bytes` does not fit",
            model.id
        )
    })?;
    if chunk_bytes == 0 || chunk_bytes > DEFAULT_CHUNK_BYTES {
        return Err(format!(
            "model {}: `paced_upload.chunk_bytes` must be 1..={DEFAULT_CHUNK_BYTES}, is {chunk_bytes}",
            model.id
        ));
    }
    let trigger_path = paced
        .get("trigger_path")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("model {}: `paced_upload.trigger_path` is missing", model.id))?;
    if trigger_path != TRIGGER_PATH {
        return Err(format!(
            "model {}: `paced_upload.trigger_path` is {trigger_path:?}, this build sends {TRIGGER_PATH:?}",
            model.id
        ));
    }
    let trigger = match paced.get("trigger").and_then(serde_json::Value::as_str) {
        Some("lastack") => TriggerChoice::LastAck,
        Some("dance") => TriggerChoice::Dance,
        Some("auto") => TriggerChoice::Auto,
        other => {
            return Err(format!(
                "model {}: `paced_upload.trigger` is {other:?}, expected lastack, dance or auto",
                model.id
            ));
        }
    };
    let flash_time_seconds = method.flash_time_seconds.map_or(180, u64::from);

    Ok(Recipe {
        model: model.id.clone(),
        server: server_ip,
        client_ip,
        chunk_bytes,
        ack_timeout: Duration::from_secs(number("ack_timeout_seconds")?),
        final_ack_timeout: Duration::from_secs(number("trailer_ack_timeout_seconds")?),
        trigger,
        flash_time_seconds,
    })
}

/// Find the model in `dir`.
pub fn find_model(dir: &Path, id: &str) -> Result<DeviceModel, String> {
    let (registry, invalid) =
        ModelRegistry::load_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if let Some(bad) = invalid.first() {
        return Err(format!(
            "{}: invalid ({}); fix the corpus first",
            bad.path.display(),
            bad.problems.join("; ")
        ));
    }
    registry
        .models()
        .iter()
        .find(|m| m.id == id)
        .cloned()
        .ok_or_else(|| {
            format!(
                "no model {id:?} in {} ({} models loaded)",
                dir.display(),
                registry.models().len()
            )
        })
}

/// Build the client configuration from a recipe and the command line.
pub fn build_config(args: &RecoveryFlashArgs, recipe: &Recipe) -> RecoveryConfig {
    let mut cfg = RecoveryConfig::new(args.server.unwrap_or(recipe.server));
    cfg.iface = Some(args.iface.clone());
    let client_ip = args.client_ip.unwrap_or(recipe.client_ip);
    // an addressed link binds its source; with --setup-link the address
    // is ours to add, so it is bound either way
    cfg.client_ip = Some(client_ip);
    cfg.chunk_bytes = recipe.chunk_bytes;
    cfg.ack_timeout = recipe.ack_timeout;
    cfg.final_ack_timeout = recipe.final_ack_timeout;
    cfg.trigger = args.trigger.map_or(recipe.trigger, Into::into);
    cfg.state_dir = args.state_dir.clone();
    cfg
}

/// Exit codes: `0` the flash started (and `--expect-ip`, when given,
/// answered); `1` the operator stopped at the confirmation; `2` a gate
/// or transport failure — a bad image, an unknown model, a used session
/// marker, an unreachable unit (no marker: nothing was sent), or an
/// upload that broke off (the marker stays: power-cycle before trying
/// again); `3` the unit refused the
/// image; `4` the unit accepted it but no trigger started the flash
/// (the session stays armed: `--trigger-only`, or a power-cycle);
/// `5` the flash started but `--expect-ip` did not answer in time.
pub fn run(args: RecoveryFlashArgs) -> ExitCode {
    match execute(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("conwrt: recovery-flash: {e}");
            ExitCode::from(2)
        }
    }
}

/// The image a flash uploads: read, and checked against the pinned
/// sha256 and the model's recovery envelope.
#[derive(Debug)]
struct PinnedImage {
    bytes: Vec<u8>,
    sha256: [u8; 32],
}

/// The image a flash uploads, or `Ok(None)` for a run that uploads
/// nothing.
fn image_to_flash(args: &RecoveryFlashArgs) -> Result<Option<PinnedImage>, String> {
    if args.trigger_only {
        if args.image.is_some() || args.sha256.is_some() {
            return Err(String::from(
                "--trigger-only uploads nothing: drop --image and --sha256",
            ));
        }
        return Ok(None);
    }
    let (Some(path), Some(pinned)) = (&args.image, &args.sha256) else {
        return Err(String::from(
            "a flash needs --image and --sha256 (there is no unpinned flash)",
        ));
    };
    let expected = parse_sha256(pinned)?;
    let image = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    preflight(&image, &expected, FACTORY_MAGIC).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Some(PinnedImage {
        bytes: image,
        sha256: expected,
    }))
}

/// Notes to stdout, the progress line to stderr.
struct Printer {
    progress_open: bool,
}

impl Printer {
    fn end_progress(&mut self) {
        if self.progress_open {
            eprintln!();
            self.progress_open = false;
        }
    }
}

impl FlashObserver for Printer {
    fn note(&mut self, line: String) {
        self.end_progress();
        println!("conwrt: {line}");
    }

    fn progress(&mut self, sent: u64, total: u64) {
        let pct = if total == 0 {
            100.0
        } else {
            sent as f64 * 100.0 / total as f64
        };
        eprint!("\rconwrt: upload {pct:5.1}%  {sent}/{total} bytes");
        let _ = std::io::stderr().flush();
        self.progress_open = true;
    }
}

impl Drop for Printer {
    fn drop(&mut self) {
        self.end_progress();
    }
}

fn confirm(plan: &str) -> bool {
    println!("{plan}");
    print!("Type 'flash' to proceed: ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    line.trim().eq_ignore_ascii_case("flash")
}

/// Probe `addr` until it accepts a connection or `budget` runs out.
async fn wait_for_tcp(addr: SocketAddr, budget: Duration) -> bool {
    let started = Instant::now();
    while started.elapsed() < budget {
        let attempt =
            tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(addr))
                .await;
        if attempt.is_ok_and(|r| r.is_ok()) {
            return true;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    false
}

/// The one-upload-per-session gate. Either the operator confirms the
/// unit was power-cycled — the marker is cleared, and a dry run says it
/// would be — or the marker must not exist (`ARMED`, for a trigger-only
/// run).
fn session_gate(
    args: &RecoveryFlashArgs,
    marker: &SessionMarker,
    server: Ipv4Addr,
) -> Result<(), String> {
    if args.trigger_only && args.ack_power_cycled {
        return Err(String::from(
            "--trigger-only needs the armed marker that --ack-power-cycled would clear: a power-cycle discards the accepted image, so run a full flash instead",
        ));
    }
    if args.ack_power_cycled {
        if args.dry_run {
            println!(
                "conwrt: dry run — the session marker {} would be cleared on your acknowledgement",
                marker.path().display()
            );
            return Ok(());
        }
        marker
            .clear()
            .map_err(|e| format!("cannot clear the session marker: {e}"))?;
        println!(
            "conwrt: session marker cleared on your acknowledgement ({})",
            marker.path().display()
        );
        return Ok(());
    }
    if args.trigger_only {
        marker.armed(server).map_err(|e| e.to_string())
    } else {
        marker.check(server).map_err(|e| e.to_string())
    }
}

fn execute(args: &RecoveryFlashArgs) -> Result<ExitCode, String> {
    let model = find_model(&args.models_dir, &args.model)?;
    let recipe = resolve_recipe(&model)?;
    let cfg = build_config(args, &recipe);
    let upload = image_to_flash(args)?;
    let marker = SessionMarker::for_config(&cfg);
    session_gate(args, &marker, *cfg.server.ip())?;

    let client = cfg
        .client_ip
        .map_or_else(|| String::from("<unbound>"), |ip| ip.to_string());
    let trigger = args.trigger.map_or(recipe.trigger, Into::into);
    let plan = match (&upload, &args.image) {
        (Some(image), Some(path)) => format!(
            "about to flash {} over {}\n  image   {} ({} bytes; sha256 and {:?} envelope checked)\n  server  {} port 80, client address {}\n  upload  {}-byte chunks, one acknowledgement each; trigger {:?}\nThe upload is irreversible once the unit accepts it.",
            recipe.model,
            args.iface,
            path.display(),
            image.bytes.len(),
            String::from_utf8_lossy(FACTORY_MAGIC),
            cfg.server.ip(),
            client,
            cfg.chunk_bytes,
            trigger,
        ),
        _ => format!(
            "about to trigger the armed session of {} over {}\n  server  {} port 80, client address {}\n  nothing is uploaded; trigger {:?}\nThe flash is irreversible once the trigger takes.",
            recipe.model,
            args.iface,
            cfg.server.ip(),
            client,
            trigger,
        ),
    };
    if args.dry_run {
        println!("{plan}");
        println!("conwrt: dry run — every gate passed; nothing was sent");
        return Ok(ExitCode::SUCCESS);
    }
    if !args.yes && !confirm(&plan) {
        println!("conwrt: stopped at the confirmation; nothing was sent");
        return Ok(ExitCode::from(1));
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    // The run owns only what it puts on the link itself. An address, a
    // route or the wanted neighbor entry it finds in place is used as it
    // is, and nothing that was there before comes off.
    let link = if args.setup_link {
        let setup = LinkSetup {
            iface: args.iface.clone(),
            client_ip: cfg.client_ip.unwrap_or(recipe.client_ip),
            server: *cfg.server.ip(),
            neigh_mac: args.neigh_mac.clone(),
        };
        let lease = runtime
            .block_on(setup.apply())
            .map_err(|e| format!("link setup: {e}"))?;
        for line in &lease.adopted {
            println!("conwrt: link: {line}");
        }
        let undo: Vec<String> = lease.undo_cmds().iter().map(|cmd| cmd.join(" ")).collect();
        if !undo.is_empty() {
            println!(
                "conwrt: link: what this run added comes off when it ends; if it is interrupted, \
                 remove it with: {}",
                undo.join(" && ")
            );
        }
        Some(lease)
    } else {
        None
    };

    let flashed = runtime.block_on(async {
        let mut printer = Printer {
            progress_open: false,
        };
        match &upload {
            Some(image) => flash(&image.bytes, &image.sha256, &cfg, &mut printer).await,
            None => trigger_armed(&cfg, &mut printer).await,
        }
    });

    // The run decides its exit code first — report, then the wait for the
    // new firmware, which may need the addressing this run put on the link
    // to reach the unit. What the run put on the link comes off after
    // that, on every path.
    let expect = args.expect_ip.map(|ip| (ip, args.expect_port));
    let budget = Duration::from_secs(
        args.expect_timeout
            .unwrap_or(recipe.flash_time_seconds + 60),
    );
    let exit = after_the_run(&runtime, flashed, expect, budget);
    if let Some(link) = &link {
        let undone = !link.undo_cmds().is_empty();
        for (cmd, outcome) in runtime.block_on(link.teardown()) {
            if let Err(e) = outcome {
                eprintln!("conwrt: link teardown `{:?}` failed: {e}", cmd.join(" "));
            }
        }
        if undone {
            println!("conwrt: link: what this run added is off again");
        }
    }
    exit
}

/// The exit code of a run that has ended: its report, then — once the
/// write was started — the wait for the new firmware, if one was asked
/// for. Nothing is taken off the link here: that is the caller's last
/// step, so that the wait keeps the path it needs.
fn after_the_run(
    runtime: &tokio::runtime::Runtime,
    flashed: Result<conwrt_local_std::dlink::FlashReport, conwrt_local_std::dlink::FlashError>,
    expect: Option<(Ipv4Addr, u16)>,
    budget: Duration,
) -> Result<ExitCode, String> {
    let report = flashed.map_err(|e| e.to_string())?;
    println!("conwrt: {report}");
    match report.outcome {
        Outcome::Triggered => {}
        Outcome::NotArmed(_) => return Ok(ExitCode::from(3)),
        Outcome::ArmedNotTriggered => {
            eprintln!(
                "conwrt: the unit holds the accepted image but no trigger started the flash. Once it listens again, the same command with --trigger-only sends only the trigger; a power-cycle abandons the session (then --ack-power-cycled on the next flash)"
            );
            return Ok(ExitCode::from(4));
        }
    }
    let Some((ip, port)) = expect else {
        return Ok(ExitCode::SUCCESS);
    };
    println!("conwrt: waiting up to {budget:?} for {ip} to answer");
    let answered = runtime.block_on(wait_for_tcp(SocketAddr::new(ip.into(), port), budget));
    if !answered {
        eprintln!(
            "conwrt: {ip} did not answer within {budget:?}; the flash was triggered — check the unit before doing anything else"
        );
        return Ok(ExitCode::from(5));
    }
    println!("conwrt: {ip} is up");
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    /// A command made of only these arguments (the real one is a variant
    /// of the CLI enum).
    #[derive(Parser)]
    struct Only {
        #[command(flatten)]
        recovery_flash: RecoveryFlashArgs,
    }

    fn parse(argv: Vec<&str>) -> Result<RecoveryFlashArgs, clap::error::Error> {
        Only::try_parse_from(argv).map(|only| only.recovery_flash)
    }
    use std::net::SocketAddrV4;

    fn corpus() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../models")
    }

    fn shipped() -> serde_json::Value {
        let text = std::fs::read_to_string(corpus().join("dlink-covr-c1200-a1.json"))
            .expect("shipped model file");
        serde_json::from_str(&text).expect("valid JSON")
    }

    /// The shipped model with `path` set to `value`, or removed.
    fn mutated(path: &[&str], value: Option<serde_json::Value>) -> DeviceModel {
        let mut json = shipped();
        let (last, parents) = path.split_last().expect("path");
        let mut at = &mut json;
        for key in parents {
            at = at.get_mut(*key).expect("path exists");
        }
        match value {
            Some(value) => at[last] = value,
            None => {
                assert!(at.as_object_mut().expect("object").remove(*last).is_some());
            }
        }
        serde_json::from_value(json).expect("still a model")
    }

    #[test]
    fn the_shipped_model_declares_the_recipe_this_build_implements() {
        let model = find_model(&corpus(), "dlink-covr-c1200-a1").expect("shipped");
        assert_eq!(
            resolve_recipe(&model),
            Ok(Recipe {
                model: String::from("dlink-covr-c1200-a1"),
                server: Ipv4Addr::new(192, 168, 0, 50),
                client_ip: Ipv4Addr::new(192, 168, 0, 10),
                chunk_bytes: 512,
                ack_timeout: Duration::from_secs(10),
                final_ack_timeout: Duration::from_secs(75),
                trigger: TriggerChoice::Auto,
                flash_time_seconds: 180,
            })
        );
    }

    #[test]
    fn a_model_that_drifts_from_the_implementation_is_refused() {
        // must-flag table: each row is a model JSON that must NOT flash
        let rows: Vec<(Vec<&str>, Option<serde_json::Value>, &str)> = vec![
            (
                vec!["flash_methods", "recovery-http"],
                None,
                "has no `recovery-http` method",
            ),
            (
                vec!["flash_methods", "recovery-http", "recovery_ip"],
                None,
                "`recovery-http.recovery_ip` is missing",
            ),
            (
                vec!["flash_methods", "recovery-http", "recovery_ip"],
                Some(serde_json::json!("192.168.0.10")),
                "the same address",
            ),
            (
                vec!["flash_methods", "recovery-http", "upload_endpoint"],
                Some(serde_json::json!("/fwupgrade.cgi")),
                "only speaks the tinytcp route",
            ),
            (
                vec!["flash_methods", "recovery-http", "recovery_image_magic"],
                None,
                "recovery_image_magic",
            ),
            (
                vec!["flash_methods", "recovery-http", "recovery_image_magic"],
                Some(serde_json::json!("hsqs")),
                "not the \"SHRS\" envelope",
            ),
            (
                vec!["flash_methods", "recovery-http", "paced_upload"],
                None,
                "does not declare `recovery-http.paced_upload`",
            ),
            (
                vec![
                    "flash_methods",
                    "recovery-http",
                    "paced_upload",
                    "chunk_bytes",
                ],
                Some(serde_json::json!(1024)),
                "1..=512",
            ),
            (
                vec![
                    "flash_methods",
                    "recovery-http",
                    "paced_upload",
                    "ack_timeout_seconds",
                ],
                None,
                "ack_timeout_seconds",
            ),
            (
                vec![
                    "flash_methods",
                    "recovery-http",
                    "paced_upload",
                    "trigger_path",
                ],
                Some(serde_json::json!("/cgi-bin/trigger")),
                "this build sends \"/bgb.jpg\"",
            ),
            (
                vec!["flash_methods", "recovery-http", "paced_upload", "trigger"],
                Some(serde_json::json!("close")),
                "expected lastack, dance or auto",
            ),
        ];
        for (path, value, needle) in rows {
            let model = mutated(&path, value);
            let err = resolve_recipe(&model).expect_err("must be refused");
            assert!(err.contains(needle), "{path:?}: {err}");
            assert!(
                err.contains("dlink-covr-c1200-a1"),
                "names the model: {err}"
            );
        }
        // the untouched model is the positive control
        assert!(
            resolve_recipe(&mutated(
                &["id"],
                Some(serde_json::json!("dlink-covr-c1200-a1"))
            ))
            .is_ok()
        );
    }

    #[test]
    fn another_models_recovery_method_does_not_pass() {
        // the x1860 runs a one-request uIP server, not tinytcp: no recipe
        let model = find_model(&corpus(), "dlink-covr-x1860-a1").expect("shipped");
        let err = resolve_recipe(&model).expect_err("no recipe there");
        assert!(err.contains("only speaks the tinytcp route"), "{err}");
        assert!(find_model(&corpus(), "dlink-covr-c1200-a9").is_err());
    }

    fn args(extra: &[&str]) -> RecoveryFlashArgs {
        let mut argv = vec![
            "conwrt",
            "--model",
            "dlink-covr-c1200-a1",
            "--image",
            "factory.bin",
            "--sha256",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--iface",
            "wlan9",
        ];
        argv.extend(extra.iter().copied());
        parse(argv).expect("arguments parse")
    }

    #[test]
    fn arguments_fill_the_model_recipe_and_the_command_line_overrides_it() {
        let recipe =
            resolve_recipe(&find_model(&corpus(), "dlink-covr-c1200-a1").expect("shipped"))
                .expect("recipe");

        let cfg = build_config(&args(&[]), &recipe);
        assert_eq!(
            cfg.server,
            SocketAddrV4::new(Ipv4Addr::new(192, 168, 0, 50), 80)
        );
        assert_eq!(cfg.iface.as_deref(), Some("wlan9"));
        // the client address is bound as the source address
        assert_eq!(cfg.client_ip, Some(Ipv4Addr::new(192, 168, 0, 10)));
        assert_eq!(cfg.chunk_bytes, 512);
        assert_eq!(cfg.ack_timeout, Duration::from_secs(10));
        assert_eq!(cfg.final_ack_timeout, Duration::from_secs(75));
        assert_eq!(cfg.trigger, TriggerChoice::Auto);
        assert_eq!(cfg.state_dir, None);

        let cfg = build_config(
            &args(&[
                "--server",
                "192.0.2.50",
                "--client-ip",
                "192.0.2.10",
                "--trigger",
                "dance",
                "--state-dir",
                "/tmp/conwrt-state",
            ]),
            &recipe,
        );
        assert_eq!(
            cfg.server,
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 50), 80)
        );
        assert_eq!(cfg.client_ip, Some(Ipv4Addr::new(192, 0, 2, 10)));
        assert_eq!(cfg.trigger, TriggerChoice::Dance);
        assert_eq!(
            cfg.state_dir.as_deref(),
            Some(Path::new("/tmp/conwrt-state"))
        );
        // the model's pacing is not overridable from the command line
        assert_eq!(cfg.chunk_bytes, 512);
    }

    /// A file that passes the image gates, with its sha256.
    fn good_image(dir: &Path) -> (String, String) {
        let mut bytes = FACTORY_MAGIC.to_vec();
        bytes.extend(std::iter::repeat_n(0x5a, 256 * 1024));
        use sha2::{Digest, Sha256};
        let sha = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let path = dir.join("factory.bin");
        std::fs::write(&path, &bytes).expect("write image");
        (path.to_str().expect("utf-8 path").to_owned(), sha)
    }

    #[test]
    fn there_is_no_unpinned_or_interface_less_flash() {
        let dir = tempfile::tempdir().expect("dir");
        let (image, sha) = good_image(dir.path());

        // the interface and the model are clap's to require
        assert!(
            parse(vec![
                "conwrt", "--model", "m", "--image", &image, "--sha256", &sha
            ])
            .is_err()
        );
        assert!(
            parse(vec![
                "conwrt", "--image", &image, "--sha256", &sha, "--iface", "wlan9"
            ])
            .is_err()
        );

        // the pin and the image are the gate's to require
        let mut no_pin = parse(vec![
            "conwrt", "--model", "m", "--iface", "wlan9", "--image", &image,
        ])
        .expect("clap is satisfied without a pin");
        assert!(
            image_to_flash(&no_pin)
                .expect_err("no pin")
                .contains("no unpinned flash")
        );
        let mut no_image = parse(vec![
            "conwrt", "--model", "m", "--iface", "wlan9", "--sha256", &sha,
        ])
        .expect("clap is satisfied without an image");
        assert!(
            image_to_flash(&no_image)
                .expect_err("no image")
                .contains("--image and --sha256")
        );

        // a pin that does not match is refused
        no_pin.sha256 = Some("ab".repeat(32));
        assert!(
            image_to_flash(&no_pin)
                .expect_err("wrong pin")
                .contains("sha256 mismatch")
        );

        // the matching pair passes, and comes back as what will be sent
        no_pin.sha256 = Some(sha.clone());
        let pinned = image_to_flash(&no_pin)
            .expect("gates pass")
            .expect("an upload");
        assert_eq!(pinned.bytes.len(), 4 + 256 * 1024);
        assert_eq!(pinned.sha256, parse_sha256(&sha).expect("hex"));

        // --trigger-only uploads nothing: an image is a contradiction...
        no_image.trigger_only = true;
        assert!(
            image_to_flash(&no_image)
                .expect_err("image with --trigger-only")
                .contains("--trigger-only uploads nothing")
        );
        // ...and alone it needs no image and no pin
        let mut bare = parse(vec!["conwrt", "--model", "m", "--iface", "wlan9"]).expect("clap");
        assert!(
            image_to_flash(&bare)
                .expect_err("neither an image nor --trigger-only")
                .contains("no unpinned flash")
        );
        bare.trigger_only = true;
        assert!(image_to_flash(&bare).expect("nothing to upload").is_none());
    }

    #[test]
    fn the_command_is_wired_into_the_cli() {
        // the whole command tree is built on the stack; a test thread's
        // 2 MiB is not enough for it in a debug build
        let child = std::thread::Builder::new()
            .stack_size(32 << 20)
            .spawn(the_command_is_wired_into_the_cli_inner)
            .expect("spawn");
        child.join().expect("test thread");
    }

    fn the_command_is_wired_into_the_cli_inner() {
        let cli = crate::Cli::try_parse_from([
            "conwrt",
            "recovery-flash",
            "--model",
            "dlink-covr-c1200-a1",
            "--iface",
            "wlan9",
            "--trigger-only",
            "--dry-run",
        ])
        .expect("parses");
        match cli.command {
            crate::Command::RecoveryFlash { recovery_flash } => {
                assert!(recovery_flash.dry_run);
                assert!(recovery_flash.trigger_only);
                assert!(!recovery_flash.yes);
                assert!(!recovery_flash.setup_link);
                assert!(recovery_flash.image.is_none());
                assert!(recovery_flash.sha256.is_none());
                assert_eq!(recovery_flash.expect_port, 22);
            }
            _ => panic!("the arguments landed on another command"),
        }
    }

    /// The shipped model's recipe and a fresh state directory, with
    /// `extra` on the command line.
    fn gate(extra: &[&str], dir: &Path) -> (RecoveryFlashArgs, Recipe, SessionMarker) {
        let mut argv: Vec<&str> = vec!["conwrt", "--model", "dlink-covr-c1200-a1", "--iface", "lo"];
        argv.extend_from_slice(extra);
        let mut args = parse(argv).expect("arguments");
        args.state_dir = Some(dir.to_path_buf());
        let recipe =
            resolve_recipe(&find_model(&corpus(), "dlink-covr-c1200-a1").expect("shipped"))
                .expect("recipe");
        let marker = SessionMarker::for_config(&build_config(&args, &recipe));
        (args, recipe, marker)
    }

    fn spent(dir: &Path) {
        std::fs::create_dir_all(dir).expect("state dir");
        std::fs::write(
            dir.join("recovery-192.168.0.50.used"),
            "UPLOAD-STARTED 2026-12-18T16:19:36Z",
        )
        .expect("marker");
    }

    #[test]
    fn a_used_session_is_cleared_only_on_the_acknowledged_power_cycle() {
        let dir = tempfile::tempdir().expect("dir");
        spent(dir.path());
        let (mut args, recipe, marker) = gate(&[], dir.path());

        let refused = session_gate(&args, &marker, recipe.server).expect_err("used session");
        assert!(refused.contains("--ack-power-cycled"), "{refused}");
        assert!(marker.path().exists(), "a refusal changes nothing");

        // the acknowledgement used to sit behind the very gate it clears
        args.ack_power_cycled = true;
        session_gate(&args, &marker, recipe.server).expect("acknowledged");
        assert!(!marker.path().exists(), "cleared");
    }

    #[test]
    fn a_dry_run_clears_nothing() {
        let dir = tempfile::tempdir().expect("dir");
        spent(dir.path());
        let (args, recipe, marker) = gate(&["--ack-power-cycled", "--dry-run"], dir.path());

        session_gate(&args, &marker, recipe.server).expect("would be cleared");

        assert!(marker.path().exists(), "a dry run leaves the marker");
    }

    #[test]
    fn a_trigger_needs_the_armed_marker_and_no_power_cycle() {
        let dir = tempfile::tempdir().expect("dir");
        spent(dir.path());
        let (mut args, recipe, marker) = gate(&["--trigger-only"], dir.path());

        // a spent-but-not-accepted session has nothing to trigger
        assert!(
            session_gate(&args, &marker, recipe.server).is_err(),
            "UPLOAD-STARTED is not ARMED"
        );

        // the acknowledgement would throw the accepted image away
        args.ack_power_cycled = true;
        let refused = session_gate(&args, &marker, recipe.server).expect_err("contradiction");
        assert!(refused.contains("--trigger-only"), "{refused}");
        assert!(marker.path().exists(), "still there");

        args.ack_power_cycled = false;
        std::fs::write(marker.path(), "ARMED 2026-12-18T16:20:41Z").expect("armed");
        session_gate(&args, &marker, recipe.server).expect("armed session");
        assert!(
            marker.path().exists(),
            "a trigger-only run keeps its marker until the flash"
        );
    }

    #[test]
    fn a_fresh_session_passes_the_gate() {
        let dir = tempfile::tempdir().expect("dir");
        let (args, recipe, marker) = gate(&[], dir.path());

        session_gate(&args, &marker, recipe.server).expect("fresh");
        assert!(!marker.path().exists());
    }

    /// A finished run's report, as `flash()` returns it once the trigger
    /// took.
    fn triggered() -> conwrt_local_std::dlink::FlashReport {
        conwrt_local_std::dlink::FlashReport {
            server: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 50), 0),
            image_len: 1024 * 1024,
            connect: Duration::ZERO,
            upload: None,
            listening_again: None,
            triggers: Vec::new(),
            dark_after: None,
            outcome: Outcome::Triggered,
            carrier_changes: None,
        }
    }

    #[test]
    fn a_triggered_run_ends_in_its_boot_check_verdict() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        // no --expect-ip: the run is over once the report is out
        let exit = after_the_run(&runtime, Ok(triggered()), None, Duration::from_secs(1));
        assert_eq!(exit.expect("report"), ExitCode::SUCCESS);

        // Positive control: a port with a listener on it answers at once.
        let open = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let open_port = open.local_addr().expect("addr").port();
        let exit = after_the_run(
            &runtime,
            Ok(triggered()),
            Some((Ipv4Addr::LOCALHOST, open_port)),
            Duration::from_secs(5),
        );
        assert_eq!(exit.expect("report"), ExitCode::SUCCESS);
        drop(open);

        // a port that was free a moment ago: nothing answers there, so the
        // wait runs out and the run says so with exit 5
        let closed = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            probe.local_addr().expect("addr").port()
        };
        let exit = after_the_run(
            &runtime,
            Ok(triggered()),
            Some((Ipv4Addr::LOCALHOST, closed)),
            Duration::from_millis(1),
        );
        assert_eq!(exit.expect("report"), ExitCode::from(5));

        // armed, not triggered: 4, and no boot check at all
        let armed = conwrt_local_std::dlink::FlashReport {
            outcome: Outcome::ArmedNotTriggered,
            ..triggered()
        };
        let exit = after_the_run(
            &runtime,
            Ok(armed),
            Some((Ipv4Addr::LOCALHOST, closed)),
            Duration::ZERO,
        );
        assert_eq!(exit.expect("report"), ExitCode::from(4));

        // a run that failed before any trigger: its error, not an exit code
        let failed = after_the_run(
            &runtime,
            Err(conwrt_local_std::dlink::FlashError::Io {
                op: String::from("connect"),
                source: std::io::Error::other("refused"),
            }),
            None,
            Duration::ZERO,
        );
        assert!(failed.expect_err("the run's error").contains("connect"));
    }
}
