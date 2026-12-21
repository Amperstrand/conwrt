//! # conwrt-provision-agent
//!
//! The device half of `provision.v1` (docs/PROVISION-V1.md): polls the
//! provisioning server, verifies the fleet signature, opens the
//! envelope with this device's key, applies the payload script, runs
//! the read-only checks, and acknowledges. Runs on OpenWrt (static
//! musl build) and on any Linux for tests.
//!
//! Arguments are hand-rolled (no clap): the binary must stay small and
//! dependency-light for cross-compilation onto flash-sized devices.
//!
//! ```text
//! conwrt-provision-agent --server 192.168.102.1:8080 \
//!     --device-mac aa:bb:cc:dd:ee:ff \
//!     --device-key /etc/conwrt/device.key \
//!     --fleet-pubkey /etc/conwrt/fleet.pub \
//!     --state /etc/conwrt/provision.json \
//!     --interval 30
//! ```
//!
//! `--once` (default without `--interval`) is the init.d/cron shape.

use std::path::PathBuf;
use std::process::ExitCode;

use conwrt_provision::agent::{Agent, HttpTransport, Outcome, load_agent, resolve, run_cycle};

struct Args {
    server: String,
    device_mac: String,
    device_key: PathBuf,
    fleet_pubkey: PathBuf,
    state: PathBuf,
    deadman_dir: Option<PathBuf>,
    interval: Option<u64>,
}

fn parse_args() -> Result<Args, String> {
    let mut server = None;
    let mut device_mac = None;
    let mut device_key = None;
    let mut fleet_pubkey = None;
    let mut state = None;
    let mut deadman_dir = None;
    let mut interval: Option<u64> = None;
    let mut argv = std::env::args().skip(1);
    while let Some(arg) = argv.next() {
        let mut value = || argv.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--server" => server = Some(value()?),
            "--device-mac" => device_mac = Some(value()?),
            "--device-key" => device_key = Some(PathBuf::from(value()?)),
            "--fleet-pubkey" => fleet_pubkey = Some(PathBuf::from(value()?)),
            "--state" => state = Some(PathBuf::from(value()?)),
            "--deadman-dir" => deadman_dir = Some(PathBuf::from(value()?)),

            "--interval" => {
                let text = value()?;
                interval = Some(
                    text.parse()
                        .map_err(|_| format!("--interval {text:?}: not a number"))?,
                );
            }
            "--once" => interval = Some(0),
            "--help" | "-h" => {
                print!("{}", include_str!("../README.md"));
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(Args {
        server: server.ok_or("--server is required")?,
        device_mac: device_mac.ok_or("--device-mac is required")?,
        device_key: device_key.ok_or("--device-key is required")?,
        fleet_pubkey: fleet_pubkey.ok_or("--fleet-pubkey is required")?,
        state: state.ok_or("--state is required")?,
        deadman_dir,

        interval,
    })
}

/// Print + flush: under procd the stdout is a pipe, and a pipe-blocked
/// buffer would swallow every log line until exit.
fn say(text: &str) {
    use std::io::Write as _;
    println!("{text}");
    let _ = std::io::stdout().flush();
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(error) => {
            eprintln!("conwrt-provision-agent: {error}");
            return ExitCode::from(2);
        }
    };
    let agent = match load_agent(&args.device_mac, &args.device_key, &args.fleet_pubkey) {
        Ok(agent) => agent,
        Err(error) => {
            eprintln!("conwrt-provision-agent: config: {error}");
            return ExitCode::from(2);
        }
    };
    let agent = if let Some(dir) = &args.deadman_dir {
        Agent {
            deadman_root: dir.clone(),
            ..agent
        }
    } else {
        agent
    };
    let address = match resolve(&args.server) {
        Ok(address) => address,
        Err(error) => {
            eprintln!("conwrt-provision-agent: {}: {error}", args.server);
            return ExitCode::from(2);
        }
    };
    let mut transport = HttpTransport::new(address);
    match args.interval {
        None | Some(0) => match run_cycle(&agent, &args.state, &mut transport) {
            Ok(Outcome::Applied {
                epoch,
                checks_passed,
            }) => {
                say(&format!(
                    "applied epoch {epoch} ({checks_passed} checks green)"
                ));
                ExitCode::SUCCESS
            }
            Ok(Outcome::NoChange { epoch, applied }) => {
                say(&format!(
                    "nothing to do: epoch {epoch} <= applied {applied}"
                ));
                ExitCode::SUCCESS
            }
            Ok(Outcome::AckRecovered { epoch }) => {
                say(&format!("ack for epoch {epoch} delivered (a retried send)"));
                ExitCode::SUCCESS
            }
            Ok(Outcome::RollbackPending { epoch }) => {
                // a pending recovery window owns the device: wait it out
                println!(
                    "rollback window still armed — epoch {epoch} not applied; retry after the window"
                );
                ExitCode::SUCCESS
            }
            Ok(Outcome::CheckFailures { epoch, failed }) => {
                eprintln!("epoch {epoch} applied but checks failed: {failed:?}");
                ExitCode::FAILURE
            }
            Ok(Outcome::Refused(error)) => {
                eprintln!("refused envelope: {error}");
                ExitCode::FAILURE
            }
            Err(error) => {
                eprintln!("cycle failed: {error}");
                ExitCode::FAILURE
            }
        },
        Some(interval) => loop {
            match run_cycle(&agent, &args.state, &mut transport) {
                Ok(Outcome::Applied {
                    epoch,
                    checks_passed,
                }) => {
                    say(&format!(
                        "applied epoch {epoch} ({checks_passed} checks green)"
                    ));
                }
                Ok(Outcome::NoChange { .. }) => {}
                Ok(Outcome::AckRecovered { epoch }) => {
                    say(&format!("ack for epoch {epoch} delivered (a retried send)"));
                }
                Ok(Outcome::RollbackPending { epoch }) => {
                    eprintln!("rollback window still armed — epoch {epoch} not applied; waiting");
                }
                Ok(Outcome::CheckFailures { epoch, failed }) => {
                    eprintln!("epoch {epoch}: checks failed: {failed:?}");
                }
                Ok(Outcome::Refused(error)) => {
                    eprintln!("refused envelope: {error}");
                }
                Err(error) => eprintln!("cycle failed: {error}"),
            }
            std::thread::sleep(std::time::Duration::from_secs(interval.max(1)));
        },
    }
}
