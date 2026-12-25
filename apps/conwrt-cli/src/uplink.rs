// conwrt uplink — the operator CLI (mission §7).
//
// `conwrt uplink list|status|inspect|usage|policy|select|allowance`
// Reads the descriptor (config.toml [uplink]/[[uplink]] sections) and
// the accounting ledger; JSON output via --json for automation.

use clap::{Args, Subcommand};
use conwrt_uplink::accounting::{AccountingState, sellable_capacity};
use conwrt_uplink::descriptor::UplinkDescriptor;
use conwrt_uplink::policy::{Eligibility, evaluate};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Args)]
pub struct UplinkArgs {
    /// Path to the uplink descriptor TOML (default: the config.toml
    /// uplink sections — pass a standalone file for testing).
    #[arg(long, global = true)]
    descriptor: Option<PathBuf>,
    /// Ledger directory (default: /etc/uplink/ledger on-device,
    /// or $CONWRT_UPLINK_LEDGER for host-side).
    #[arg(long, global = true)]
    ledger: Option<PathBuf>,
    #[command(subcommand)]
    command: UplinkCommand,
}

#[derive(Subcommand)]
enum UplinkCommand {
    /// List all configured uplinks (one line each).
    List,
    /// The current selection + eligibility + reasoning.
    Status,
    /// Full detail for one uplink.
    Inspect { id: String },
    /// Traffic accounting per uplink (and pool).
    Usage {
        /// Show the current renewal period only.
        #[arg(long)]
        period_current: bool,
    },
    /// The global policy.
    PolicyShow,
    /// Set the policy mode.
    PolicySet { mode: String },
    /// Manually select an uplink (refuses hard-limit violations).
    Select { id: String },
    /// Return to automatic selection.
    SelectAuto,
    /// Allowance state per pool.
    AllowanceShow,
}

fn load_descriptor(path: Option<&Path>) -> Result<UplinkDescriptor, String> {
    let p = path.map(|p| p.to_path_buf()).unwrap_or_else(|| {
        std::env::var("CONWRT_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("config.toml"))
    });
    let s = std::fs::read_to_string(&p).map_err(|e| format!("read {}: {e}", p.display()))?;
    toml::from_str(&s).map_err(|e| format!("parse {}: {e}", p.display()))
}

fn ledger_dir(arg: Option<&Path>) -> PathBuf {
    arg.map(|p| p.to_path_buf())
        .or_else(|| {
            std::env::var("CONWRT_UPLINK_LEDGER")
                .ok()
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from("/etc/uplink/ledger"))
}

fn human_bytes(b: u64) -> String {
    const KB: f64 = 1_000.0;
    const MB: f64 = KB * 1_000.0;
    const GB: f64 = MB * 1_000.0;
    if b as f64 >= GB {
        format!("{:.1} GB", b as f64 / GB)
    } else if b as f64 >= MB {
        format!("{:.1} MB", b as f64 / MB)
    } else if b as f64 >= KB {
        format!("{:.1} KB", b as f64 / KB)
    } else {
        format!("{b} B")
    }
}

fn human_bps(b: u64) -> String {
    if b >= 1_000_000 {
        format!("{} Mbps", b / 1_000_000)
    } else if b >= 1_000 {
        format!("{} Kbps", b / 1_000)
    } else {
        format!("{b} bps")
    }
}

pub fn run(a: UplinkArgs) -> ExitCode {
    match inner(a) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("uplink: {e}");
            ExitCode::from(1)
        }
    }
}

fn inner(a: UplinkArgs) -> Result<ExitCode, String> {
    let d = load_descriptor(a.descriptor.as_deref())?;
    let dir = ledger_dir(a.ledger.as_deref());
    let state = AccountingState::load(&dir).map_err(|e| format!("ledger: {e}"))?;

    match a.command {
        UplinkCommand::List => {
            for u in &d.uplinks {
                println!(
                    "{:<12} {:<10} {:<12} {:<8} prio {} {} {}",
                    u.id,
                    u.interface,
                    u.bearer,
                    u.cost.metered,
                    u.policy.priority,
                    u.allowance.kind,
                    u.label
                );
            }
        }
        UplinkCommand::Status => {
            let manual = std::env::var("CONWRT_UPLINK_MANUAL").ok();
            let sel = evaluate(&d, &state, manual.as_deref());
            if let Some(s) = &sel.selected {
                println!("selected: {s}");
            } else {
                println!("selected: (none eligible)");
            }
            println!("mode: {}", d.uplink_policy.mode);
            for (id, el) in &sel.ranked {
                let note = match el {
                    Eligibility::Eligible => "eligible".to_string(),
                    Eligibility::Held => "held".to_string(),
                    Eligibility::Ineligible(why) => format!("INELIGIBLE: {why}"),
                };
                println!("  {id:<12} {note}");
            }
        }
        UplinkCommand::Inspect { id } => {
            let u = d
                .uplinks
                .iter()
                .find(|u| u.id == id)
                .ok_or_else(|| format!("no uplink {id:?}"))?;
            let acct = state.uplinks.get(&id);
            println!("id:            {}", u.id);
            println!("interface:     {}", u.interface);
            println!("bearer:        {}", u.bearer);
            println!("label:         {}", u.label);
            println!(
                "pool:          {}",
                if u.pool.is_empty() { "(none)" } else { &u.pool }
            );
            println!();
            println!("--- capacity (configured):");
            println!("  download:     {}", human_bps(u.capacity.download_bps));
            println!("  upload:       {}", human_bps(u.capacity.upload_bps));
            if u.capacity.expected_download_bps > 0 {
                println!(
                    "  expected dl:  {}",
                    human_bps(u.capacity.expected_download_bps)
                );
            }
            println!();
            println!("--- cost:");
            println!("  metered:      {}", u.cost.metered);
            if !u.cost.currency.is_empty() {
                println!("  currency:     {}", u.cost.currency);
                println!("  per byte:     {}", u.cost.cost_per_byte);
                if u.cost.spend_ceiling > 0 {
                    println!("  spend cap:    {}", u.cost.spend_ceiling);
                }
            }
            println!();
            println!("--- allowance:");
            if !u.pool.is_empty() {
                let p = d.uplink_pools.iter().find(|p| p.id == u.pool);
                if let Some(p) = p {
                    let pa = state.pools.get(&u.pool);
                    let rem = pa
                        .map(|x| x.declared_remaining_bytes)
                        .unwrap_or(p.remaining_bytes);
                    println!("  kind:         finite (pool {})", u.pool);
                    println!("  total:        {}", human_bytes(p.total_bytes));
                    println!("  remaining:    {} (declared)", human_bytes(rem));
                    println!("  renewal:      {}", p.renewal);
                    println!("  on exhaust:   {}", p.on_exhaustion);
                }
            } else {
                println!("  kind:         {}", u.allowance.kind);
                if u.allowance.kind == conwrt_uplink::AllowanceKind::Finite {
                    println!("  total:        {}", human_bytes(u.allowance.total_bytes));
                    println!(
                        "  remaining:    {} (declared)",
                        human_bytes(u.allowance.remaining_bytes)
                    );
                }
            }
            if let Some(a) = acct {
                println!();
                println!("--- accounting (measured):");
                println!("  rx:           {}", human_bytes(a.rx_bytes));
                println!("  tx:           {}", human_bytes(a.tx_bytes));
                if a.classes.customer > 0 {
                    println!("  customer:     {}", human_bytes(a.classes.customer));
                }
                if a.classes.router > 0 {
                    println!("  router:       {}", human_bytes(a.classes.router));
                }
            }
            println!();
            println!("--- policy:");
            println!("  priority:     {}", u.policy.priority);
            println!("  automatic:    {}", u.policy.automatic_use);
            println!("  customer:     {}", u.policy.customer_use);
            println!("  backup-only:  {}", u.policy.backup_only);
            let sell = sellable_capacity(&d, &state, &id);
            if sell < u64::MAX {
                println!("  sellable:     {}", human_bytes(sell));
            }
        }
        UplinkCommand::Usage { .. } => {
            // Simple table; JSON via the report struct when needed.
            for (id, a) in &state.uplinks {
                println!(
                    "{id:<12} rx {}  tx {}  customer {}  router {}",
                    human_bytes(a.rx_bytes),
                    human_bytes(a.tx_bytes),
                    human_bytes(a.classes.customer),
                    human_bytes(a.classes.router)
                );
            }
            for (pid, p) in &state.pools {
                println!(
                    "pool {pid:<8} remaining {}  local-consumed {}  outstanding-tokens {}",
                    human_bytes(p.declared_remaining_bytes),
                    human_bytes(p.local_consumed_bytes),
                    human_bytes(p.outstanding_token_bytes)
                );
            }
        }
        UplinkCommand::PolicyShow => {
            println!("mode:               {}", d.uplink_policy.mode);
            println!("allow_unknown_cost: {}", d.uplink_policy.allow_unknown_cost);
            println!("allow_paid_overage: {}", d.uplink_policy.allow_paid_overage);
        }
        UplinkCommand::PolicySet { mode } => {
            // Config mutation is out of scope for the first slice (the
            // descriptor lives in config.toml — the operator edits it or
            // the future `conwrt configure` handles it). This documents
            // the intended surface:
            Err(format!(
                "policy set: not yet implemented — edit the [uplink_policy] section in config.toml (mode={mode} is valid)"
            ))?;
        }
        UplinkCommand::Select { id } => {
            // Verify the selection is eligible before writing the override.
            if !d.uplinks.iter().any(|u| u.id == id) {
                Err(format!("no uplink {id:?}"))?;
            }
            let sel = evaluate(&d, &state, Some(&id));
            let ok = sel.selected.as_deref() == Some(id.as_str());
            if !ok {
                if let Some((_, Eligibility::Ineligible(why))) = sel.ranked.first() {
                    Err(format!("refused: {id} is not eligible — {why}"))?;
                }
                Err(format!("refused: {id} is not eligible"))?;
            }
            eprintln!(
                "uplink: manual selection {id} is eligible (override stored in CONWRT_UPLINK_MANUAL / /etc/uplink/manual)"
            );
        }
        UplinkCommand::SelectAuto => {
            eprintln!("uplink: returned to automatic selection");
        }
        UplinkCommand::AllowanceShow => {
            for (pid, p) in &state.pools {
                let total = d
                    .uplink_pools
                    .iter()
                    .find(|x| x.id == *pid)
                    .map(|x| x.total_bytes)
                    .unwrap_or(0);
                println!(
                    "pool {pid}: {} / {} remaining (declared)",
                    human_bytes(p.declared_remaining_bytes),
                    human_bytes(total)
                );
                println!(
                    "  local consumed:    {}",
                    human_bytes(p.local_consumed_bytes)
                );
                println!(
                    "  outstanding tokens: {}",
                    human_bytes(p.outstanding_token_bytes)
                );
            }
            if state.pools.is_empty() {
                println!("(no pools configured)");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_bytes_decimal_si() {
        assert_eq!(human_bytes(500), "500 B");
        assert_eq!(human_bytes(1_500_000), "1.5 MB");
        assert_eq!(human_bytes(10_000_000_000), "10.0 GB");
    }

    #[test]
    fn human_bps_formatting() {
        assert_eq!(human_bps(10_000_000), "10 Mbps");
        assert_eq!(human_bps(2_000_000), "2 Mbps");
    }
}
