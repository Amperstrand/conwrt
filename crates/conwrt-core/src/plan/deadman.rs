//! The device-side deadman: snapshot-revert-restart protection for
//! plans that restart networking or wireless (executor #555, Codex
//! #597; the wireless class: #1356).
//!
//! Device-side SCRIPT generation, so it lives beside
//! [`crate::plan::render::render_shell`] — every renderer of an apply
//! script (the SSH executor, the provision.v1 envelope builder, a
//! first-boot image) seals the SAME guarded lifecycle: staged-uci revert
//! before the first mutation, the deadman arm when the plan restarts
//! networking ([`Plan::restarts_network`] — the one canonical
//! detection), and the atomic cancel handshake afterwards. A channel
//! that dies mid-apply leaves the deadman armed; the device reverts at
//! window expiry instead of staying wedged.
//!
//! Tier-A: pure string builders, no I/O. The env override helpers are
//! `std`-gated; callers that resolve windows themselves pass the number.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::plan::{Plan, PlanOp, render_shell};

/// Fixed, self-documenting deadman state directory on the device (one
/// executor per device is the lease model — a fixed path also lets a
/// stale arming from a crashed earlier apply be cleaned by re-arming).
pub const DEADMAN_DIR: &str = "/tmp/conwrt-deadman";

/// Host-side env override for the window length (seconds), baked into the
/// armed script at render time and used as the recovery-loop deadline.
pub const DEADMAN_WINDOW_ENV: &str = "CONWRT_DEADMAN_WINDOW";

/// Host-side env override for the recovery poll cadence (seconds).
pub const RECOVERY_POLL_ENV: &str = "CONWRT_DEADMAN_POLL_SECS";

const DEFAULT_DEADMAN_WINDOW_SECS: u64 = 300;
const DEFAULT_RECOVERY_POLL_SECS: u64 = 5;

/// The deadman window length in seconds (env-overridable for tests and
/// slow networks; invalid values fall back to the default).
#[cfg(feature = "std")]
#[must_use]
pub fn deadman_window_secs() -> u64 {
    std::env::var(DEADMAN_WINDOW_ENV)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|secs| *secs > 0)
        .unwrap_or(DEFAULT_DEADMAN_WINDOW_SECS)
}

/// The recovery-loop poll cadence in seconds (env-tunable so tests can
/// run a short window without sleeping the production cadence).
fn recovery_poll_secs() -> u64 {
    #[cfg(feature = "std")]
    {
        std::env::var(RECOVERY_POLL_ENV)
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|secs| *secs > 0)
            .unwrap_or(DEFAULT_RECOVERY_POLL_SECS)
    }
    #[cfg(not(feature = "std"))]
    {
        DEFAULT_RECOVERY_POLL_SECS
    }
}

/// The command the executor sends to cancel an armed deadman — an
/// ATOMIC handshake, not a flag write (Codex #597 P1): the cancel is
/// `mv armed cancel`, and `revert.sh` removes `armed` as the very first
/// step of rollback, so the mv succeeds only while the window is
/// genuinely still cancellable — once rollback starts, the cancel fails
/// and the executor reports the outcome as unconfirmed (the device is
/// reverting). The `[ -e cancel ]` disjunct makes a WON handshake
/// idempotent: after a channel-died-mid-confirm, retries still confirm —
/// `cancel` within a generation can only exist because the mv won.
/// (`current` is the symlink to the newest generation, so a cancel can
/// also never reach a stale generation.)
#[must_use]
pub fn deadman_cancel_cmd() -> String {
    format!(
        "(mv {DEADMAN_DIR}/current/armed {DEADMAN_DIR}/current/cancel 2>/dev/null \
         || [ -e {DEADMAN_DIR}/current/cancel ]) && echo deadman-cancelled"
    )
}

/// The recovery path's completion-evidence probe (Codex #597 P1): exit 0
/// iff the apply script ran to its own last line in the current
/// generation. Verified checks alone can read state committed BEFORE the
/// channel died; without this marker the apply's completeness is
/// unproven and the deadman must not be cancelled.
#[must_use]
pub fn deadman_complete_probe_cmd() -> String {
    format!("test -e {DEADMAN_DIR}/current/complete")
}

/// The device-side deadman arm block: snapshot every config the plan
/// commits, stage a detached revert script, and start its cancel-poll
/// window. Runs under the apply script's `set -e`; every step is either
/// unconditional-success or explicitly guarded.
///
/// Generation isolation (Codex #597 P1): each arming gets its own
/// `$$-$(date +%s)` subdirectory and the revert script derives its state
/// dir from its own path — a stale process from an earlier arming can
/// never observe a newer apply's cancel flag or snapshots. Re-arming
/// first RETIRES any previous process (cancel-neutralize + verified
/// kill) before replacing the state, so one executor per device means
/// one live deadman at a time (the lease model).
fn render_deadman_arm(configs: &[String], window_secs: u64) -> String {
    let poll = recovery_poll_secs();
    let polls = window_secs.div_ceil(poll);
    let mut snapshots = String::new();
    for config in configs {
        snapshots.push_str(&format!(
            "if [ -f \"/etc/config/{config}\" ]; then\n\
             \x20   uci -q export {config} > \"$DM_DIR/snapshots/{config}.uci\" \\\n\
             \x20       || {{ echo \"conwrt-deadman: cannot snapshot {config} - aborting before mutation\" >&2; exit 1; }}\n\
             else\n\
             \x20   # ABSENT pre-apply (Codex #597 P1): record the absence so the\n\
             \x20   # revert DELETES this config if the apply creates it — a plan-\n\
             \x20   # created config (e.g. openvpn on a router without it) must not\n\
             \x20   # survive rollback as a live, enabled configuration\n\
             \x20   : > \"$DM_DIR/snapshots/{config}.absent\"\n\
             fi\n"
        ));
    }
    format!(
        r#"# --- deadman: this plan restarts networking/wireless (executor, #555; #1356) ---
# A mid-script /etc/init.d/network restart can sever the SSH channel with
# the plan half-applied and the executor blind. The snapshots below are
# the pre-apply uci state of every config this plan commits; if the
# cancel flag does not appear within {window_secs}s, revert.sh re-imports
# them and restarts networking (the recovery entry). The executor cancels
# with the atomic mv handshake through the `current` symlink once the
# apply is verified good.
DM_ROOT={DEADMAN_DIR}
DM_GEN="$$-$(date +%s)"
DM_DIR="$DM_ROOT/$DM_GEN"
# Retire any previous arming BEFORE replacing its state (supersede): a
# still-polling stale revert.sh must not survive into this apply's
# window — its earlier deadline would roll THIS apply back prematurely.
if [ -d "$DM_ROOT" ]; then
    # neutralize: its next poll sees the cancel flag and exits harmlessly
    touch "$DM_ROOT/current/cancel" 2>/dev/null || true
    __dm_old_pid="$(cat "$DM_ROOT/pid" 2>/dev/null || true)"
    case "$__dm_old_pid" in
        ''|*[!0-9]*) ;;
        *) if grep -q conwrt-deadman "/proc/$__dm_old_pid/cmdline" 2>/dev/null; then
               kill "$__dm_old_pid" 2>/dev/null || true
           fi ;;
    esac
fi
rm -rf "$DM_ROOT"
# 0700 everywhere (Codex #597 P1): the snapshots hold live secrets
# (wireguard keys, wireless PSKs) and must not be world-readable on
# umask-022 devices; they also persist after a cancelled window
mkdir -m 700 "$DM_ROOT"
mkdir -m 700 "$DM_DIR"
mkdir -m 700 "$DM_DIR/snapshots"
# the cancel handshake's atom: exists while the window is cancellable,
# removed (by revert.sh) the instant rollback starts — mv armed→cancel
# is therefore an atomic win-or-too-late, never a false confirmation
: > "$DM_DIR/armed"
# the apply shell's own pid — revert.sh stops the apply at expiry so it
# cannot keep mutating AFTER the rollback (Codex #597 P1: a slow
# prerequisite must not outlive the window and re-apply on top of the
# restored state)
echo $$ > "$DM_DIR/apply.pid"
{snapshots}cat > "$DM_DIR/revert.sh" <<'CONWRT_DM_EOF'
#!/bin/sh
# conwrt deadman revert (#555) - runs detached; survives apply-channel death
# Owns exactly the generation directory it lives in (re-arm supersedes).
DM_DIR=$(dirname "$0")
i=0
while [ "$i" -lt {polls} ]; do
    [ -e "$DM_DIR/cancel" ] && exit 0
    sleep {poll}
    i=$((i+1))
done
# Transition to rollback — ORDER IS THE LOCK (Codex #597 P1):
# 1. remove `armed` FIRST: from this instant no cancel can ever be
#    confirmed (the mv handshake fails) — rollback has begun;
# 2. recheck `cancel`: if the mv won the race, the file exists and we
#    exit 0 — a cancel landing during the FINAL sleep is inside the
#    advertised window and must suppress rollback;
# 3. stop the apply shell (pid verified as `sh -s` — kill only what we
#    own) so it cannot mutate on top of the restored state.
rm -f "$DM_DIR/armed"
[ -e "$DM_DIR/cancel" ] && exit 0
logger -t conwrt-deadman "apply window expired without cancel - reverting"
touch "$DM_DIR/fired"
__dm_ap="$(cat "$DM_DIR/apply.pid" 2>/dev/null || true)"
case "$__dm_ap" in
    ''|*[!0-9]*) ;;
    *) if tr "\0" " " < "/proc/$__dm_ap/cmdline" 2>/dev/null | grep -q "^sh -s"; then
           kill "$__dm_ap" 2>/dev/null || true
       fi ;;
esac
for __dm_f in "$DM_DIR/snapshots"/*.uci; do
    [ -s "$__dm_f" ] || continue
    __dm_c="$(basename "$__dm_f" .uci)"
    uci -q import "$__dm_c" < "$__dm_f" && uci -q commit "$__dm_c"
done
# configs ABSENT pre-apply: delete them (and any staged debris) — a plan
# that created them must not leave a live config behind the rollback
for __dm_a in "$DM_DIR/snapshots"/*.absent; do
    [ -e "$__dm_a" ] || continue
    __dm_c="$(basename "$__dm_a" .absent)"
    rm -f "/etc/config/$__dm_c" "/tmp/.uci/$__dm_c" 2>/dev/null
done
# bring networking back first — the wedge class this deadman exists for
/etc/init.d/network restart >/dev/null 2>&1
# Reconcile the SERVICES behind every touched config (Codex #597 P1):
# restoring or deleting /etc/config/openvpn without restarting the
# service leaves the apply's runtime alive behind the rollback. Service
# names match config names on OpenWrt except the mapped cases; only
# restart what actually has an init script.
for __dm_s in "$DM_DIR/snapshots"/*.uci "$DM_DIR/snapshots"/*.absent; do
    [ -e "$__dm_s" ] || continue
    case "$__dm_s" in
        *.uci) __dm_c="$(basename "$__dm_s" .uci)" ;;
        *) __dm_c="$(basename "$__dm_s" .absent)" ;;
    esac
    case "$__dm_c" in
        network|wireless) continue ;;
        dhcp) __dm_svc="dnsmasq" ;;
        *) __dm_svc="$__dm_c" ;;
    esac
    [ -x "/etc/init.d/$__dm_svc" ] && /etc/init.d/$__dm_svc restart >/dev/null 2>&1
done
logger -t conwrt-deadman "revert applied (pre-apply uci restored)"
# DONE marker: the revert is complete. Readers (the provision agent's
# busy-guard) treat `fired` WITHOUT `done` as a rollback still in
# flight — `armed` is removed as the FIRST step of the rollback, so
# `armed` alone cannot distinguish "live window" from "reverting".
touch "$DM_DIR/done"
CONWRT_DM_EOF
chmod +x "$DM_DIR/revert.sh"
ln -sfn "$DM_DIR" "$DM_ROOT/current"
setsid "$DM_DIR/revert.sh" >/dev/null 2>&1 < /dev/null &
echo $! > "$DM_ROOT/pid"
# Completion evidence (Codex #597 P1): an rc-gated EXIT trap — written on
# EVERY successful exit (including plan-tail `exit 0` early exits, e.g.
# the wireguard killswitch verify), never on `set -e` aborts or kills,
# which never reach rc 0. Recovery refuses to cancel without it: passing
# checks alone does not prove the script completed.
trap 'rc=$?; [ "$rc" -eq 0 ] && echo done > "$DM_DIR/complete"' EXIT
"#,
        snapshots = snapshots,
        polls = polls,
    )
}

impl Plan {
    /// Whether applying this plan arms the device-side deadman: the plan
    /// restarts networking **or wireless** AND commits at least one uci
    /// config. A revert restores snapshotted configs, so a plan with
    /// nothing to snapshot arms nothing and has nothing to cancel
    /// afterwards. Every caller that asks — the renderers, the
    /// executor's recovery, the envelope builder's `deadman` flag, the
    /// rollback report — gets the same answer here, and it is the answer
    /// the rendered script acts on.
    ///
    /// The wireless class (#1356): a plan that only reloads wifi on a node
    /// managed over one of its own radios (a repeater over its backhaul,
    /// the common case) severs the channel just like a network restart
    /// cuts a wired one — `wifi` reloads restart every radio, and a
    /// wireless-only epoch that does not come up leaves the unit in the
    /// configuration that cut it off, unrecoverable over that path
    /// (`#1113`'s incident: interface UP/NO-CARRIER, no association
    /// attempt, nothing on the device reverts). Arming costs nothing
    /// when the path returns: the cancel handshake follows as today.
    /// Every renderer of the armed script has a cancel deliverer (the
    /// SSH executor, the provisioning agent's poll cycle); no image or
    /// first-boot path renders one.
    ///
    /// (Asked of the restart predicates alone, a restarting plan that
    /// commits nothing reads as armed: the SSH executor then waits for a
    /// cancel that cannot come, and the provisioning agent, told the
    /// payload armed a deadman, never records the epoch and re-applies
    /// the script every cycle.)
    #[must_use]
    pub fn arms_deadman(&self) -> bool {
        (self.restarts_network() || self.restarts_wireless()) && !committed_configs(self).is_empty()
    }
}

/// Every uci config this plan commits — typed `CommitUci` ops plus
/// tether-style `uci commit <cfg>` embedded in verbatim shell payloads
/// (Codex #446 P1-1).
pub(super) fn committed_configs(plan: &Plan) -> Vec<String> {
    let mut configs: Vec<String> = Vec::new();
    let push = |configs: &mut Vec<String>, config: String| {
        if !configs.contains(&config) {
            configs.push(config);
        }
    };
    for op in &plan.ops {
        match op {
            PlanOp::CommitUci { config } => push(&mut configs, config.clone()),
            PlanOp::Shell { command } => {
                let mut rest = command.as_str();
                while let Some(at) = rest.find("uci commit ") {
                    rest = &rest[at + "uci commit ".len()..];
                    let token: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if !token.is_empty() {
                        push(&mut configs, token);
                    }
                }
            }
            _ => {}
        }
    }
    configs
}

/// The guarded apply script every renderer should seal:
/// [`render_shell`] with the staged-uci revert preamble spliced in after
/// `set -e` (every config the plan commits gets `uci -q revert` BEFORE
/// the first mutation, so staging debris an aborted earlier session left
/// in `/tmp/.uci` can never merge into this run's commits — the AGENTS
/// revert rule, #427), plus — when the plan restarts networking OR
/// wireless (#1356) AND
/// commits a config ([`Plan::arms_deadman`]) — the deadman arm block.
/// Nothing committed, nothing armed: a plan that restarts networking
/// without a uci commit gets the bare script. Plan-level `RevertUci`
/// ops stay as-is; a double revert is a harmless no-op.
///
/// The caller that arms with `window_secs` must cancel with
/// [`deadman_cancel_cmd`] once the apply is verified good — the cancel
/// window on the device and any host-side recovery deadline share the
/// SAME number (one window, both sides).
#[must_use]
pub fn render_apply_script_windowed(plan: &Plan, window_secs: u64) -> String {
    render_apply_script_windowed_with(plan, window_secs, "")
}

/// [`render_apply_script_windowed`], with `first` run right after
/// `set -e`: AHEAD of the staged-uci revert and the deadman arm, and of
/// the plan's first step (#1382).
///
/// For a step that must leave no mark when it fails — an envelope's
/// artifact fetch. A failure here has reverted nothing, armed nothing
/// and mutated nothing. The same failure after the arm would leave a
/// deadman the agent never cancels (it cancels only a verified success),
/// so the device would revert at a window expiry that changed nothing.
/// Empty `first` is the plain script.
#[must_use]
pub fn render_apply_script_windowed_with(plan: &Plan, window_secs: u64, first: &str) -> String {
    let mut script = render_shell(plan);
    let configs = committed_configs(plan);
    let mut preamble = String::new();
    if !configs.is_empty() {
        preamble.push_str("# revert staged uci baselines before mutating (executor, #427)\n");
        for config in &configs {
            preamble.push_str(&format!("uci -q revert {config} 2>/dev/null || true\n"));
        }
        if plan.arms_deadman() {
            preamble.push_str(&render_deadman_arm(&configs, window_secs));
        }
    }
    // both go after `set -e`, `first` in front; a script without that
    // line gets both at the top
    let at = script.find("set -e\n").map_or(0, |i| i + "set -e\n".len());
    script.insert_str(at, &format!("{first}{preamble}"));
    script
}
