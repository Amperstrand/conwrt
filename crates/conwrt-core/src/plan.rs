//! Minimal desired-state planning slice (#113): observed state + model facts
//! + one desired-state profile → a typed, inspectable, I/O-free plan.
//!
//! Planning is a **pure function** — no provider, no probes, no mutation.
//! The apply/verify executor (M7 proper) later renders the same `PlanOp`s to
//! shell or ubus, mirroring conwrt 1.x's typed ops pipeline
//! (`scripts/profile/ops.py`). The dry-run purity of this slice is proven by
//! the call-recording `MockProber`: planning after a diagnosis leaves the
//! capability journal untouched.
//!
//! Safety invariant: the planner only emits configuration plans for devices
//! whose OpenWrt identity is **confirmed** (`DeviceState::OpenWrt` requires
//! positive HTTP fingerprints, not just an SSH banner — see `state.rs`).
//! `SshOnly`/`StockVendor`/`Unknown` are rejected: firmware identity is a
//! hard precondition for configuring a device (AGENTS.md identity gates).
use crate::state::DeviceState;
use alloc::format;
use alloc::string::{String, ToString};
use conwrt_types::DeviceModel;

mod deadman;
mod net_roles_bodies;
mod plan_cellular_bodies;
mod planners;
mod profiles;
mod render;
mod ssid_gate_bodies;
mod types;

// Re-exports: every historical `crate::plan::X` path keeps working.
#[cfg(feature = "std")]
pub use deadman::deadman_window_secs;
pub use deadman::{
    DEADMAN_DIR, DEADMAN_WINDOW_ENV, RECOVERY_POLL_ENV, deadman_cancel_cmd,
    deadman_complete_probe_cmd, render_apply_script_windowed, render_apply_script_windowed_with,
};
use planners::*;
pub use profiles::*;
pub use render::render_shell;
use types::*;
pub use types::{
    ALLOW_UNSUPPORTED_OPENWRT_ENV, MIN_SUPPORTED_OPENWRT, ModelLabelRefusal, NotReverted, Plan,
    PlanOp, Profile, ReleaseStanding, RollbackLimits, ServiceAction, UciValue, Unsupported,
    VerificationCheck, allow_unsupported_value, leading_release_numbers, parse_openwrt_version,
    release_standing, unsupported_model_label, unsupported_model_label_behind, unsupported_openwrt,
    unsupported_openwrt_allowed, unsupported_openwrt_refusal_text, unsupported_openwrt_warning,
};

/// What a plan's version gate judges: the species' own qualified line
/// (`openwrt.version`, offline planning), or the release a device reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Judged {
    /// The model's claim: refused, when below the minimum, as the species'
    /// record ([`unsupported_model_label`]).
    ModelLabel,
    /// What the device runs: refused, when below the minimum, as any release
    /// ([`unsupported_openwrt`]).
    DeviceRelease,
}

#[cfg(test)]
mod tests;

/// Plan against the device's AUTHENTICATED release when the apply path
/// has it (`/etc/openwrt_release` DISTRIB_RELEASE via fingerprint) —
/// the species-level model version is a qualification claim that goes
/// stale the moment a device is sysupgraded (Codex #606 P2: a device
/// upgraded to 25.12 under a `version: "24"` model was refused despite
/// running a supported kernel). What the device RUNS decides whenever it
/// reported a release: a number-bearing one, and — since the minimum
/// supported release — one that names no release at all (a git-describe
/// string, `SNAPSHOT`), which the floor then refuses where a fallback to
/// the model's claim would have planned. `None` is offline planning: the
/// model claim governs. Reads [`ALLOW_UNSUPPORTED_OPENWRT_ENV`];
/// [`plan_profile_for_device_with`] takes the override as a value.
pub fn plan_profile_for_device(
    state: &DeviceState,
    model: &DeviceModel,
    profile: &Profile,
    live_release: Option<&str>,
) -> Result<Plan, Unsupported> {
    plan_profile_for_device_with(
        state,
        model,
        profile,
        live_release,
        unsupported_openwrt_allowed(),
    )
}

/// [`plan_profile_for_device`] with the override supplied by the caller:
/// `true` stands for [`ALLOW_UNSUPPORTED_OPENWRT_ENV`] set.
pub fn plan_profile_for_device_with(
    state: &DeviceState,
    model: &DeviceModel,
    profile: &Profile,
    live_release: Option<&str>,
    allow_unsupported: bool,
) -> Result<Plan, Unsupported> {
    if let Some(live) = live_release.map(str::trim).filter(|live| !live.is_empty()) {
        let mut live_model = model.clone();
        live_model.openwrt.version = live.to_string();
        return plan_judged(
            state,
            &live_model,
            profile,
            Judged::DeviceRelease,
            allow_unsupported,
        );
    }
    plan_profile_with(state, model, profile, allow_unsupported)
}

/// Plan the operations to reach a profile's desired state, judged
/// against the species-level model claim (offline planning — prefer
/// [`plan_profile_for_device`] when the live release is known).
///
/// Refuses the species' own line when it is below [`MIN_SUPPORTED_OPENWRT`]
/// or names no stable release — as the species' record
/// ([`unsupported_model_label`]: the line, the image published for it, the
/// doors, the requalification), unless [`ALLOW_UNSUPPORTED_OPENWRT_ENV`] is
/// set, and then that refusal is the plan's warning instead. What a device
/// reports is judged instead by [`plan_profile_for_device`] — and so is a
/// release the operator names for a plan (`conwrt plan --version`): judged
/// like any release, the generic refusal when it is below the minimum.
/// [`plan_profile_with`] takes the override as a value; this wrapper's is
/// the only environment read.
///
/// Pure otherwise: consumes the already-classified state, model facts, and
/// the profile; performs no I/O and touches no provider.
pub fn plan_profile(
    state: &DeviceState,
    model: &DeviceModel,
    profile: &Profile,
) -> Result<Plan, Unsupported> {
    plan_profile_with(state, model, profile, unsupported_openwrt_allowed())
}

/// [`plan_profile`] with the override supplied by the caller: `true` stands
/// for [`ALLOW_UNSUPPORTED_OPENWRT_ENV`] set.
pub fn plan_profile_with(
    state: &DeviceState,
    model: &DeviceModel,
    profile: &Profile,
    allow_unsupported: bool,
) -> Result<Plan, Unsupported> {
    plan_judged(state, model, profile, Judged::ModelLabel, allow_unsupported)
}

/// The minimum supported release for a request that names a version but has
/// no plan to gate — `conwrt image` asks a builder for one. The planners'
/// two judgements and nothing else: a version the operator named is judged
/// like a release a device reports ([`plan_profile_for_device`]: any
/// release, [`unsupported_openwrt`]); none named, the model's own line is
/// the species' record ([`plan_profile`]: [`unsupported_model_label`]).
/// `version_flag` is the command's own flag, which that refusal names as the
/// door (`--release` for `conwrt image`; [`None`] for a command without one,
/// and then the override alone). [`unsupported_version_with`] takes the
/// override as a value; this wrapper's is the only environment read.
pub fn unsupported_version(
    model: &DeviceModel,
    asked: Option<&str>,
    version_flag: Option<&str>,
) -> Result<Option<String>, Unsupported> {
    unsupported_version_with(model, asked, version_flag, unsupported_openwrt_allowed())
}

/// [`unsupported_version`] with the override supplied by the caller: `true`
/// stands for [`ALLOW_UNSUPPORTED_OPENWRT_ENV`] set.
///
/// A named version is judged once, here, and never as the label, whatever it
/// says; a blank one is none named. Nothing here resolves a branch track:
/// `25` stands as its newest stable release and is what the caller sends.
///
/// # Errors
///
/// The refusal — [`Unsupported::OpenWrtUnsupported`] for a named version,
/// [`Unsupported::ModelLabelUnsupported`] for the species' own line — when
/// the version is below the minimum or names no stable release and the
/// override is not set. Otherwise [`Ok`]: the sentence the refusal would
/// have carried when the override is set, [`None`] for a supported version.
pub fn unsupported_version_with(
    model: &DeviceModel,
    asked: Option<&str>,
    version_flag: Option<&str>,
    allow_unsupported: bool,
) -> Result<Option<String>, Unsupported> {
    match asked.map(str::trim).filter(|asked| !asked.is_empty()) {
        Some(asked) => match unsupported_openwrt(asked) {
            None => Ok(None),
            Some(_) if allow_unsupported => {
                Ok(Some(unsupported_openwrt_warning(asked).unwrap_or_default()))
            }
            Some(refusal) => Err(refusal),
        },
        None => match unsupported_model_label_behind(model, version_flag) {
            None => Ok(None),
            Some(refusal) if allow_unsupported => Ok(Some(refusal.warning())),
            Some(refusal) => Err(Unsupported::ModelLabelUnsupported {
                text: refusal.to_string(),
            }),
        },
    }
}

/// The planner under both judgements: everything but the version gate is
/// the same for the species' claim and for a device's release.
fn plan_judged(
    state: &DeviceState,
    model: &DeviceModel,
    profile: &Profile,
    judged: Judged,
    allow_unsupported: bool,
) -> Result<Plan, Unsupported> {
    if *state != DeviceState::OpenWrt {
        return Err(Unsupported::UnconfirmedDeviceState(*state));
    }
    capabilities_satisfied(model, profile.requires())?;
    if let Some((need_major, need_minor)) = profile.min_openwrt() {
        if let Some((major, minor)) = parse_openwrt_version(&model.openwrt.version) {
            let below = major < need_major
                || (major == need_major && minor.is_some_and(|m| m < need_minor));
            if below {
                return Err(Unsupported::OpenWrtTooOld {
                    have: model.openwrt.version.clone(),
                    need: format!("{need_major}.{need_minor}"),
                });
            }
        }
        // unparseable (e.g. `snapshot`): cannot judge — the runtime
        // kernel check in the plan's verification covers reality
    }
    let mut plan = match profile {
        Profile::Sqm(sqm) => plan_sqm(model, sqm),
        Profile::Doh(doh) => plan_doh(model, doh),
        Profile::Ipv6Wan(v6) => plan_ipv6_wan(model, v6),
        Profile::Ddns(ddns) => plan_ddns(model, ddns),
        Profile::Tether(tether) => plan_tether(model, tether),
        Profile::WireguardClient(wg) => plan_wireguard_client(model, wg),
        Profile::WireguardServer(wg) => plan_wireguard_server(model, wg),
        Profile::CashuVpnClient(wg) => plan_cashu_vpn_client(model, wg),
        Profile::SshHardening(sh) => plan_ssh_hardening(model, sh),
        Profile::Travelmate(tm) => plan_travelmate(model, tm),
        Profile::Adguard(ag) => plan_adguard(model, ag),
        Profile::Mesh11sd(mesh) => plan_mesh11sd(model, mesh),
        Profile::RescueWatchdog(wd) => plan_rescue_watchdog(model, wd),
        Profile::SsidGate(gate) => plan_ssid_gate(model, gate),
        Profile::Mwan3(mw) => plan_mwan3(model, mw),
        Profile::Pbr(pbr) => plan_pbr(model, pbr),
        Profile::Nodns(nd) => plan_nodns(model, nd),
        Profile::AutoSqm(asq) => plan_auto_sqm(model, asq),
        Profile::GuestWifi(gw) => plan_guest_wifi(model, gw),
        Profile::Iot(iot) => plan_iot(model, iot),
        Profile::OpenClash(oc) => plan_openclash(model, oc),
        Profile::Ssl(ssl) => plan_ssl(model, ssl),
        Profile::VpnPiaOpenvpn(pia) => plan_vpn_pia_openvpn(model, pia),
        Profile::VpnNordvpn(nv) => plan_vpn_nordvpn(model, nv),
        Profile::VpnNordvpnOpenvpn(nv) => plan_vpn_nordvpn_openvpn(model, nv),
        Profile::VpnPia(pia) => plan_vpn_pia(model, pia),
        Profile::MptcpBonding(mp) => plan_mptcp_bonding(model, mp),
        Profile::ApNostrId(a) => plan_ap_nostr_id(model, a),
        Profile::RadiusNas(a) => plan_radius_nas(model, a),
        Profile::VpnOpenvpn(vo) => plan_vpn_openvpn(model, vo),
        Profile::VpnSurfshark(ss) => plan_vpn_surfshark(model, ss),
        Profile::VpnIvpn(iv) => plan_vpn_ivpn(model, iv),
        Profile::NetRoles(nr) => plan_net_roles(model, nr),
        Profile::VpnMullvad(mu) => plan_vpn_mullvad(model, mu),
        Profile::VpnNode(vn) => plan_vpn_node(model, vn),
        Profile::VpnNordvpnIke2(i2) => plan_vpn_nordvpn_ike2(model, i2),
        Profile::OpenPerfClient(oc) => plan_openperf_client(model, oc),
        Profile::OpenPerfServer(os) => plan_openperf_server(model, os),
        Profile::ConfigurationWizzard(cw) => plan_configuration_wizzard(model, cw),
        Profile::FipsBluetoothRfcomm(fp) => plan_fips_bluetooth_rfcomm(model, fp),
        Profile::Tollgate(tg) => plan_tollgate(model, tg),
        Profile::TollgateSecurity(ts) => plan_tollgate_security(model, ts),
        Profile::FleetIdentity(fi) => plan_fleet_identity(model, fi),
        Profile::TollgateCellular(tc) => plan_tollgate_cellular(model, tc),
    }?;
    // The minimum supported release (owner ruling 2026-12-25;
    // docs/version-pins-ssot.md, "Policy floors") — where the 24.x advisory
    // used to be, and it is a refusal now: 25.12.0 to 25.12.6, every 24.10.x,
    // older, and a version that names no stable release are not planned.
    // With the override the same sentence is the plan's warning: every
    // caller prints it, and the render writes it as a comment.
    match judged {
        // The species' own line: refused as its record — the line it is
        // qualified on, the image published for it, the doors (`--version`
        // for a plan), the requalification — never as whatever its track
        // resolves to.
        Judged::ModelLabel => match unsupported_model_label(model, true) {
            None => {}
            Some(refusal) if allow_unsupported => plan.warnings.push(refusal.warning()),
            Some(refusal) => {
                return Err(Unsupported::ModelLabelUnsupported {
                    text: refusal.to_string(),
                });
            }
        },
        // What the device runs: any release, judged alike.
        Judged::DeviceRelease => match unsupported_openwrt(&model.openwrt.version) {
            None => {}
            Some(_) if allow_unsupported => plan
                .warnings
                .push(unsupported_openwrt_warning(&model.openwrt.version).unwrap_or_default()),
            Some(refusal) => return Err(refusal),
        },
    }
    Ok(plan)
}
