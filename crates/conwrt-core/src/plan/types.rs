//! `types` — split out of the former plan.rs monolith (pure move).
use super::*;
use crate::state::DeviceState;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use conwrt_types::DeviceModel;
use core::fmt;
/// A desired-state profile: the outcome wanted, never the steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Profile {
    /// Eliminate bufferbloat with SQM.
    Sqm(SqmProfile),
    /// Encrypted DNS resolution for the whole LAN.
    Doh(DohProfile),
    /// IPv6 WAN with NAT66/ULA stable LAN addressing.
    Ipv6Wan(Ipv6WanProfile),
    /// Dynamic DNS client keeping a hostname on a dynamic WAN.
    Ddns(DdnsProfile),
    /// USB WAN from a phone (all four 1.x tether presets).
    Tether(TetherProfile),
    /// Route traffic through a WireGuard VPN tunnel.
    WireguardClient(WireguardClientProfile),
    /// Terminate a WireGuard tunnel on this device (remote access
    /// server).
    WireguardServer(WireguardServerProfile),
    /// Harden Dropbear SSH (key-only auth, timeouts, port).
    SshHardening(SshHardeningProfile),
    /// Travel-router auto-connect for captive-portal WiFi upstreams.
    Travelmate(TravelmateProfile),
    /// Network-wide ad blocking via AdGuard Home.
    Adguard(AdguardProfile),
    /// Automated 802.11s mesh networking.
    Mesh11sd(Mesh11sdProfile),
    /// Self-healing reboot when the management target goes unreachable.
    RescueWatchdog(RescueWatchdogProfile),
    /// MT3000 uplink failover + conditional SSID gate.
    SsidGate(SsidGateProfile),
    /// Multi-WAN failover / load balancing.
    Mwan3(Mwan3Profile),
    /// nftables-native policy-based routing.
    Pbr(PbrProfile),
    /// Local DNS cache of nodns records via dnsmasq.
    Nodns(NodnsProfile),
    /// Auto-measured SQM (static or dynamic re-tune).
    AutoSqm(AutoSqmProfile),
    /// Isolated guest WiFi network.
    GuestWifi(GuestWifiProfile),
    /// Isolated IoT network (separate AP + firewall zone, optional WAN cutoff).
    Iot(IotProfile),
    /// Transparent proxy via Clash/Mihomo (flash-time config only —
    /// subscription import is post-flash via the LuCI web UI).
    OpenClash(OpenClashProfile),
    /// Trusted HTTPS certificates for LAN services (flash-time uhttpd
    /// wiring; cert download/SCP is a host-side post-flash step).
    Ssl(SslProfile),
    /// Private Internet Access via OpenVPN (validated static recipe;
    /// tun0, remote-random endpoint pool, kill switch).
    VpnPiaOpenvpn(VpnPiaOpenvpnProfile),
    /// Full-tunnel WireGuard client for the vps-on-demand Cashu VPN
    /// exit (params come from the paid `POST /peer` response).
    CashuVpnClient(CashuVpnClientProfile),
    /// NordVPN via NordLynx (WireGuard; resolved statics carried).
    VpnNordvpn(VpnNordvpnProfile),
    /// NordVPN via OpenVPN (service-credential statics carried).
    VpnNordvpnOpenvpn(VpnNordvpnOpenvpnProfile),
    /// Private Internet Access via WireGuard (runtime-API script).
    VpnPia(VpnPiaProfile),
    /// MPTCP connection bonding via BondingShouldBeFree (single remote
    /// installer; needs an MPTCP kernel, 25.12+/SNAPSHOT).
    MptcpBonding(MptcpBondingProfile),
    /// Per-AP Nostr identity (npub as `nas_identifier`).
    ApNostrId(ApNostrIdProfile),
    /// RADIUS NAS: point this AP's hostapd at a `tollgate-auth` server.
    RadiusNas(RadiusNasProfile),
    /// Generic OpenVPN client for providers without a WireGuard API
    /// (inline .ovpn config; 1.x marks the preset untested).
    VpnOpenvpn(VpnOpenvpnProfile),
    /// Surfshark WireGuard VPN (runtime-API script; 1.x marks the
    /// preset untested).
    VpnSurfshark(VpnSurfsharkProfile),
    /// IVPN WireGuard VPN (runtime-API script; 1.x marks the preset
    /// untested).
    VpnIvpn(VpnIvpnProfile),
    /// Multi-uplink role assignment (serving bridge vs WAN uplinks).
    NetRoles(NetRolesProfile),
    /// Mullvad WireGuard VPN (runtime-API script; 1.x marks the
    /// preset untested).
    VpnMullvad(VpnMullvadProfile),
    /// Self-announcing WireGuard server: Nostr Europa listing
    /// publisher (pairs with wireguard-server; 1.x marks it untested).
    VpnNode(VpnNodeProfile),
    /// NordVPN IKEv2/IPsec via strongSwan (resolved statics; 1.x
    /// marks the preset's IKEv2 path hardware-tested).
    VpnNordvpnIke2(VpnNordvpnIke2Profile),
    /// openperf WiFi performance test client (STA side).
    OpenPerfClient(OpenPerfClientProfile),
    /// openperf WiFi performance test server (JSON-RPC).
    OpenPerfServer(OpenPerfServerProfile),
    /// net4sats admin UI + captive portal (host-side deploy).
    ConfigurationWizzard(ConfigurationWizzardProfile),
    /// FIPS mesh over Bluetooth RFCOMM (experimental).
    FipsBluetoothRfcomm(FipsBluetoothRfcommProfile),
    /// OpenTollGate payment gateway (flash-time portal + payment
    /// config; the ipk deploy is a host-side post-flash step).
    Tollgate(TollgateProfile),
    /// RFC 1918 isolation for TollGate public WiFi.
    TollgateSecurity(TollgateSecurityProfile),
    /// Fleet identity from MAC (canonical derivations, see crate::identity).
    FleetIdentity(FleetIdentityProfile),
    /// TollGate cellular upstream (NR7101-class 5G modem as paid uplink).
    TollgateCellular(TollgateCellularProfile),
}

impl Profile {
    /// Stable profile identifier (matches 1.x use-case names).
    #[must_use]
    pub fn id(&self) -> &'static str {
        match self {
            Profile::Sqm(_) => "sqm",
            Profile::Doh(_) => "doh",
            Profile::Ipv6Wan(_) => "ipv6-wan",
            Profile::Ddns(_) => "ddns",
            Profile::Tether(t) => t.variant.id(),
            Profile::WireguardClient(_) => "wireguard-client",
            Profile::WireguardServer(_) => "wireguard-server",
            Profile::SshHardening(_) => "ssh-hardening",
            Profile::Travelmate(_) => "travelmate",
            Profile::Adguard(_) => "adguard",
            Profile::Mesh11sd(_) => "mesh11sd",
            Profile::RescueWatchdog(_) => "rescue-watchdog",
            Profile::SsidGate(_) => "mt3000-ssid-gate",
            Profile::Mwan3(_) => "mwan3",
            Profile::Pbr(_) => "pbr",
            Profile::Nodns(_) => "nodns",
            Profile::AutoSqm(_) => "auto-sqm",
            Profile::GuestWifi(_) => "guest-wifi",
            Profile::Iot(_) => "iot",
            Profile::OpenClash(_) => "openclash",
            Profile::Ssl(_) => "ssl",
            Profile::VpnPiaOpenvpn(_) => "vpn-pia-openvpn",
            Profile::CashuVpnClient(_) => "cashu-vpn-client",
            Profile::VpnNordvpn(_) => "vpn-nordvpn",
            Profile::VpnNordvpnOpenvpn(_) => "vpn-nordvpn-openvpn",
            Profile::VpnPia(_) => "vpn-pia",
            Profile::MptcpBonding(_) => "mptcp-bonding",
            Profile::ApNostrId(_) => "ap-nostr-id",
            Profile::RadiusNas(_) => "radius-nas",
            Profile::VpnOpenvpn(_) => "vpn-openvpn",
            Profile::VpnSurfshark(_) => "vpn-surfshark",
            Profile::VpnIvpn(_) => "vpn-ivpn",
            Profile::NetRoles(_) => "net-roles",
            Profile::VpnMullvad(_) => "vpn-mullvad",
            Profile::VpnNode(_) => "vpn-node",
            Profile::VpnNordvpnIke2(_) => "vpn-nordvpn-ikev2",
            Profile::OpenPerfClient(_) => "openperf_client",
            Profile::OpenPerfServer(_) => "openperf_server",
            Profile::ConfigurationWizzard(_) => "configurationwizzard",
            Profile::FipsBluetoothRfcomm(_) => "fips-bluetooth-rfcomm",
            Profile::Tollgate(_) => "tollgate",
            Profile::TollgateSecurity(_) => "tollgate-security",
            Profile::FleetIdentity(_) => "fleet-identity",
            Profile::TollgateCellular(_) => "tollgate-cellular",
        }
    }

    /// Hardware capability tags the target model must declare (species-level,
    /// from `models/*.json` `capabilities`). SQM is pure software shaping —
    /// no requirements.
    #[must_use]
    pub fn requires(&self) -> &'static [&'static str] {
        match self {
            Profile::Sqm(_) => &[],
            Profile::Doh(_) => &[],
            Profile::Ipv6Wan(_) => &[],
            Profile::Ddns(_) => &[],
            Profile::Tether(_) => &["usb"],
            Profile::WireguardClient(_) => &[],
            Profile::WireguardServer(_) => &[],
            Profile::SshHardening(_) => &[],
            Profile::Travelmate(_) => &["wifi"],
            Profile::Adguard(_) => &[],
            Profile::Mesh11sd(_) => &["wifi"],
            Profile::RescueWatchdog(_) => &[],
            Profile::SsidGate(_) => &["wifi"],
            Profile::Mwan3(_) => &[],
            Profile::Pbr(_) => &[],
            Profile::Nodns(_) => &[],
            Profile::AutoSqm(_) => &[],
            Profile::GuestWifi(_) => &["wifi"],
            Profile::Iot(_) => &["wifi"],
            Profile::OpenClash(_) => &[],
            Profile::Ssl(_) => &[],
            Profile::VpnPiaOpenvpn(_) => &[],
            Profile::CashuVpnClient(_) => &["ethernet"],
            Profile::VpnNordvpn(_) => &[],
            Profile::VpnNordvpnOpenvpn(_) => &[],
            Profile::VpnPia(_) => &[],
            Profile::MptcpBonding(_) => &[],
            Profile::ApNostrId(_) => &[],
            Profile::RadiusNas(_) => &["ethernet"],
            Profile::VpnOpenvpn(_) => &[],
            Profile::VpnSurfshark(_) => &[],
            Profile::VpnIvpn(_) => &[],
            Profile::NetRoles(_) => &[],
            Profile::VpnMullvad(_) => &[],
            Profile::VpnNode(_) => &[],
            Profile::VpnNordvpnIke2(_) => &[],
            Profile::OpenPerfClient(_) => &["wifi"],
            Profile::OpenPerfServer(_) => &["wifi"],
            Profile::ConfigurationWizzard(_) => &[],
            Profile::FipsBluetoothRfcomm(_) => &["bluetooth"],
            Profile::Tollgate(_) => &[],
            Profile::TollgateSecurity(_) => &["wifi"],
            Profile::FleetIdentity(_) => &["wifi"],
            Profile::TollgateCellular(_) => &["usb"],
        }
    }

    /// Hard OpenWrt floor (major.minor) the profile requires, if any.
    /// Enforced against `model.openwrt.version` in [`plan_profile`];
    /// a version without a minor part (e.g. `25`) passes on major.
    #[must_use]
    pub fn min_openwrt(&self) -> Option<(u32, u32)> {
        match self {
            // MPTCP kernels: pre-25.12 OpenWrt either lacks CONFIG_MPTCP
            // (24.10) or is unqualified; 25.12 also matches the
            // mptcp-bonding preset's tested surface (kernel 6.12.x —
            // CVE-2026-98432 patched at 6.12.113+)
            Profile::MptcpBonding(_) => Some((25, 12)),
            _ => None,
        }
    }
}

/// Parse an OpenWrt version string into (major, minor?) — `24.10.2` →
/// `(24, Some(10))`, `25` → `(25, None)`, `snapshot`/junk → `None`.
pub fn parse_openwrt_version(v: &str) -> Option<(u32, Option<u32>)> {
    let mut parts = v.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().and_then(|m| m.parse().ok());
    Some((major, minor))
}

/// The minimum OpenWrt release conwrt supports, anywhere (owner ruling
/// 2026-12-25: 25.12.7 "has important security updates in effect making any
/// previous version no longer interesting"). Stated in
/// `docs/version-pins-ssot.md`; the same literal is in
/// `scripts/profile/target.py`, `scripts/ucode-toolchain.json` and
/// `conwrt_image::vanilla::MIN_SUPPORTED_RELEASE`, held together by
/// `tests/test_version_pins_minimum.py`. Moving it is one commit.
pub const MIN_SUPPORTED_OPENWRT: &str = "25.12.7";

/// The one way past the floor: set to exactly `1`, and a release that would
/// be refused is planned — or sourced — with a warning instead
/// ([`unsupported_openwrt_allowed`]).
pub const ALLOW_UNSUPPORTED_OPENWRT_ENV: &str = "CONWRT_ALLOW_UNSUPPORTED_OPENWRT";

/// How an OpenWrt version stands against [`MIN_SUPPORTED_OPENWRT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseStanding {
    /// At or above the minimum, and nothing but a stable release is named.
    /// A track — fewer numbers than the minimum — is its newest stable
    /// release: `25` and `25.12` stand here while the newest 25.x is at
    /// least 25.12.7.
    Supported,
    /// Below the minimum: 25.12.6, 25.12.0, every 24.10.x, `24`, `24.10`,
    /// 23.05.5 — and `24.10-SNAPSHOT`, whose numbers are below it whatever
    /// follows.
    Older,
    /// Nothing stable can be ordered against the minimum: `snapshot`,
    /// `SNAPSHOT`, `25.12.7-rc1`, `25.12-SNAPSHOT`, a git-describe string.
    /// A security floor cannot be verified against a version that names no
    /// release, so it is refused like an older one.
    NoRelease,
}

/// The leading numeric components of `version` and what follows them:
/// `25.12.7` → `([25, 12, 7], "")`, `24.10-SNAPSHOT` → `([24, 10],
/// "-SNAPSHOT")`. `None` when it starts with no number (`snapshot`, a
/// git-describe string, the empty string) or when a component is not a
/// `u32` (the Python copy refuses anything above `0xFFFFFFFF` for the same
/// reason: `4294967296.12.7` names no release on either side).
///
/// THE RULE IS WRITTEN FOUR TIMES, on purpose — here, in `conwrt-image`
/// (`vanilla.rs`, which cannot depend on this crate), in
/// `scripts/profile/target.py` (Python) and in
/// `scripts/lib/openwrt-minimum.sh` (the shell recipes). A change to it is
/// made in all four, in one commit; `tests/test_version_pins_minimum.py` and
/// `tests/test_openwrt_minimum_sh.py` hold them to each other case for case
/// and to the same goldens.
#[must_use]
pub fn leading_release_numbers(version: &str) -> Option<(Vec<u32>, &str)> {
    let mut rest = version.trim();
    let mut numbers = Vec::new();
    loop {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            break;
        }
        numbers.push(rest[..digits].parse().ok()?);
        rest = &rest[digits..];
        match rest.strip_prefix('.') {
            Some(after)
                if after
                    .bytes()
                    .next()
                    .is_some_and(|byte| byte.is_ascii_digit()) =>
            {
                rest = after;
            }
            _ => break,
        }
    }
    if numbers.is_empty() {
        None
    } else {
        Some((numbers, rest))
    }
}

/// How `version` stands against [`MIN_SUPPORTED_OPENWRT`] — the rule is
/// `profile.target.release_standing` on the Python side, and the two are
/// held to the same goldens (`tests/fixtures/parity/unsupported_openwrt_*`).
#[must_use]
pub fn release_standing(version: &str) -> ReleaseStanding {
    let Some((numbers, rest)) = leading_release_numbers(version) else {
        return ReleaseStanding::NoRelease;
    };
    let minimum = MIN_SUPPORTED_OPENWRT
        .split('.')
        .map(|part| part.parse().expect("MIN_SUPPORTED_OPENWRT is numeric"));
    for (have, need) in numbers.iter().copied().zip(minimum) {
        if have < need {
            return ReleaseStanding::Older;
        }
        if have > need {
            break;
        }
    }
    if rest.is_empty() {
        ReleaseStanding::Supported
    } else {
        ReleaseStanding::NoRelease
    }
}

/// The sentence the refusal and the warning share: why `version` is not
/// supported, in the Python side's words
/// (`profile.target.unsupported_release_reason`).
fn unsupported_openwrt_reason_text(have: &str, standing: ReleaseStanding) -> String {
    if standing == ReleaseStanding::Older {
        format!(
            "OpenWrt {have} is below the minimum supported release {MIN_SUPPORTED_OPENWRT} \
             (owner ruling 2026-12-25: earlier releases lack its security updates and are \
             not supported here)."
        )
    } else {
        format!(
            "OpenWrt version '{have}' names no stable release, so it cannot be shown to be at \
             least the minimum supported release {MIN_SUPPORTED_OPENWRT}."
        )
    }
}

/// The refusal as one line: the version found, the minimum, and the way
/// out. The text is [`Unsupported::OpenWrtUnsupported`]'s `Display`.
#[must_use]
pub fn unsupported_openwrt_refusal_text(have: &str, no_release: bool) -> String {
    let standing = if no_release {
        ReleaseStanding::NoRelease
    } else {
        ReleaseStanding::Older
    };
    format!(
        "{} Refusing. To proceed anyway, set {ALLOW_UNSUPPORTED_OPENWRT_ENV}=1: it warns and \
         continues.",
        unsupported_openwrt_reason_text(have, standing)
    )
}

/// The refusal for `version`: [`Unsupported::OpenWrtUnsupported`], or `None`
/// when it is supported.
#[must_use]
pub fn unsupported_openwrt(version: &str) -> Option<Unsupported> {
    match release_standing(version) {
        ReleaseStanding::Supported => None,
        standing => Some(Unsupported::OpenWrtUnsupported {
            have: version.to_string(),
            no_release: standing == ReleaseStanding::NoRelease,
        }),
    }
}

/// What is said instead when the override is set: the same reason,
/// announced as a warning. `None` when `version` is supported.
#[must_use]
pub fn unsupported_openwrt_warning(version: &str) -> Option<String> {
    match release_standing(version) {
        ReleaseStanding::Supported => None,
        standing => Some(format!(
            "{ALLOW_UNSUPPORTED_OPENWRT_ENV}=1 is set: proceeding anyway. {}",
            unsupported_openwrt_reason_text(version, standing)
        )),
    }
}

/// The refusal for a species whose OWN qualified line — `openwrt.version` as
/// the model writes it — is below [`MIN_SUPPORTED_OPENWRT`] or names no
/// stable release. The generic refusal says "OpenWrt 24.10.8 is below …" for
/// whatever the track resolved to, or "names no release" offline; this one
/// says what is known about the species: the line it is qualified on, whether
/// an image at or above the minimum is published for its profile, and the
/// doors. A unit of the species that already runs the minimum is served
/// through those doors until the species' record moves
/// (docs/UPGRADE-TO-25.12.md). One wording with `profile/target.py`, held to
/// `tests/fixtures/parity/unsupported_model_label*.txt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelLabelRefusal {
    /// The line the species is qualified on, the image, the record.
    pub reason: String,
    /// How to go on now: `--version` where the caller has it, the override.
    pub doors: String,
}

impl ModelLabelRefusal {
    /// What is said under the override: the same reason, announced.
    #[must_use]
    pub fn warning(&self) -> String {
        format!(
            "{ALLOW_UNSUPPORTED_OPENWRT_ENV}=1 is set: proceeding anyway. {}",
            self.reason
        )
    }
}

impl fmt::Display for ModelLabelRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.reason, self.doors)
    }
}

/// The model-label refusal for `model`: [`None`] when the line its
/// `openwrt.version` names stands (`25`, `25.12`, `25.12.7` or later).
///
/// `has_version_flag`: whether the caller takes `--version` — then
/// `--version <minimum>` is the first door (it targets the species
/// unqualified); otherwise the override is the only door and the text says
/// so. A caller whose flag has another name uses
/// [`unsupported_model_label_behind`].
#[must_use]
pub fn unsupported_model_label(
    model: &DeviceModel,
    has_version_flag: bool,
) -> Option<ModelLabelRefusal> {
    unsupported_model_label_behind(model, has_version_flag.then_some("--version"))
}

/// [`unsupported_model_label`] for a caller whose door is a flag of another
/// name: `version_flag` is that flag as the operator types it (`--release`
/// for `conwrt image`), and the door says so; [`None`] when the caller has
/// no such flag, and then the override is the only door.
#[must_use]
pub fn unsupported_model_label_behind(
    model: &DeviceModel,
    version_flag: Option<&str>,
) -> Option<ModelLabelRefusal> {
    let label = model.openwrt.version.as_str();
    let standing = release_standing(label);
    if standing == ReleaseStanding::Supported {
        return None;
    }
    let species = model.id.as_str();
    let why = if standing == ReleaseStanding::Older {
        format!(
            "below the minimum supported release {MIN_SUPPORTED_OPENWRT} (owner ruling \
             2026-12-25: earlier releases lack its security updates and are not supported here)"
        )
    } else {
        format!(
            "on a version that names no stable release (the minimum supported release is \
             {MIN_SUPPORTED_OPENWRT}, and a security floor cannot be verified against a version \
             that names none)"
        )
    };
    let pin = model
        .openwrt
        .extras
        .get("release")
        .and_then(|value| value.as_str());
    let image = match pin {
        Some(pin) if release_standing(pin) == ReleaseStanding::Supported => {
            format!("A {pin} image is published for its profile (its openwrt.release pin).")
        }
        Some(pin) => format!(
            "No image at or above the minimum is published for its profile (its \
             openwrt.release pin stays at {pin})."
        ),
        None => "It has no openwrt.release pin: its image follows the repo default.".to_string(),
    };
    let reason = format!(
        "{species} is qualified on OpenWrt {label}, {why}: conwrt does not plan, render or \
         build for it on that line. {image} Requalification pending: see \
         docs/UPGRADE-TO-25.12.md."
    );
    let doors = match version_flag {
        Some(flag) => format!(
            " To go on now: `{flag} {MIN_SUPPORTED_OPENWRT}` targets the species unqualified \
             (what it runs is then your call), or set {ALLOW_UNSUPPORTED_OPENWRT_ENV}=1 to proceed \
             on the qualified line, with a warning."
        ),
        None => format!(
            " To go on now: this command has no --version, so {ALLOW_UNSUPPORTED_OPENWRT_ENV}=1 is \
             the door (it proceeds on the qualified line, with a warning)."
        ),
    };
    Some(ModelLabelRefusal { reason, doors })
}

/// Whether a value of [`ALLOW_UNSUPPORTED_OPENWRT_ENV`] is the operator
/// saying so: exactly `1`.
#[must_use]
pub fn allow_unsupported_value(value: Option<&str>) -> bool {
    value == Some("1")
}

/// Whether [`ALLOW_UNSUPPORTED_OPENWRT_ENV`] is set to exactly `1` in this
/// process. Without `std` there is no environment to read: the floor is
/// absolute, and a caller that wants the override passes `true` to the
/// `_with` planners itself.
#[cfg(feature = "std")]
#[must_use]
pub fn unsupported_openwrt_allowed() -> bool {
    allow_unsupported_value(std::env::var(ALLOW_UNSUPPORTED_OPENWRT_ENV).ok().as_deref())
}

/// Without `std` there is no environment: the floor is absolute.
#[cfg(not(feature = "std"))]
#[must_use]
pub fn unsupported_openwrt_allowed() -> bool {
    false
}

/// SysV init/service action (renders to `/etc/init.d/<name> <action>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceAction {
    /// Enable at boot.
    Enable,
    /// (Re)start now.
    Restart,
    /// Start now (without restart semantics — 1.x `start`).
    Start,
    /// Re-read config without the full teardown of a restart (1.x
    /// `network reload`, used by tollgate-cellular).
    Reload,
    /// Stop now (declared-state profiles: `running = false`).
    Stop,
    /// Disable at boot (declared-state profiles: `enabled = false`).
    Disable,
}

impl fmt::Display for ServiceAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServiceAction::Enable => write!(f, "enable"),
            ServiceAction::Restart => write!(f, "restart"),
            ServiceAction::Start => write!(f, "start"),
            ServiceAction::Reload => write!(f, "reload"),
            ServiceAction::Stop => write!(f, "stop"),
            ServiceAction::Disable => write!(f, "disable"),
        }
    }
}

/// A UCI option value: a literal, or a value the executor must resolve on
/// the device at apply time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UciValue {
    /// Fixed string, safe for single-quoted `uci set`.
    Literal(String),
    /// The Linux network device resolved from `network` (a UCI network
    /// name) at apply time — direct device, else default-route interface,
    /// else the name itself. The 1.x `wan → phy1-sta0` lesson, kept out of
    /// the plan so plans stay device-independent.
    ResolvedDevice {
        /// UCI network name to resolve, e.g. `wan`.
        network: String,
    },
}

impl fmt::Display for UciValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UciValue::Literal(v) => write!(f, "{v}"),
            UciValue::ResolvedDevice { network } => write!(f, "<device of {network}>"),
        }
    }
}

/// One typed, inspectable plan step. Rendered to shell/ubus by the executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanOp {
    /// Install a package if missing (opkg/apk).
    EnsurePackage {
        /// opkg/apk package name.
        name: String,
    },
    /// Revert staged `/tmp/.uci` changes for a config before the first
    /// mutation (AGENTS.md: aborted sessions leave staging debris that
    /// a later commit would make permanent).
    RevertUci {
        /// UCI config name (file), e.g. `sqm`.
        config: String,
    },
    /// Delete every section of a type in a UCI config (idempotent
    /// reconfigure).
    ClearUciSections {
        /// UCI config name (file), e.g. `sqm`.
        config: String,
        /// Section type to clear, e.g. `queue`.
        section_type: String,
    },
    /// Resolve the Linux device behind a UCI network name at apply time.
    ResolveNetworkDevice {
        /// UCI network name, e.g. `wan`.
        network: String,
    },
    /// Create/replace one UCI section with ordered options.
    SetUciSection {
        /// UCI config name.
        config: String,
        /// Section name.
        section: String,
        /// Section type.
        section_type: String,
        /// Ordered `(option, value)` pairs.
        options: Vec<(String, UciValue)>,
    },
    /// Set options on an existing (possibly anonymous) section, e.g.
    /// `dhcp.@dnsmasq[0]`, without creating it.
    SetUciOptions {
        /// UCI config name.
        config: String,
        /// Section reference — named (`lan`) or anonymous (`@dnsmasq[0]`).
        section: String,
        /// Ordered `(option, value)` pairs.
        options: Vec<(String, UciValue)>,
    },
    /// Delete one option from a section (idempotent under `set -e`).
    UciDeleteOption {
        /// UCI config name.
        config: String,
        /// Section reference.
        section: String,
        /// Option to remove.
        option: String,
    },
    /// Delete one whole section by name or anonymous reference
    /// (idempotent: a missing section is not an error).
    DeleteUciSection {
        /// UCI config name.
        config: String,
        /// Section reference — named (`lan`) or anonymous (`@dnsmasq[0]`).
        section: String,
    },
    /// Append a value to a UCI list option.
    UciAddList {
        /// UCI config name.
        config: String,
        /// Section reference.
        section: String,
        /// List option name.
        option: String,
        /// Value to append.
        value: String,
    },
    /// Reset a whole UCI config file to empty (`uci delete <config>`).
    ResetUciConfig {
        /// UCI config name.
        config: String,
    },
    /// While-loop cleanup of stale UCI sections whose `uci show` output
    /// matches a grep pattern (1.x `uci_cleanup_sections` parity — the
    /// single source of truth for the pattern in 2.x, used by
    /// wireguard-client and guest-wifi to prevent section accumulation
    /// across reconfigure runs).
    CleanupUciSections {
        /// UCI config name, e.g. `firewall`.
        config: String,
        /// Grep pattern, e.g. `name='vpn'`.
        pattern: String,
    },
    /// Raw shell line — the escape hatch for runtime-probing scripts
    /// that cannot be static UCI (1.x `ShellCommand` parity: tether's
    /// `/sys/class/net` USB discovery, guest-wifi's radio scan, echo
    /// lines). Shell transport only; render emits the line verbatim, so
    /// builders must hand it already-shell-safe text (validators gate
    /// every interpolated value).
    Shell {
        /// Exact command line.
        command: String,
    },
    /// Persist a UCI config (`uci commit`).
    CommitUci {
        /// UCI config name.
        config: String,
    },
    /// Service management (`/etc/init.d/<name> <action>`).
    Service {
        /// Init script name.
        name: String,
        /// What to do with it.
        action: ServiceAction,
    },
}

impl fmt::Display for PlanOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlanOp::EnsurePackage { name } => write!(f, "install package {name}"),
            PlanOp::RevertUci { config } => write!(f, "revert staged uci {config} baseline"),
            PlanOp::ClearUciSections {
                config,
                section_type,
            } => write!(f, "clear uci {config}.{section_type} sections"),
            PlanOp::ResolveNetworkDevice { network } => {
                write!(f, "resolve device for network {network}")
            }
            PlanOp::SetUciSection {
                config,
                section,
                section_type,
                options,
            } => {
                write!(f, "uci {config}.{section}={section_type}")?;
                for (option, value) in options {
                    write!(f, "\n  {config}.{section}.{option}={value}")?;
                }
                Ok(())
            }
            PlanOp::SetUciOptions {
                config,
                section,
                options,
            } => {
                write!(f, "uci {config}.{section} options")?;
                for (option, value) in options {
                    write!(f, "\n  {config}.{section}.{option}={value}")?;
                }
                Ok(())
            }
            PlanOp::UciDeleteOption {
                config,
                section,
                option,
            } => write!(f, "uci delete {config}.{section}.{option}"),
            PlanOp::DeleteUciSection { config, section } => {
                write!(f, "uci delete section {config}.{section}")
            }
            PlanOp::UciAddList {
                config,
                section,
                option,
                value,
            } => write!(f, "uci add_list {config}.{section}.{option}={value}"),
            PlanOp::ResetUciConfig { config } => write!(f, "uci reset {config}"),
            PlanOp::CleanupUciSections { config, pattern } => {
                write!(f, "cleanup uci {config} sections matching {pattern}")
            }
            PlanOp::Shell { command } => write!(f, "shell: {command}"),
            PlanOp::CommitUci { config } => write!(f, "uci commit {config}"),
            PlanOp::Service { name, action } => write!(f, "service {name} {action}"),
        }
    }
}

/// How the executor will verify the plan took effect (intent, run later).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationCheck {
    /// Human description of what is being checked.
    pub description: String,
    /// Read-only command to run on the device.
    pub command: String,
    /// Substring the output must contain.
    pub expect_contains: String,
}

/// A planned transition: what to do, and how to prove it worked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Profile that produced this plan.
    pub profile_id: String,
    /// Model the plan was built for.
    pub model_id: String,
    /// Ordered steps (packages before config, config before services).
    pub ops: Vec<PlanOp>,
    /// Post-apply verification, all of which must pass.
    pub verification: Vec<VerificationCheck>,
    /// Non-fatal advisories (e.g. the 24.x deprecation warning) —
    /// rendered as comments, never as commands.
    pub warnings: Vec<String>,
}

/// State an executor never restores when a plan fails, by op kind
/// (ADR-0006: the plan must say what it cannot roll back BEFORE it
/// applies).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotReverted {
    /// A package the plan installs stays installed.
    Package {
        /// opkg/apk package name.
        name: String,
    },
    /// A service the plan enables/disables/starts/stops keeps that state.
    Service {
        /// Init script name.
        name: String,
        /// The action whose effect stays.
        action: ServiceAction,
    },
    /// A raw shell op — whatever it wrote, it wrote.
    Shell {
        /// The command (first line).
        command: String,
    },
}

/// What the executor will and will not restore if this plan fails
/// (`Plan::rollback_limits`). The executor's revert preamble only discards
/// *staged* uci; its device-side deadman restores *committed* uci — and
/// only for plans that restart `network` (the channel-severing class).
/// Everything else a plan changes stays changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackLimits {
    /// True when the plan restarts `network` AND commits a uci config —
    /// the only class for which the apply script arms its device-side
    /// revert (with nothing committed there is nothing to restore).
    pub deadman_armed: bool,
    /// UCI configs the plan commits — the only state a deadman revert
    /// restores.
    pub committed_configs: Vec<String>,
    /// What no failure path restores.
    pub not_reverted: Vec<NotReverted>,
}

impl fmt::Display for RollbackLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let configs = if self.committed_configs.is_empty() {
            "none"
        } else {
            &self.committed_configs.join(", ")
        };
        if self.deadman_armed {
            write!(
                f,
                "deadman armed: the device reverts its pre-apply uci ({configs}) \
                 unless the apply is confirmed within the window"
            )?;
        } else {
            write!(
                f,
                "deadman NOT armed (the plan restarts neither `network` nor \
                 `wifi`): uci commits ({configs}) stay committed whatever \
                 happens after the script — undo by changing the profile and \
                 re-applying"
            )?;
        }
        if self.not_reverted.is_empty() {
            write!(f, "; nothing else is changed")?;
        } else {
            write!(f, "; never reverted: ")?;
            for (i, item) in self.not_reverted.iter().enumerate() {
                if i > 0 {
                    write!(f, ", ")?;
                }
                match item {
                    NotReverted::Package { name } => write!(f, "package install {name}")?,
                    NotReverted::Service { name, action } => write!(f, "service {name} {action}")?,
                    NotReverted::Shell { command } => write!(f, "shell `{command}`")?,
                }
            }
        }
        Ok(())
    }
}

impl Plan {
    /// Does this plan restart networking (the channel-severing class)?
    ///
    /// One definition for planner, executor and rollback report: the
    /// typed op (`Service { network, Restart | Reload }` — a netifd
    /// reload applies interface changes the same way a restart does)
    /// and the verbatim escape hatch (`/etc/init.d/network restart` or
    /// `reload` inside a `Shell` payload).
    #[must_use]
    pub fn restarts_network(&self) -> bool {
        self.ops.iter().any(|op| match op {
            PlanOp::Service { name, action } => {
                name == "network"
                    && matches!(action, ServiceAction::Restart | ServiceAction::Reload)
            }
            PlanOp::Shell { command } => {
                command.contains("/etc/init.d/network restart")
                    || command.contains("/etc/init.d/network reload")
            }
            _ => false,
        })
    }

    /// Does this plan restart wireless (the channel-severing class for a
    /// node managed over one of its own radios)?
    ///
    /// `wifi`, `wifi reload`, `wifi up` and `wifi down` all restart radios
    /// — on OpenWrt 25.12 `wifi reload <radio>` ignores its argument and
    /// reloads every radio anyway, and `wifi up <radio>` is the scoped form
    /// that still restarts the named radio (`docs/REPEATER-BACKHAUL.md`).
    /// A repeater managed over its own backhaul loses its management path
    /// to any of them exactly like a wired unit loses its path to
    /// `/etc/init.d/network restart` (#1356, #1113's incident class).
    ///
    /// One definition, same shape as [`Plan::restarts_network`]: `wifi` as
    /// a **command word** — the first word of the command or of any
    /// subcommand behind a separator (`;`, `&&`, `||`, `|`, newline), so
    /// the verb is what runs. Prose that merely mentions wifi (`echo wifi
    /// reload`, `iwinfo …`) is not the verb.
    #[must_use]
    pub fn restarts_wireless(&self) -> bool {
        self.ops.iter().any(|op| match op {
            PlanOp::Shell { command } => command
                .split([';', '|', '\n', '&'])
                .filter_map(|sub| sub.split_whitespace().next())
                .any(|first| first == "wifi"),
            _ => false,
        })
    }

    /// The rollback declaration ADR-0006 requires a plan to carry before
    /// it applies: which uci configs a deadman would restore, whether the
    /// deadman arms at all, and what no failure path restores.
    #[must_use]
    pub fn rollback_limits(&self) -> RollbackLimits {
        let mut not_reverted: Vec<NotReverted> = Vec::new();
        for op in &self.ops {
            match op {
                PlanOp::EnsurePackage { name } => {
                    not_reverted.push(NotReverted::Package { name: name.clone() })
                }
                PlanOp::Service { name, action } => match action {
                    ServiceAction::Enable
                    | ServiceAction::Disable
                    | ServiceAction::Start
                    | ServiceAction::Stop => not_reverted.push(NotReverted::Service {
                        name: name.clone(),
                        action: *action,
                    }),
                    ServiceAction::Restart | ServiceAction::Reload => {}
                },
                PlanOp::Shell { command } => not_reverted.push(NotReverted::Shell {
                    command: command.lines().next().unwrap_or_default().to_string(),
                }),
                _ => {}
            }
        }
        RollbackLimits {
            // the same predicate the rendered script acts on, and the
            // same config list its deadman snapshots
            deadman_armed: self.arms_deadman(),
            committed_configs: super::deadman::committed_configs(self),
            not_reverted,
        }
    }
}

/// Why a profile cannot be planned for this device/model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unsupported {
    /// Device state does not carry a **confirmed** OpenWrt identity
    /// (e.g. `SshOnly` — SSH answered, OS unconfirmed). Never plan
    /// configuration onto an unconfirmed device.
    UnconfirmedDeviceState(DeviceState),
    /// The model lacks a hardware capability the profile requires.
    MissingCapability {
        /// Model that was checked.
        model: String,
        /// Capability tag that is absent.
        capability: String,
    },
    /// Profile parameters failed validation (bounds ported from 1.x).
    InvalidParams(String),
    /// The model's OpenWrt release is below the profile's hard floor
    /// (e.g. mptcp-bonding requires 25.12+ — pre-25.12 kernels either
    /// lack MPTCP entirely or carry unpatched CVEs).
    OpenWrtTooOld {
        /// Version the model declares (e.g. `24.10.2`).
        have: String,
        /// Minimum the profile requires (e.g. `25.12`).
        need: String,
    },
    /// The version is below the minimum supported release
    /// ([`MIN_SUPPORTED_OPENWRT`]), or names no stable release that could be
    /// ordered against it. `Display` is the refusal — the version found, the
    /// minimum and the way out — in the Python side's words
    /// ([`unsupported_openwrt_refusal_text`]). `CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1`
    /// turns it into the plan's warning.
    OpenWrtUnsupported {
        /// The version as the model or the device gave it.
        have: String,
        /// It named no stable release (`snapshot`, an -rc, a git-describe
        /// string) rather than ordering below the minimum.
        no_release: bool,
    },
    /// The species' own qualified line (`openwrt.version`) is below the
    /// minimum supported release, or names no stable release. `text` is
    /// [`unsupported_model_label`]'s refusal for the model: the line, the
    /// image, the doors and the requalification record. The override turns
    /// it into the plan's warning.
    ModelLabelUnsupported {
        /// The refusal as [`ModelLabelRefusal`]'s `Display` writes it.
        text: String,
    },
}

impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unsupported::UnconfirmedDeviceState(state) => write!(
                f,
                "device state `{}` does not confirm OpenWrt identity; refusing to plan",
                state.as_str()
            ),
            Unsupported::MissingCapability { model, capability } => {
                write!(f, "model {model} lacks required capability `{capability}`")
            }
            Unsupported::InvalidParams(why) => write!(f, "invalid profile parameters: {why}"),
            Unsupported::OpenWrtTooOld { have, need } => {
                write!(f, "OpenWrt {have} is below this profile's floor {need}")
            }
            Unsupported::OpenWrtUnsupported { have, no_release } => {
                write!(f, "{}", unsupported_openwrt_refusal_text(have, *no_release))
            }
            Unsupported::ModelLabelUnsupported { text } => write!(f, "{text}"),
        }
    }
}

/// Check a model's declared capability tags against a profile's requirements.
pub(super) fn capabilities_satisfied(
    model: &DeviceModel,
    required: &[&str],
) -> Result<(), Unsupported> {
    let tags = model.capability_tags();
    for required_tag in required {
        if !tags.iter().any(|tag| tag == required_tag) {
            return Err(Unsupported::MissingCapability {
                model: model.id.clone(),
                capability: (*required_tag).to_string(),
            });
        }
    }
    Ok(())
}
