//! Golden parity for the typed-ops use-case ports (parity-matrix §4):
//! the rendered plans must emit the SAME command-line sequence as the
//! 1.x Python builders (`scripts/use_cases/{usb_tether,wireguard_client,
//! wireguard_server,guest_wifi}.py`).
//!
//! Goldens are the verbatim stdout of the 1.x builders and live in
//! `tests/goldens/<use-case>.sh`. Regenerate with:
//!
//! ```text
//! cd scripts && python3 - <<'EOF'
//! import sys; sys.path.insert(0, ".")
//! from use_cases import registry
//! r = registry()
//! print(r["tether"].build_configure({}))
//! print(r["tether-android"].build_configure({}))
//! print(r["tether-android-adb"].build_configure({}))
//! print(r["tether-ios"].build_configure({}))
//! print(r["wireguard-client"].build_configure({
//!     "peer_public_key": "dGhpcyBpcyBhIHRlc3Qga2V5IGZvciB3aXJlZ3VhcmQ=",
//!     "endpoint_host": "vpn.example.com",
//!     "endpoint_port": 51820,
//!     "peer_psk": "cHNrLTMyLWJ5dGVzLXRlc3QtdmFsdWU=",
//!     "address": "10.67.0.2/32",
//!     "dns": "1.1.1.1",
//!     "kill_switch": True,
//!     "allowed_ips": "0.0.0.0/0, ::/0",
//! }))
//! print(r["wireguard-server"].build_configure({
//!     "private_key": "generate",
//!     "listen_port": 51820,
//!     "subnet": "10.1.99.1/24",
//!     "peer1_public_key": "dGhpcyBpcyBhIHRlc3Qga2V5IGZvciB3aXJlZ3VhcmQ=",
//!     "peer1_allowed_ips": "10.1.99.2/32",
//!     "peer1_psk": "cHNrLTMyLWJ5dGVzLXRlc3QtdmFsdWU=",
//! }))
//! print(r["ssh-hardening"].build_configure({}))
//! print(r["travelmate"].build_configure({}))
//! print(r["adguard"].build_configure({}))
//! print(r["mesh11sd"].build_configure({"mesh_id": "testmesh", "key": "meshpass123"}))
//! print(r["rescue-watchdog"].build_configure({"target": "192.168.105.10"}))
//! print(r["mwan3"].build_configure({}))
//! print(r["pbr"].build_configure({}))
//! print(r["nodns"].build_configure({}))
//! print(r["auto-sqm"].build_configure({}))
//! print(r["guest-wifi"].build_configure({}))
//! print(r["openclash"].build_configure({}))
//! print(r["ssl"].build_configure({}))
//! import use_cases.vpn_providers.nordvpn as _nv
//! _nv._fetch_credentials = lambda b: {"nordlynx_private_key": "STUBPRIVKEYbase64filledfortestonly0000="}
//! _nv._resolve_endpoint = lambda v, t, tech="wireguard_udp": ("de500.nordvpn.com", "51820", "STUBPUBKEYbase64filledfortestonly0000=")
//! _nv._route_target = lambda e, t: "193.29.107.10"
//! from use_cases.vpn_providers.pia import _build_pia_ops
//! print(render_shell(_build_pia_ops({
//!     "username": "p1234567", "password": "testpass",
//!     "region": "czech", "upstream_gateway": "192.168.1.1", "upstream_iface": "wwan",
//! })))
//! import use_cases.vpn_providers.nordvpn as _nvo
//! _nvo._fetch_credentials = lambda b: {"username": "svcuser1234", "password": "svcpass5678abcd"}
//! _nvo._resolve_server = lambda s, t, tech: {"station": "193.29.107.10", "hostname": "de500.nordvpn.com"}
//! print(r["vpn-nordvpn-openvpn"].build_configure({
//!     "access_token": "stub-token", "server": "de500.nordvpn.com",
//!     "technology": "openvpn-udp",
//! }))
//! print(r["vpn-nordvpn"].build_configure({
//!     "access_token": "stub-token", "server": "de500.nordvpn.com",
//!     "upstream_gateway": "192.168.8.1", "upstream_iface": "wwan",
//! }))
//! print(r["vpn-pia-openvpn"].build_configure({
//!     "username": "p1234567",
//!     "password": "testpass",
//!     "upstream_gateway": "192.168.8.1",
//! }))
//! print(r["mptcp-bonding"].build_configure({
//!     "server_ipv4": "203.0.113.7",
//!     "server_port": "16384",
//!     "uuid": "0f0e0d0c-0b0a-4909-8807-060504030201",
//! }))
//! print(r["ap-nostr-id"].build_configure({
//!     "npub": "npub1qqv9p7wq3zq5x2swp3jv4tdd6syr8whs",
//!     "nsec": "nsec1qqv9p7wq3zq5x2swp3jv4tdd6syr8whs",
//! }))
//! print(r["tollgate"].build_configure({
//!     "gateway_name": "net4sats",
//!     "gateway_domain": "net4sats.lan",
//!     "allow_lan_ssh": True,
//!     "mint_url": "https://mint.example.com",
//!     "lightning_address": "user@domain.com",
//!     "price_per_minute": 5,
//!     "upstream_usd_per_gb": 0.83,
//!     "markup": 2.0,
//!     "fx_sats_per_usd": 2500,
//! }))
//! print(r["tollgate-security"].build_configure({}))
//! print(r["vpn-openvpn"].build_configure({
//!     "ovpn_config": "client\nremote vpn.example.com 1194\nproto udp\nauth-user-pass",
//!     "username": "svcuser",
//!     "password": "svcpass",
//! }))
//! print(r["vpn-ivpn"].build_configure({
//!     "account_id": "ivpn-abc123",
//!     "upstream_gateway": "192.168.8.1",
//! }))
//! print(r["vpn-mullvad"].build_configure({
//!     "account_token": "a1b2c3d4e5f6",
//!     "upstream_gateway": "192.168.8.1",
//! }))
//! print(r["configurationwizzard"].build_configure({}))
//! print(r["fips-bluetooth-rfcomm"].build_configure({}))
//! print(r["openperf_client"].build_configure({}))
//! print(r["openperf_server"].build_configure({}))
//! print(r["vpn-nordvpn-ikev2"].build_configure({
//!     "username": "svcuser",
//!     "password": "svcpass",
//!     "station": "193.29.107.10",
//!     "hostname": "de500.nordvpn.com",
//! }))
//! print(r["vpn-node"].build_configure({
//!     "nsec": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
//!     "endpoint_host": "vpn.example.com",
//! }))
//! print(r["vpn-surfshark"].build_configure({
//!     "username": "svcuser",
//!     "password": "svcpass",
//!     "country": "Germany",
//!     "upstream_gateway": "192.168.8.1",
//! }))
//! EOF
//! ```
//!
//! Comparison is over the **command-line sequence**: comments, blank
//! lines, the 2.x script header (`#!/bin/sh`, `set -e`), and the
//! 2.x-only `EnsurePackage` opkg/apk install lines are filtered from
//! the Rust render (1.x delivers packages via the ASU image build, not
//! the configure script). Every remaining line — order, quoting, and
//! bytes — must match exactly.

use conwrt_core::plan::{
    AdguardProfile, ApNostrIdProfile, AutoSqmProfile, ConfigurationWizzardProfile, DdnsProfile,
    DohProfile, FipsBluetoothRfcommProfile, GuestWifiProfile, IotProfile, Ipv6WanProfile,
    Mesh11sdProfile, MptcpBondingProfile, Mwan3Profile, NodnsProfile, OpenClashProfile,
    OpenPerfClientProfile, OpenPerfServerProfile, PbrProfile, Profile, RadiusNasProfile,
    RescueWatchdogProfile, SqmProfile, SshHardeningProfile, SsidGateProfile, SslProfile,
    TetherProfile, TetherVariant, TollgateProfile, TollgateSecurityProfile, TravelmateProfile,
    VpnIvpnProfile, VpnMullvadProfile, VpnNodeProfile, VpnNordvpnIke2Profile,
    VpnNordvpnOpenvpnProfile, VpnNordvpnProfile, VpnOpenvpnProfile, VpnPiaOpenvpnProfile,
    VpnPiaProfile, VpnSurfsharkProfile, WireguardClientProfile, WireguardServerProfile,
    plan_profile, render_shell,
};
use conwrt_core::state::DeviceState;
use conwrt_types::DeviceModel;

fn model_with_capabilities(caps: Option<Vec<String>>) -> DeviceModel {
    let caps_json = caps.map(|c| {
        let list: Vec<String> = c.iter().map(|c| format!("\"{c}\"")).collect();
        format!(", \"capabilities\": [{}]", list.join(", "))
    });
    let json = format!(
        "{{\"id\":\"test-model\",\"vendor\":\"Test\",\"description\":\"d\",\
          \"openwrt\":{{\"target\":\"x/y\",\"device\":\"t,d\",\"profile\":\"t_d\",\"version\":\"25.12.6\"}},\
          \"mac_oui\":[]{}}}",
        caps_json.unwrap_or_default()
    );
    serde_json::from_str(&json).expect("fixture model parses")
}

/// Command lines only: drop comments, blanks, the 2.x-only script
/// preamble and package-install lines (see module docs).
///
/// #421's apk-aware `EnsurePackage` render emits a two-line install block
/// per package (`if command -v apk … || { apk update \` +
/// `&& apk add …; }; else … opkg install …; }; fi`) — same semantic
/// exclusion as the legacy single `opkg install ` line.
///
/// mwan3 track-ip wiring is dropped from BOTH sides: 1.x renders it as
/// bare `list track_ip '<ip>'` lines — broken shell that no-`set -e`
/// 1.x silently ignored — while 2.x renders the intended
/// `uci add_list mwan3.<sec>.track_ip` ops. A documented 1.x defect the
/// port fixes; the corrected lines are pinned by unit test instead of
/// golden parity.
fn command_lines(script: &str) -> Vec<String> {
    script
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter(|l| l.trim() != "set -e")
        .filter(|l| !l.starts_with("opkg install "))
        // 2.x-only config-seed guard (uci set cannot seed a new config;
        // real-device finding 2026-12-20) — same exclusion class as the
        // install preamble above
        .filter(|l| !l.starts_with("[ -e \"/etc/config/"))
        .filter(|l| !l.starts_with("if command -v apk "))
        .filter(|l| !l.starts_with("&& apk add "))
        // mptcp-bonding 1.x package one-liner
        // (`apk add curl … || opkg update && opkg install curl … || true`):
        // package delivery, same exclusion class — the 2.x port uses
        // the #421 apk-aware EnsurePackage (with the
        // offline-installed guard the raw one-liner lacks)
        .filter(|l| !l.starts_with("apk add "))
        // openclash dnsmasq→dnsmasq-full swap: the 1.x configure script
        // carries NO package ops (packages ride the ASU image build,
        // where packages_remove handles the swap); the 2.x apply path
        // swaps at runtime — download-first so a dead feed never
        // leaves the router without dnsmasq (Codex #486 rounds 1+4+6)
        // — 2.x-only, excluded like the install lines above and pinned
        // by unit test instead
        .filter(|l| !l.starts_with("if [ -n \"$(opkg list-installed dnsmasq"))
        // ssl TLS-backend guard, same package-delivery doctrine: the
        // libustream variants own the same libustream-ssl.so, so the
        // plan installs wolfssl only when no backend is present
        // (Codex #486 round 5) — 2.x-only, pinned by unit test
        .filter(|l| !l.starts_with("if ! (opkg list-installed"))
        .filter(|l| !l.starts_with("list track_ip "))
        .filter(|l| !(l.starts_with("uci add_list mwan3.") && l.contains(".track_ip=")))
        // auto-sqm dynamic cron: 2.x makes re-apply idempotent by
        // dropping prior entries first (1.x plain-appends and
        // accumulates duplicates); both line forms are excluded from
        // golden comparison, the corrected form is unit-pinned
        .filter(|l| !(l.starts_with("sed -i '/auto-sqm/d'") && l.contains("crontabs")))
        .filter(|l| !(l.starts_with("echo '0 */") && l.contains("/usr/sbin/auto-sqm'")))
        .map(|l| l.to_string())
        .collect()
}

fn assert_plan_matches_golden(profile: Profile, golden: &str) {
    // Supply ALL declared capabilities, not just the first. A profile that needs
    // two (e.g. ethernet + wifi) otherwise fails to plan with
    // "lacks required capability", which reads as a profile bug rather than a
    // harness one. model_with_capabilities already accepts a list.
    let needs: Vec<String> = profile.requires().iter().map(|c| (*c).into()).collect();
    let model = model_with_capabilities(if needs.is_empty() { None } else { Some(needs) });
    let plan = plan_profile(&DeviceState::OpenWrt, &model, &profile)
        .unwrap_or_else(|e| panic!("plan must build: {e}"));
    let rendered = render_shell(&plan);
    let want = command_lines(golden);
    let got = command_lines(&rendered);
    assert_eq!(
        want, got,
        "rendered command lines must equal the 1.x golden byte-for-byte"
    );
}

#[test]
fn ddns_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::Ddns(DdnsProfile {
            provider: "cloudflare".into(),
            domain: "home.example.org".into(),
            username: String::new(),
            password: "tok123".into(),
            ..DdnsProfile::default()
        }),
        include_str!("goldens/ddns.sh"),
    );
}

#[test]
fn ddns_custom_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::Ddns(DdnsProfile {
            provider: "custom".into(),
            domain: "router.example.net".into(),
            username: "svc".into(),
            password: "s3cr3t".into(),
            update_url: "https://upd.example.com/nic/update?hostname=".into(),
            check_interval: 600,
            ..DdnsProfile::default()
        }),
        include_str!("goldens/ddns-custom.sh"),
    );
}

#[test]
fn ipv6_wan_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::Ipv6Wan(Ipv6WanProfile::default()),
        include_str!("goldens/ipv6-wan.sh"),
    );
}

#[test]
fn ipv6_wan_custom_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::Ipv6Wan(Ipv6WanProfile {
            reqprefix: "56".into(),
            ula_prefix: "fd12:3456:789a::/64".into(),
            masq6: false,
            ..Ipv6WanProfile::default()
        }),
        include_str!("goldens/ipv6-wan-custom.sh"),
    );
}

#[test]
fn iot_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::Iot(IotProfile {
            key: "iotpass123".into(),
            ..IotProfile::default()
        }),
        include_str!("goldens/iot.sh"),
    );
}

#[test]
fn iot_wan_cutoff_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::Iot(IotProfile {
            key: "k2".into(),
            ssid: "Sensors".into(),
            band: "5ghz".into(),
            subnet: "10.90.0.1/24".into(),
            wan_access: false,
            ..IotProfile::default()
        }),
        include_str!("goldens/iot-wan-cutoff.sh"),
    );
}

#[test]
fn tether_auto_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::Tether(TetherProfile::default()),
        include_str!("goldens/tether.sh"),
    );
}

#[test]
fn tether_android_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::Tether(TetherProfile {
            variant: TetherVariant::Android,
            ..TetherProfile::default()
        }),
        include_str!("goldens/tether-android.sh"),
    );
}

#[test]
fn tether_android_adb_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::Tether(TetherProfile {
            variant: TetherVariant::AndroidAdb,
            ..TetherProfile::default()
        }),
        include_str!("goldens/tether-android-adb.sh"),
    );
}

#[test]
fn tether_ios_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::Tether(TetherProfile {
            variant: TetherVariant::Ios,
            ..TetherProfile::default()
        }),
        include_str!("goldens/tether-ios.sh"),
    );
}

#[test]
fn wireguard_client_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::WireguardClient(WireguardClientProfile {
            peer_public_key: "dGhpcyBpcyBhIHRlc3Qga2V5IGZvciB3aXJlZ3VhcmQ=".into(),
            endpoint_host: "vpn.example.com".into(),
            endpoint_port: 51820,
            peer_psk: "cHNrLTMyLWJ5dGVzLXRlc3QtdmFsdWU=".into(),
            address: "10.67.0.2/32".into(),
            dns: "1.1.1.1".into(),
            kill_switch: true,
            ..WireguardClientProfile::default()
        }),
        include_str!("goldens/wireguard-client.sh"),
    );
}

#[test]
fn wireguard_server_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::WireguardServer(WireguardServerProfile {
            peer1_public_key: "dGhpcyBpcyBhIHRlc3Qga2V5IGZvciB3aXJlZ3VhcmQ=".into(),
            peer1_psk: "cHNrLTMyLWJ5dGVzLXRlc3QtdmFsdWU=".into(),
            ..WireguardServerProfile::default()
        }),
        include_str!("goldens/wireguard-server.sh"),
    );
}

#[test]
fn ssh_hardening_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::SshHardening(SshHardeningProfile::default()),
        include_str!("goldens/ssh-hardening.sh"),
    );
}

#[test]
fn travelmate_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::Travelmate(TravelmateProfile::default()),
        include_str!("goldens/travelmate.sh"),
    );
}

#[test]
fn adguard_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::Adguard(AdguardProfile::default()),
        include_str!("goldens/adguard.sh"),
    );
}

#[test]
fn mesh11sd_matches_1x_golden() {
    // The pure-default preset needs a key: encryption=1 is a SAE gate
    // (mesh11sd drops keys under 8 characters, leaving a gate that
    // cannot come up).
    assert_plan_matches_golden(
        Profile::Mesh11sd(Mesh11sdProfile {
            mesh_id: "testmesh".into(),
            key: "meshpass123".into(),
            ..Mesh11sdProfile::default()
        }),
        include_str!("goldens/mesh11sd.sh"),
    );
}

#[test]
fn rescue_watchdog_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::RescueWatchdog(RescueWatchdogProfile {
            target: "192.168.105.10".into(),
        }),
        include_str!("goldens/rescue-watchdog.sh"),
    );
}

#[test]
fn mt3000_ssid_gate_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::SsidGate(SsidGateProfile::default()),
        include_str!("goldens/mt3000-ssid-gate.sh"),
    );
}

#[test]
fn mwan3_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::Mwan3(Mwan3Profile::default()),
        include_str!("goldens/mwan3.sh"),
    );
}

#[test]
fn pbr_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::Pbr(PbrProfile::default()),
        include_str!("goldens/pbr.sh"),
    );
}

#[test]
fn nodns_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::Nodns(NodnsProfile::default()),
        include_str!("goldens/nodns.sh"),
    );
}

#[test]
fn auto_sqm_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::AutoSqm(AutoSqmProfile::default()),
        include_str!("goldens/auto-sqm.sh"),
    );
}

#[test]
fn guest_wifi_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::GuestWifi(GuestWifiProfile::default()),
        include_str!("goldens/guest-wifi.sh"),
    );
}

#[test]
fn openclash_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::OpenClash(OpenClashProfile::default()),
        include_str!("goldens/openclash.sh"),
    );
}

#[test]
fn ssl_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::Ssl(SslProfile::default()),
        include_str!("goldens/ssl.sh"),
    );
}

#[test]
fn vpn_pia_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::VpnPia(VpnPiaProfile {
            username: "p1234567".into(),
            password: "testpass".into(),
            region: "czech".into(),
            upstream_gateway: "192.168.1.1".into(),
            ..VpnPiaProfile::default()
        }),
        include_str!("goldens/vpn-pia.sh"),
    );
}

#[test]
fn vpn_nordvpn_openvpn_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::VpnNordvpnOpenvpn(VpnNordvpnOpenvpnProfile {
            username: "svcuser1234".into(),
            password: "svcpass5678abcd".into(),
            station: "193.29.107.10".into(),
            hostname: "de500.nordvpn.com".into(),
            ..VpnNordvpnOpenvpnProfile::default()
        }),
        include_str!("goldens/vpn-nordvpn-openvpn.sh"),
    );
}

#[test]
fn vpn_nordvpn_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::VpnNordvpn(VpnNordvpnProfile {
            private_key: "STUBPRIVKEYbase64filledfortestonly0000=".into(),
            server_public_key: "STUBPUBKEYbase64filledfortestonly0000=".into(),
            endpoint_host: "de500.nordvpn.com".into(),
            route_target: "193.29.107.10".into(),
            endpoint_port: "51820".into(),
            address: "10.5.0.2/32".into(),
            mtu: "1420".into(),
            keepalive: "25".into(),
            upstream_gateway: "192.168.8.1".into(),
            upstream_iface: "wwan".into(),
            ..VpnNordvpnProfile::default()
        }),
        include_str!("goldens/vpn-nordvpn.sh"),
    );
}

#[test]
fn mptcp_bonding_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::MptcpBonding(MptcpBondingProfile {
            server_ipv4: "203.0.113.7".into(),
            server_port: 16384,
            uuid: "0f0e0d0c-0b0a-4909-8807-060504030201".into(),
        }),
        include_str!("goldens/mptcp-bonding.sh"),
    );
}

#[test]
fn ap_nostr_id_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::ApNostrId(ApNostrIdProfile {
            npub: "npub1qqv9p7wq3zq5x2swp3jv4tdd6syr8whs".into(),
            nsec: "nsec1qqv9p7wq3zq5x2swp3jv4tdd6syr8whs".into(),
        }),
        include_str!("goldens/ap-nostr-id.sh"),
    );
}

#[test]
fn radius_nas_wpa2_only_validation() {
    let mut profile = RadiusNasProfile {
        auth_server: "radius.example.com".into(),
        auth_secret: "GOLDENplaceholder0123456789abc".into(),
        ..RadiusNasProfile::default()
    };
    assert_eq!(profile.effective_encryption(), "wpa2+ccmp");
    assert!(profile.validate().is_ok());
    profile.encryption = "wpa2+ccmp".into();
    assert!(profile.validate().is_ok());
    for mode in [
        "wpa3",
        "wpa3+ccmp",
        "wpa3-ccmp",
        "wpa3-mixed+ccmp",
        "wpa2-mixed+ccmp",
        "none",
        "psk2",
    ] {
        profile.encryption = mode.into();
        assert!(profile.validate().is_err(), "must reject {mode}");
    }
}

#[test]
fn radius_nas_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::RadiusNas(RadiusNasProfile {
            auth_server: "radius.example.com".into(),
            auth_port: "1812".into(),
            auth_secret: "GOLDENplaceholder0123456789abc".into(),
            acct_server: "radius.example.com".into(),
            acct_port: "1813".into(),
            acct_secret: "GOLDENplaceholder0123456789abc".into(),
            encryption: String::new(),
            nas_identifier: String::new(),
        }),
        include_str!("goldens/radius-nas.sh"),
    );
}

#[test]
fn tollgate_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::Tollgate(TollgateProfile {
            gateway_name: "net4sats".into(),
            gateway_domain: "net4sats.lan".into(),
            allow_lan_ssh: true,
            mint_url: "https://mint.example.com".into(),
            lightning_address: "user@domain.com".into(),
            price_per_minute: 5,
            upstream_usd_per_gb: "0.83".into(),
            markup: "2.0".into(),
            fx_sats_per_usd: 2500,
            ..TollgateProfile::default()
        }),
        include_str!("goldens/tollgate.sh"),
    );
}

#[test]
fn tollgate_security_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::TollgateSecurity(TollgateSecurityProfile),
        include_str!("goldens/tollgate-security.sh"),
    );
}

/// A shared secret is pasted into a single-quoted shell string, so a quote in it
/// closes the value and the remainder runs as shell on the router.
///
/// The Python builder rejects such input (`radius_nas.py:82`). The Rust planner
/// carries the same charset gate (`profiles.rs:1312`) but had no test proving it,
/// so a refactor could drop it silently — the golden only exercises happy-path
/// values, which never contain a quote.
///
/// This pins the rejection on the Rust side, so the two implementations agree on
/// the failure case as well as the success case.
#[test]
fn radius_nas_rejects_shell_unsafe_secret() {
    let bad = RadiusNasProfile {
        auth_server: "radius.example.com".into(),
        auth_port: "1812".into(),
        auth_secret: "abc';touch /tmp/pwned;#".into(),
        acct_server: "radius.example.com".into(),
        acct_port: "1813".into(),
        acct_secret: "GOLDENplaceholder0123456789abc".into(),
        encryption: String::new(),
        nas_identifier: String::new(),
    };
    let err = bad
        .validate()
        .expect_err("a secret containing a quote must be rejected, not escaped");
    let msg = format!("{err}");
    assert!(
        msg.contains("unsafe in a shell string"),
        "rejection must say why; got: {msg}"
    );
}

/// generate_site.py renders every flow with `{{name}}` tokens and substitutes
/// them in the browser, so the preview path has to accept a whole-value
/// placeholder on this side too -- otherwise the site bundle renders a script
/// the CLI would refuse. Only whole: an embedded token still fails the gate.
#[test]
fn radius_nas_whole_value_placeholders_are_accepted_like_1x() {
    let preview = RadiusNasProfile {
        auth_server: "{{auth_server}}".into(),
        auth_secret: "{{auth_secret}}".into(),
        acct_server: "{{acct_server}}".into(),
        acct_secret: "{{acct_secret}}".into(),
        nas_identifier: "{{nas_identifier}}".into(),
        ..RadiusNasProfile::default()
    };
    assert!(preview.validate().is_ok(), "{:?}", preview.validate());
    for embedded in ["{{x}};reboot", "a'{{x}}", "{{x}}y", "{{}}"] {
        let bad = RadiusNasProfile {
            auth_server: embedded.into(),
            acct_secret: embedded.into(),
            nas_identifier: embedded.into(),
            ..preview.clone()
        };
        assert!(bad.validate().is_err(), "must reject {embedded}");
    }
}

/// 1.x `_SECRET_RE` is `{8,128}`; pin the same bounds so the two sides accept
/// the same secrets (the 1.x test file bounds them, this side did not).
#[test]
fn radius_nas_secret_length_is_bounded_like_1x() {
    let with = |secret: String| RadiusNasProfile {
        auth_server: "radius.example.com".into(),
        auth_secret: secret,
        ..RadiusNasProfile::default()
    };
    assert!(with("abcdefgh".into()).validate().is_ok());
    assert!(
        with("abcdefg".into()).validate().is_err(),
        "below the 1.x minimum"
    );
    assert!(with("a".repeat(128)).validate().is_ok());
    assert!(
        with("a".repeat(129)).validate().is_err(),
        "above the 1.x maximum"
    );
}

/// The verification must not pass on a device with no AP-mode wifi-iface:
/// `for` over an empty list succeeds, so the check counts and prints its
/// sentinel only after verifying at least one section. (The shell behaviour is
/// exercised by tests/test_radius_nas_input_gates.py against a fake uci.)
#[test]
fn radius_nas_verification_fails_on_zero_ap_sections() {
    let profile = Profile::RadiusNas(RadiusNasProfile {
        auth_server: "radius.example.com".into(),
        auth_secret: "GOLDENplaceholder0123456789abc".into(),
        ..RadiusNasProfile::default()
    });
    let model = model_with_capabilities(profile.requires().first().map(|cap| vec![(*cap).into()]));
    let plan = plan_profile(&DeviceState::OpenWrt, &model, &profile).expect("plan must build");
    let check = &plan.verification[0];
    assert_eq!(check.expect_contains, "yes");
    assert!(
        check
            .command
            .contains("_n=$((_n+1)); done; [ \"$_n\" -gt 0 ] && echo yes"),
        "verification must gate its sentinel on a non-zero AP count; got: {}",
        check.command
    );
}

#[test]
fn vpn_openvpn_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::VpnOpenvpn(VpnOpenvpnProfile {
            ovpn_config: "client\nremote vpn.example.com 1194\nproto udp\nauth-user-pass".into(),
            username: "svcuser".into(),
            password: "svcpass".into(),
            ..VpnOpenvpnProfile::default()
        }),
        include_str!("goldens/vpn-openvpn.sh"),
    );
}

#[test]
fn vpn_ivpn_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::VpnIvpn(VpnIvpnProfile {
            account_id: "ivpn-abc123".into(),
            upstream_gateway: "192.168.8.1".into(),
            ..VpnIvpnProfile::default()
        }),
        include_str!("goldens/vpn-ivpn.sh"),
    );
}

#[test]
fn vpn_mullvad_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::VpnMullvad(VpnMullvadProfile {
            account_token: "a1b2c3d4e5f6".into(),
            upstream_gateway: "192.168.8.1".into(),
            ..VpnMullvadProfile::default()
        }),
        include_str!("goldens/vpn-mullvad.sh"),
    );
}

#[test]
fn vpn_nordvpn_ikev2_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::VpnNordvpnIke2(VpnNordvpnIke2Profile {
            username: "svcuser".into(),
            password: "svcpass".into(),
            station: "193.29.107.10".into(),
            hostname: "de500.nordvpn.com".into(),
            ..VpnNordvpnIke2Profile::default()
        }),
        include_str!("goldens/vpn-nordvpn-ikev2.sh"),
    );
}

#[test]
fn configurationwizzard_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::ConfigurationWizzard(ConfigurationWizzardProfile),
        include_str!("goldens/configurationwizzard.sh"),
    );
}

#[test]
fn fips_bluetooth_rfcomm_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::FipsBluetoothRfcomm(FipsBluetoothRfcommProfile::default()),
        include_str!("goldens/fips-bluetooth-rfcomm.sh"),
    );
}

#[test]
fn openperf_client_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::OpenPerfClient(OpenPerfClientProfile::default()),
        include_str!("goldens/openperf-client.sh"),
    );
}

#[test]
fn openperf_server_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::OpenPerfServer(OpenPerfServerProfile::default()),
        include_str!("goldens/openperf-server.sh"),
    );
}

#[test]
fn vpn_node_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::VpnNode(VpnNodeProfile {
            nsec: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            endpoint_host: "vpn.example.com".into(),
            ..VpnNodeProfile::default()
        }),
        include_str!("goldens/vpn-node.sh"),
    );
}

#[test]
fn vpn_surfshark_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::VpnSurfshark(VpnSurfsharkProfile {
            username: "svcuser".into(),
            password: "svcpass".into(),
            country: "Germany".into(),
            upstream_gateway: "192.168.8.1".into(),
            ..VpnSurfsharkProfile::default()
        }),
        include_str!("goldens/vpn-surfshark.sh"),
    );
}

#[test]
fn vpn_pia_openvpn_matches_1x_golden() {
    assert_plan_matches_golden(
        Profile::VpnPiaOpenvpn(VpnPiaOpenvpnProfile {
            username: "p1234567".into(),
            password: "testpass".into(),
            upstream_gateway: "192.168.8.1".into(),
            ..VpnPiaOpenvpnProfile::default()
        }),
        include_str!("goldens/vpn-pia-openvpn.sh"),
    );
}

/// The comparator itself must be honest: sqm (a profile whose 1.x twin
/// re-expresses two shell idioms in set -e-safe typed form) is expected
/// NOT to be byte-parity — pin that this file only asserts golden parity
/// for the three ports above by proving the filter does not silently
/// swallow real drift (an empty-vs-nonempty sanity check).
#[test]
fn golden_files_are_command_scripts_not_empty() {
    for (name, golden) in [
        ("tether", include_str!("goldens/tether.sh")),
        (
            "wireguard-server",
            include_str!("goldens/wireguard-server.sh"),
        ),
        ("guest-wifi", include_str!("goldens/guest-wifi.sh")),
    ] {
        assert!(
            command_lines(golden).len() > 10,
            "{name}: golden must contain real commands"
        );
    }
}

// The existing sqm/doh profiles keep their own unit tests in plan.rs.
// sqm now reaches 1.x parity (tests/fixtures/parity/manifest.json: EQUAL);
// these assertions pin the invariants that must survive either way.
#[test]
fn sqm_and_doh_renders_unchanged_shape() {
    let model = model_with_capabilities(None);
    let sqm = plan_profile(
        &DeviceState::OpenWrt,
        &model,
        &Profile::Sqm(SqmProfile {
            download_kbps: 10_000,
            upload_kbps: 5_000,
            interface: "wan".into(),
            qdisc: "cake".into(),
            script: "piece_of_cake.qos".into(),
            link_layer: "none".into(),
            overhead: 0,
        }),
    )
    .expect("plans");
    let script = render_shell(&sqm);
    assert!(script.contains("uci set sqm.wan=queue"));
    assert!(script.contains("uci set sqm.wan.download='10000'"));
    assert!(script.contains("/etc/init.d/sqm restart"));

    let doh = plan_profile(
        &DeviceState::OpenWrt,
        &model,
        &Profile::Doh(DohProfile {
            provider: "cloudflare".into(),
            listen_port: 5053,
        }),
    )
    .expect("plans");
    let script = render_shell(&doh);
    assert!(script.contains(
        "uci set https-dns-proxy.main.resolver_url='https://cloudflare-dns.com/dns-query'"
    ));
}

/// Pin the harness fix directly.
///
/// `assert_plan_matches_golden` used to forward only `profile.requires().first()`
/// as the model's capability. No profile in this tree requires more than one, so
/// the golden sweep cannot catch a regression here - the mutation survives it.
/// This test therefore exercises the helper with a genuinely multi-capability
/// list, which is the only construction that fails if the helper reverts to
/// forwarding a single tag.
#[test]
fn harness_forwards_every_capability_it_is_given() {
    let wanted = vec!["ethernet".to_string(), "wifi".to_string()];
    let model = model_with_capabilities(Some(wanted.clone()));
    let declared = model.capabilities.as_deref().unwrap_or(&[]);

    assert_eq!(
        declared.len(),
        wanted.len(),
        "helper dropped capabilities: got {declared:?}, wanted {wanted:?}"
    );
    for cap in &wanted {
        assert!(
            declared.iter().any(|c| c == cap),
            "helper lost capability {cap:?}; got {declared:?}"
        );
    }
}
