//! The compiler, end to end: profile file → live state → delta plan, and
//! the properties the delta must hold.

use std::collections::BTreeMap;

use conwrt_core::plan::{Plan, PlanOp, ServiceAction, UciValue};
use conwrt_core::{DeviceState, Unsupported};
use conwrt_profiles::{
    CompileError, Compiled, DIGEST_PLACEHOLDER, DesiredProfile, DriftItem, DriftKind,
    HostSecretStore, LiveSection, LiveState, LiveValue, SCHEMA_VERSION, SECRET_SCHEME, Secret,
    SecretError, SecretRef, SecretStore, carries_placeholders, compile, parse_profile,
    render_collect_script, sha256_hex, staged_the_apply_would_commit,
};
use conwrt_types::DeviceModel;

const PROFILE: &str = r#"
schema_version = "profile.v1"
id = "ap"
description = "a bridged AP"
packages = ["ip-bridge"]

[uci."wireless.radio0"]
section_type = "wifi-device"
channel = 11
disabled = false
maclist = ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"]

[uci."wireless.ap"]
section_type = "wifi-iface"
ssid = "home"
key = "secret://env/TEST_PSK"
network = "lan"

[uci."dhcp.@dnsmasq[0]"]
domainneeded = true

[uci_absent]
sections = ["wireless.default_radio0"]
options = ["wireless.radio0.legacy_rates"]

[[services]]
name = "odhcpd"
enabled = false
running = false

[[services]]
name = "dnsmasq"
enabled = true
running = true

[hooks]
wifi = true
services = ["dnsmasq"]
"#;

const PSK: &str = "correct-horse-battery";

/// A secret store with fixed contents: deterministic, parallel-safe.
struct MapStore(BTreeMap<String, String>);

impl MapStore {
    fn with_test_secret() -> Self {
        Self(BTreeMap::from([(
            "secret://env/TEST_PSK".to_string(),
            PSK.to_string(),
        )]))
    }
}

impl SecretStore for MapStore {
    fn resolve(&self, reference: &SecretRef) -> Result<Secret, SecretError> {
        self.0
            .get(&reference.as_uri())
            .ok_or_else(|| SecretError::NotFound(reference.as_uri()))
            .and_then(|value| Secret::new(value.clone()))
    }
}

fn model(version: &str, caps: &[&str]) -> DeviceModel {
    let caps: Vec<String> = caps.iter().map(|c| format!("\"{c}\"")).collect();
    let json = format!(
        "{{\"id\":\"test-model\",\"vendor\":\"Test\",\"description\":\"d\",\
          \"openwrt\":{{\"target\":\"x/y\",\"device\":\"t,d\",\"profile\":\"t_d\",\"version\":\"{version}\"}},\
          \"capabilities\":[{}],\"mac_oui\":[]}}",
        caps.join(", ")
    );
    serde_json::from_str(&json).expect("fixture model parses")
}

fn parse(text: &str) -> DesiredProfile {
    parse_profile(text).unwrap_or_else(|error| panic!("profile must parse: {error}"))
}

fn compile_with(
    profile: &DesiredProfile,
    live: Option<&LiveState>,
    store: Option<&dyn SecretStore>,
) -> conwrt_profiles::Compiled {
    compile(
        profile,
        live,
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        store,
    )
    .unwrap_or_else(|error| panic!("must compile: {error}"))
}

/// A device that matches `PROFILE` exactly, built by running the offline
/// plan through the op interpreter — the same thing the executor does to
/// a real device.
fn synced_device(store: &MapStore) -> LiveState {
    let mut live = base_device();
    converge(&mut live, &parse(PROFILE), store);
    live
}

/// One runner cycle on the model: compile against the live state,
/// instantiate, apply, read the digests back.
fn converge(live: &mut LiveState, profile: &DesiredProfile, store: &MapStore) {
    let delta = compile_with(profile, Some(live), Some(store));
    let exec = delta.instantiate();
    let left = carries_placeholders(&exec);
    assert!(
        left.is_empty(),
        "{left:?} — unresolved {:?} — checks {:?}",
        delta.unresolved,
        delta.plan.verification
    );
    apply(live, &exec);
    refresh_digests(live, profile);
}

/// What any OpenWrt device has before the profile touches it: the init
/// scripts the profile names, and the `dhcp` config with its one
/// anonymous `dnsmasq` section — the section `dhcp.@dnsmasq[0]` names.
fn base_device() -> LiveState {
    let mut live = LiveState::default();
    for name in ["dnsmasq", "odhcpd"] {
        live.init_scripts.insert(name.into());
        live.services.insert(
            name.into(),
            conwrt_profiles::LiveService {
                enabled: true,
                running: true,
            },
        );
    }
    live.uci.insert(
        "dhcp".into(),
        conwrt_profiles::LiveConfig {
            sections: vec![LiveSection {
                name: "@dnsmasq[0]".into(),
                section_type: "dnsmasq".into(),
                options: Vec::new(),
            }],
        },
    );
    live
}

fn set_option(section: &mut LiveSection, option: &str, value: &UciValue) {
    let UciValue::Literal(text) = value else {
        panic!("the interpreter only models literal values");
    };
    let new = LiveValue::Scalar(text.clone());
    match section.options.iter_mut().find(|(name, _)| name == option) {
        Some((_, current)) => *current = new,
        None => section.options.push((option.to_string(), new)),
    }
}

fn renumber(config: &mut conwrt_profiles::LiveConfig) {
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for section in &mut config.sections {
        if section.name.starts_with('@') {
            let index = seen.entry(section.section_type.clone()).or_insert(0);
            section.name = format!("@{}[{index}]", section.section_type);
            *index += 1;
        }
    }
}

/// What the executor's script does to a device, modelled on the live
/// state.
fn apply(live: &mut LiveState, plan: &Plan) {
    for op in &plan.ops {
        match op {
            PlanOp::EnsurePackage { name } => {
                live.packages.insert(name.clone());
            }
            PlanOp::SetUciSection {
                config,
                section,
                section_type,
                options,
            } => {
                let exported = live.uci.entry(config.clone()).or_default();
                let existing = exported.sections.iter().position(|s| &s.name == section);
                let target = match existing {
                    Some(index) => {
                        exported.sections[index].section_type = section_type.clone();
                        index
                    }
                    None => {
                        exported.sections.push(LiveSection {
                            name: section.clone(),
                            section_type: section_type.clone(),
                            options: Vec::new(),
                        });
                        exported.sections.len() - 1
                    }
                };
                for (option, value) in options {
                    set_option(&mut exported.sections[target], option, value);
                }
            }
            PlanOp::SetUciOptions {
                config,
                section,
                options,
            } => {
                let exported = live.uci.entry(config.clone()).or_default();
                if let Some(target) = exported.sections.iter_mut().find(|s| &s.name == section) {
                    for (option, value) in options {
                        set_option(target, option, value);
                    }
                }
            }
            PlanOp::UciDeleteOption {
                config,
                section,
                option,
            } => {
                if let Some(target) = live
                    .uci
                    .entry(config.clone())
                    .or_default()
                    .sections
                    .iter_mut()
                    .find(|s| &s.name == section)
                {
                    target.options.retain(|(name, _)| name != option);
                }
            }
            PlanOp::UciAddList {
                config,
                section,
                option,
                value,
            } => {
                let exported = live.uci.entry(config.clone()).or_default();
                if let Some(target) = exported.sections.iter_mut().find(|s| &s.name == section) {
                    match target.options.iter_mut().find(|(name, _)| name == option) {
                        Some((_, LiveValue::List(items))) => items.push(value.clone()),
                        Some((_, current @ LiveValue::Scalar(_))) => {
                            let LiveValue::Scalar(old) = &*current else {
                                unreachable!()
                            };
                            *current = LiveValue::List(vec![old.clone(), value.clone()]);
                        }
                        None => target
                            .options
                            .push((option.clone(), LiveValue::List(vec![value.clone()]))),
                    }
                }
            }
            PlanOp::DeleteUciSection { config, section } => {
                let exported = live.uci.entry(config.clone()).or_default();
                exported.sections.retain(|s| &s.name != section);
                renumber(exported);
            }
            PlanOp::Service { name, action } => {
                let service =
                    live.services
                        .entry(name.clone())
                        .or_insert(conwrt_profiles::LiveService {
                            enabled: false,
                            running: false,
                        });
                match action {
                    ServiceAction::Enable => service.enabled = true,
                    ServiceAction::Disable => service.enabled = false,
                    ServiceAction::Start => service.running = true,
                    ServiceAction::Stop => service.running = false,
                    ServiceAction::Restart | ServiceAction::Reload => {}
                }
            }
            PlanOp::CommitUci { .. } | PlanOp::Shell { .. } => {}
            other => panic!("the profile compiler never emits {other}"),
        }
    }
}

/// What the collector does after an apply: the digest of every
/// secret-valued option, from the value now on the device.
fn refresh_digests(live: &mut LiveState, profile: &DesiredProfile) {
    for (key, _) in profile.secret_keys() {
        let (config, rest) = key.split_once('.').expect("config");
        let (section, option) = rest.rsplit_once('.').expect("option");
        let value = live
            .section(config, section)
            .and_then(|section| section.options.iter().find(|(name, _)| name == option))
            .map(|(_, value)| value);
        *live.digests.entry(key).or_insert(None) = match value {
            None => None,
            Some(LiveValue::Scalar(text)) => Some(sha256_hex(text.as_bytes())),
            Some(LiveValue::List(items)) => Some(sha256_hex(items.join(" ").as_bytes())),
        };
    }
}

fn targets(drift: &[conwrt_profiles::DriftItem]) -> Vec<&str> {
    drift.iter().map(|item| item.target.as_str()).collect()
}

fn option_of<'a>(
    live: &'a LiveState,
    config: &str,
    section: &str,
    option: &str,
) -> Option<&'a LiveValue> {
    live.section(config, section)
        .and_then(|section| section.options.iter().find(|(name, _)| name == option))
        .map(|(_, value)| value)
}

fn assert_pairing(plan: &Plan) {
    assert_eq!(
        plan.ops.is_empty(),
        plan.verification.is_empty(),
        "every op is paired with its proof:\n{}",
        plan.ops
            .iter()
            .map(std::string::ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    );
    for check in &plan.verification {
        assert!(check.command.ends_with("&& echo ok"), "{}", check.command);
        assert_eq!(check.expect_contains, "ok");
    }
}

#[test]
fn offline_render_is_the_full_idempotent_plan_with_placeholders() {
    let compiled = compile_with(&parse(PROFILE), None, None);
    let plan = &compiled.plan;

    assert_eq!(compiled.profile_id, format!("{SCHEMA_VERSION}:ap"));
    // a store (the provision envelope builder) resolves the secrets in
    // the offline plan too; the render keeps placeholders because it
    // passes no store — both behaviors are pinned here
    let with_store = compile_with(&parse(PROFILE), None, Some(&MapStore::with_test_secret()));
    let instantiated = with_store.instantiate();
    assert!(
        carries_placeholders(&instantiated).is_empty(),
        "{:?}",
        instantiated.verification
    );
    assert!(
        carries_placeholders(plan).len() == 2,
        "render (no store): the reference and the digest placeholder stay"
    );
    assert!(plan.ops.iter().all(|op| !matches!(
        op,
        PlanOp::Service {
            action: ServiceAction::Restart,
            ..
        }
    )));
    assert!(!plan.restarts_network());
    // every declared item is listed, all as "not compared"
    assert!(
        compiled
            .drift
            .iter()
            .all(|item| item.kind == DriftKind::Unverified)
    );
    assert_eq!(
        targets(&compiled.drift),
        vec![
            "package ip-bridge",
            "dhcp.@dnsmasq[0]",
            "wireless.ap",
            "wireless.radio0",
            "wireless.default_radio0",
            "wireless.radio0.legacy_rates",
            "service odhcpd enabled",
            "service odhcpd running",
            "service dnsmasq enabled",
            "service dnsmasq running",
        ]
    );
    // packages, then sections, then lists, then deletes, then commits,
    // then services, then hooks
    let shape: Vec<String> = plan
        .ops
        .iter()
        .map(|op| {
            match op {
                PlanOp::EnsurePackage { .. } => "package",
                PlanOp::SetUciSection { section, .. } => match section.as_str() {
                    "radio0" => "create radio0",
                    "ap" => "create ap",
                    _ => "create ?",
                },
                PlanOp::SetUciOptions { section, .. } => match section.as_str() {
                    "@dnsmasq[0]" => "set @dnsmasq[0]",
                    _ => "set ?",
                },
                PlanOp::UciDeleteOption { option, .. } => match option.as_str() {
                    "maclist" => "delete maclist",
                    "legacy_rates" => "delete legacy_rates",
                    _ => "delete ?",
                },
                PlanOp::UciAddList { .. } => "add_list",
                PlanOp::DeleteUciSection { .. } => "delete section",
                PlanOp::CommitUci { config } => match config.as_str() {
                    "wireless" => "commit wireless",
                    "dhcp" => "commit dhcp",
                    _ => "commit ?",
                },
                PlanOp::Service { name, action } => return format!("service {name} {action}"),
                PlanOp::Shell { command } => return format!("shell {command}"),
                other => panic!("unexpected {other}"),
            }
            .to_string()
        })
        .collect();
    assert_eq!(
        shape,
        vec![
            "package",
            // every uci mutation, then every deletion — a positional
            // reference never survives a deleted predecessor
            "set @dnsmasq[0]",
            "create ap",
            "create radio0",
            "delete maclist",
            "add_list",
            "add_list",
            "delete legacy_rates",
            "delete section",
            "commit dhcp",
            "commit wireless",
            "service odhcpd disable",
            "service odhcpd stop",
            "service dnsmasq enable",
            "service dnsmasq start",
            "service dnsmasq reload",
            "shell wifi reload",
        ]
    );
    assert_eq!(
        plan.rollback_limits().committed_configs,
        vec!["dhcp".to_string(), "wireless".to_string()]
    );
    assert_pairing(plan);
    // a positional reference is not created by a plan: say so
    assert_eq!(
        plan.warnings,
        vec![
            "dhcp.@dnsmasq[0] is matched by position: this plan does not create it, and applies \
              wherever that position is on the device — compare against a live state (check) \
              before applying"
                .to_string()
        ]
    );

    // the secret stays a reference, and its proof a placeholder
    let placeholders = carries_placeholders(plan);
    assert_eq!(placeholders.len(), 2, "{placeholders:?}");
    assert!(placeholders.contains(&"secret://env/TEST_PSK".to_string()));
    assert!(placeholders[1].starts_with("secret-digest:secret://env/TEST_PSK"));
    let rendered = format!("{:?}", plan.ops);
    assert!(rendered.contains("secret://env/TEST_PSK"));
    assert!(!rendered.contains(PSK));
    assert!(!rendered.contains(&sha256_hex(PSK.as_bytes())));
}

#[test]
fn option_deletions_run_before_the_section_deletions_that_would_move_them() {
    // wireless, in export order: radio0 (wifi-device), default_radio0,
    // guest, ap — every one after the first a wifi-iface, so
    // `@wifi-iface[1]` is `guest`
    let store = MapStore::with_test_secret();
    let mut live = synced_device(&store);
    {
        let exported = live.uci.get_mut("wireless").unwrap();
        let at = exported
            .sections
            .iter()
            .position(|s| s.name == "ap")
            .expect("ap");
        // the named `default_radio0` is `@wifi-iface[0]`; the anonymous
        // one after it — the one to strip an option from — is `@wifi-iface[1]`
        exported.sections.insert(
            at,
            LiveSection {
                name: "default_radio0".into(),
                section_type: "wifi-iface".into(),
                options: Vec::new(),
            },
        );
        exported.sections.insert(
            at + 1,
            LiveSection {
                name: "@wifi-iface[1]".into(),
                section_type: "wifi-iface".into(),
                options: vec![("disabled".into(), LiveValue::Scalar("1".into()))],
            },
        );
    }
    let text = r#"
schema_version = "profile.v1"
id = "prune"
description = "remove the interfaces this AP must not serve"

[uci_absent]
sections = [
    "wireless.default_radio0",
    "wireless.ap",
    "dhcp.lan",
]
options = [
    "wireless.radio0.legacy_rates",
    "wireless.@wifi-iface[1].disabled",
]
"#;
    let profile = parse(text);
    live.uci
        .get_mut("dhcp")
        .unwrap()
        .sections
        .push(LiveSection {
            name: "lan".into(),
            section_type: "dhcp".into(),
            options: Vec::new(),
        });
    set_scalar(&mut live, "wireless", "radio0", "legacy_rates", "1");

    let compiled = compile_with(&profile, Some(&live), Some(&store));
    // the report follows the profile
    assert_eq!(
        targets(&compiled.drift),
        vec![
            "wireless.default_radio0",
            "wireless.ap",
            "dhcp.lan",
            "wireless.radio0.legacy_rates",
            "wireless.@wifi-iface[1].disabled",
        ]
    );
    // the ops do not: every option deletion first
    let shape: Vec<String> = compiled
        .plan
        .ops
        .iter()
        .map(|op| match op {
            PlanOp::UciDeleteOption {
                section, option, ..
            } => {
                format!("delete option {section}.{option}")
            }
            PlanOp::DeleteUciSection { section, .. } => format!("delete section {section}"),
            other => other.to_string(),
        })
        .collect();
    assert_eq!(
        shape,
        vec![
            "delete option radio0.legacy_rates",
            "delete option @wifi-iface[1].disabled",
            "delete section default_radio0",
            "delete section ap",
            "delete section lan",
            "uci commit wireless",
            "uci commit dhcp",
        ]
    );
    apply(&mut live, &compiled.instantiate());
    // had the sections gone first, the anonymous section would have been
    // `@wifi-iface[0]` by the time its option was deleted: two sections
    // left, and the survivor carries no option
    let wireless = &live.uci["wireless"];
    let mut names: Vec<&str> = wireless.sections.iter().map(|s| s.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, vec!["@wifi-iface[0]", "radio0"]);
    assert!(
        wireless.sections[0].options.is_empty(),
        "{:?}",
        wireless.sections[0]
    );
    // the declared deletions landed, and nothing else did
    assert!(option_of(&live, "wireless", "radio0", "legacy_rates").is_none());
    assert_eq!(
        option_of(&live, "wireless", "radio0", "channel"),
        Some(&LiveValue::Scalar("11".into()))
    );
    assert!(live.section("dhcp", "lan").is_none());
    let after = compile_with(&profile, Some(&live), Some(&store));
    assert!(after.in_sync(), "still drifting: {:?}", after.drift);
}

#[test]
fn a_synced_device_yields_an_empty_plan() {
    let store = MapStore::with_test_secret();
    let live = synced_device(&store);
    let compiled = compile_with(&parse(PROFILE), Some(&live), Some(&store));

    assert!(compiled.in_sync());
    assert!(compiled.plan.ops.is_empty());
    assert!(compiled.plan.verification.is_empty());
    assert!(compiled.drift.is_empty());
    assert!(compiled.unresolved.is_empty());
    // 1 package + 2 sections (types) + 3 + 3 options + 1 anonymous section
    // option + 1 absent section + 1 absent option + 4 service states
    assert_eq!(compiled.declared, 1 + 2 + 3 + 3 + 1 + 1 + 1 + 4);
    assert!(compiled.plan.warnings.is_empty());
}

#[test]
fn the_delta_contains_only_what_differs() {
    let store = MapStore::with_test_secret();
    let mut live = synced_device(&store);
    live.packages.clear();
    if let Some(LiveValue::Scalar(channel)) =
        option_of(&live, "wireless", "radio0", "channel").cloned()
    {
        set_scalar(&mut live, "wireless", "radio0", "channel", "1");
        let _ = channel;
    }
    set_scalar(&mut live, "wireless", "ap", "ssid", "guest");
    set_list(
        &mut live,
        "wireless",
        "radio0",
        "maclist",
        ["aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:01"],
    );
    // undeclared state: must be left alone and never reported
    set_scalar(&mut live, "wireless", "radio0", "htmode", "HT20");
    live.uci
        .get_mut("wireless")
        .unwrap()
        .sections
        .push(LiveSection {
            name: "default_radio0".into(),
            section_type: "wifi-iface".into(),
            options: Vec::new(),
        });
    live.services.get_mut("odhcpd").unwrap().enabled = true;
    live.services.get_mut("odhcpd").unwrap().running = true;
    live.services.get_mut("dnsmasq").unwrap().running = false;

    let compiled = compile_with(&parse(PROFILE), Some(&live), Some(&store));
    assert_eq!(
        targets(&compiled.drift),
        vec![
            "package ip-bridge",
            "wireless.ap.ssid",
            "wireless.radio0.channel",
            "wireless.radio0.maclist",
            "wireless.default_radio0",
            "service odhcpd enabled",
            "service odhcpd running",
            "service dnsmasq running",
        ]
    );
    let shape: Vec<String> = compiled
        .plan
        .ops
        .iter()
        .map(|op| match op {
            PlanOp::SetUciOptions {
                section, options, ..
            } => {
                format!("set {section}.{}", options[0].0)
            }
            PlanOp::UciAddList { .. } => "add_list".to_string(),
            other => other.to_string(),
        })
        .collect();
    assert_eq!(
        shape,
        vec![
            "install package ip-bridge",
            "set ap.ssid",
            "set radio0.channel",
            "uci delete wireless.radio0.maclist",
            "add_list",
            "add_list",
            "uci delete section wireless.default_radio0",
            "uci commit wireless",
            "service odhcpd disable",
            "service odhcpd stop",
            "service dnsmasq start",
            "service dnsmasq reload",
            "shell: wifi reload",
        ]
    );
    // by name: the report's order is the profile's, not the ops'
    fn item<'a>(compiled: &'a Compiled, target: &str) -> &'a DriftItem {
        compiled
            .drift
            .iter()
            .find(|item| item.target == target)
            .unwrap_or_else(|| panic!("no drift item for {target}: {:?}", compiled.drift))
    }
    let channel = item(&compiled, "wireless.radio0.channel");
    assert_eq!(channel.detail, "live `1`; declared `11`");
    assert_eq!(channel.kind, DriftKind::Different);
    assert_eq!(
        item(&compiled, "wireless.default_radio0").kind,
        DriftKind::Unexpected
    );
    assert_pairing(&compiled.plan);

    // and it converges: apply the delta, read the device again, nothing left
    let exec = compiled.instantiate();
    assert!(carries_placeholders(&exec).is_empty());
    apply(&mut live, &exec);
    refresh_digests(&mut live, &parse(PROFILE));
    let after = compile_with(&parse(PROFILE), Some(&live), Some(&store));
    assert!(after.in_sync(), "still drifting: {:?}", after.drift);
    // the undeclared option survived untouched
    assert_eq!(
        option_of(&live, "wireless", "radio0", "htmode"),
        Some(&LiveValue::Scalar("HT20".into()))
    );
    assert_eq!(
        option_of(&live, "wireless", "radio0", "maclist"),
        Some(&LiveValue::List(vec![
            "aa:bb:cc:dd:ee:01".into(),
            "aa:bb:cc:dd:ee:02".into()
        ]))
    );
}

fn set_scalar(live: &mut LiveState, config: &str, section: &str, option: &str, text: &str) {
    let target = live
        .uci
        .entry(config.to_string())
        .or_default()
        .sections
        .iter_mut()
        .find(|s| s.name == section)
        .unwrap_or_else(|| panic!("section {config}.{section}"));
    match target.options.iter_mut().find(|(name, _)| name == option) {
        Some((_, current)) => *current = LiveValue::Scalar(text.to_string()),
        None => target
            .options
            .push((option.to_string(), LiveValue::Scalar(text.to_string()))),
    }
}

fn set_list<const N: usize>(
    live: &mut LiveState,
    config: &str,
    section: &str,
    option: &str,
    items: [&str; N],
) {
    let target = live
        .uci
        .entry(config.to_string())
        .or_default()
        .sections
        .iter_mut()
        .find(|s| s.name == section)
        .unwrap_or_else(|| panic!("section {config}.{section}"));
    let list = LiveValue::List(items.iter().map(|item| item.to_string()).collect());
    match target.options.iter_mut().find(|(name, _)| name == option) {
        Some((_, current)) => *current = list,
        None => target.options.push((option.to_string(), list)),
    }
}

#[test]
fn scalar_over_list_and_list_over_scalar_delete_first() {
    let store = MapStore::with_test_secret();
    let mut live = synced_device(&store);
    set_list(&mut live, "wireless", "radio0", "channel", ["11"]);
    set_scalar(
        &mut live,
        "wireless",
        "radio0",
        "maclist",
        "aa:bb:cc:dd:ee:01",
    );

    let compiled = compile_with(&parse(PROFILE), Some(&live), Some(&store));
    assert_eq!(
        targets(&compiled.drift),
        vec!["wireless.radio0.channel", "wireless.radio0.maclist"]
    );
    let shape: Vec<String> = compiled
        .plan
        .ops
        .iter()
        .map(|op| match op {
            PlanOp::SetUciOptions {
                section, options, ..
            } => {
                format!("set {section}.{}", options[0].0)
            }
            other => other.to_string(),
        })
        .collect();
    assert_eq!(
        shape,
        vec![
            "uci delete wireless.radio0.channel",
            "set radio0.channel",
            "uci delete wireless.radio0.maclist",
            "uci add_list wireless.radio0.maclist=aa:bb:cc:dd:ee:01",
            "uci add_list wireless.radio0.maclist=aa:bb:cc:dd:ee:02",
            "uci commit wireless",
            "service dnsmasq reload",
            "shell: wifi reload",
        ]
    );
    let exec = compiled.instantiate();
    apply(&mut live, &exec);
    refresh_digests(&mut live, &parse(PROFILE));
    assert!(compile_with(&parse(PROFILE), Some(&live), Some(&store)).in_sync());
    assert_eq!(
        option_of(&live, "wireless", "radio0", "channel"),
        Some(&LiveValue::Scalar("11".into()))
    );
}

#[test]
fn secrets_compare_by_digest_and_never_appear_anywhere() {
    let store = MapStore::with_test_secret();
    let mut live = synced_device(&store);

    // same secret on the device: nothing to do for it
    let in_sync = compile_with(&parse(PROFILE), Some(&live), Some(&store));
    assert!(!targets(&in_sync.drift).contains(&"wireless.ap.key"));

    // a different value on the device
    set_scalar(&mut live, "wireless", "ap", "key", "wrong-password");
    refresh_digests(&mut live, &parse(PROFILE));
    let compiled = compile_with(&parse(PROFILE), Some(&live), Some(&store));
    let key = compiled
        .drift
        .iter()
        .find(|item| item.target == "wireless.ap.key")
        .expect("key drifts");
    assert_eq!(key.kind, DriftKind::Different);
    assert_eq!(key.detail, "digest differs from the secret's");
    // neither the live value, nor the secret, nor any digest is printed
    let everything = format!("{compiled:?} {:?} {:?}", compiled.drift, compiled.plan);
    for forbidden in [
        "wrong-password",
        PSK,
        &sha256_hex(PSK.as_bytes()),
        &sha256_hex(b"wrong-password"),
    ] {
        assert!(
            !everything.contains(forbidden),
            "leaked {forbidden:?}:\n{everything}"
        );
    }
    // the redacted plan names the reference; only instantiate() fills it
    let placeholders = carries_placeholders(&compiled.plan);
    assert_eq!(placeholders.len(), 2, "{placeholders:?}");
    let exec = compiled.instantiate();
    assert!(carries_placeholders(&exec).is_empty());
    let set = exec
        .ops
        .iter()
        .find_map(|op| match op {
            PlanOp::SetUciOptions { options, .. } => Some(options.clone()),
            _ => None,
        })
        .expect("the key set");
    assert!(matches!(&set[0].1, UciValue::Literal(text) if text == PSK));
    let proof = &exec.verification[0];
    assert!(
        proof
            .command
            .contains(&format!("= '{}'", sha256_hex(PSK.as_bytes())))
    );
    assert!(proof.command.contains("tr -d '\\n' | sha256sum"));
    // the redacted proof names the reference instead of the digest
    let redacted = &compiled.plan.verification[0];
    assert!(
        redacted
            .command
            .contains("'secret-digest:secret://env/TEST_PSK'")
    );
    assert!(!redacted.command.contains(&sha256_hex(PSK.as_bytes())));

    apply(&mut live, &exec);
    refresh_digests(&mut live, &parse(PROFILE));
    assert!(compile_with(&parse(PROFILE), Some(&live), Some(&store)).in_sync());

    // an absent option is "missing", and gets created
    live.uci
        .get_mut("wireless")
        .unwrap()
        .sections
        .iter_mut()
        .find(|s| s.name == "ap")
        .unwrap()
        .options
        .retain(|(name, _)| name != "key");
    live.digests.insert("wireless.ap.key".into(), None);
    let compiled = compile_with(&parse(PROFILE), Some(&live), Some(&store));
    let key = compiled
        .drift
        .iter()
        .find(|item| item.target == "wireless.ap.key")
        .expect("key drifts");
    assert_eq!(key.kind, DriftKind::Missing);
}

#[test]
fn a_secret_reference_with_shell_specials_still_instantiates() {
    // `secret_check` renders the digest placeholder through `sq()`: the
    // instantiation lookup must match that escaped form, or a reference
    // containing an apostrophe never replaces and a valid plan is refused
    let uri = "secret://file/etc/conwrt/operator's.psk";
    let store = MapStore(BTreeMap::from([(uri.to_string(), PSK.to_string())]));
    let profile = parse(&PROFILE.replace("secret://env/TEST_PSK", uri));

    // the device does not have the secret option yet: the plan carries
    // the proof, and it must instantiate despite the apostrophe
    let live = base_device();
    let compiled = compile_with(&profile, Some(&live), Some(&store));
    let exec = compiled.instantiate();
    assert!(
        carries_placeholders(&exec).is_empty(),
        "{:?}",
        exec.verification
    );
    let proof = exec
        .verification
        .iter()
        .find(|check| check.command.contains("tr -d '\\n' | sha256sum"))
        .expect("the secret digest proof");
    assert!(
        proof
            .command
            .contains(&format!("= '{}'", sha256_hex(PSK.as_bytes())))
    );
    // and the loop actually converges
    let mut converged = base_device();
    converge(&mut converged, &profile, &store);
    assert!(compile_with(&profile, Some(&converged), Some(&store)).in_sync());
}

#[test]
fn prefix_sharing_secret_references_instantiate_independently() {
    // `secret://env/WIFI_PSK` is a URI prefix of `WIFI_PSK_5`: the
    // replacement must match the complete quoted placeholder, or the
    // shorter reference's digest lands inside the longer one's proof
    let store = MapStore(BTreeMap::from([
        ("secret://env/TEST_PSK".to_string(), PSK.to_string()),
        (
            "secret://env/WIFI_PSK".to_string(),
            "second-secret".to_string(),
        ),
        (
            "secret://env/WIFI_PSK_5".to_string(),
            "third-secret".to_string(),
        ),
    ]));
    let text = PROFILE.replace(
        "[uci.\"dhcp.@dnsmasq[0]\"]",
        "[uci.\"wireless.w5\"]\nsection_type = \"wifi-iface\"\n\
         key = \"secret://env/WIFI_PSK_5\"\n\n[uci.\"dhcp.@dnsmasq[0]\"]",
    );
    let profile = parse(&text);

    let live = base_device();
    let compiled = compile_with(&profile, Some(&live), Some(&store));
    let exec = compiled.instantiate();
    assert!(
        carries_placeholders(&exec).is_empty(),
        "{:?}",
        exec.verification
    );
    for (secret, key) in [
        (PSK, "wireless.ap.key"),
        ("third-secret", "wireless.w5.key"),
    ] {
        let proof = exec
            .verification
            .iter()
            .find(|check| check.command.contains(&format!("uci -q get '{key}'")))
            .unwrap_or_else(|| panic!("the proof for {key}: {:?}", exec.verification));
        let digest = sha256_hex(secret.as_bytes());
        assert!(
            proof.command.contains(&digest),
            "{digest} missing from {:?}",
            proof.command
        );
    }
    // the prefix-sharing shorter reference resolved to its own secret
    // and never corrupted the longer one's proof
    let everything = format!("{exec:?}");
    assert!(!everything.contains("secret-digest:"));
}

#[test]
fn an_unresolvable_secret_is_reported_not_guessed() {
    let live = synced_device(&MapStore::with_test_secret());
    let empty = MapStore(BTreeMap::new());
    let compiled = compile_with(&parse(PROFILE), Some(&live), Some(&empty));

    assert_eq!(compiled.unresolved.len(), 1);
    assert!(
        compiled.unresolved[0].starts_with("wireless.ap.key: secret://env/TEST_PSK ("),
        "{:?}",
        compiled.unresolved
    );
    // the option is neither compared nor changed
    assert!(!targets(&compiled.drift).contains(&"wireless.ap.key"));
    assert!(compiled.plan.ops.is_empty());
    // and the plan still refuses to be applied as-is
    assert!(carries_placeholders(&compiled.plan).is_empty());
}

#[test]
fn secret_like_live_values_are_hidden_in_the_report() {
    let text = PROFILE.replace(
        "[uci.\"dhcp.@dnsmasq[0]\"]",
        "[uci.\"wireless.gate\"]\nsection_type = \"wifi-iface\"\npassword = \"new-password\"\n\n[uci.\"dhcp.@dnsmasq[0]\"]",
    );
    let store = MapStore::with_test_secret();
    let profile = parse(&text);
    let mut live = base_device();
    converge(&mut live, &profile, &store);
    set_scalar(&mut live, "wireless", "gate", "password", "old-password");

    let compiled = compile_with(&profile, Some(&live), Some(&store));
    let item = compiled
        .drift
        .iter()
        .find(|item| item.target == "wireless.gate.password")
        .expect("password drifts");
    assert_eq!(item.detail, "live <hidden>; declared <hidden>");
    // the plan itself still carries the declared value: that is what it
    // is for
    assert!(compiled.plan.ops.iter().any(|op| {
        op.to_string()
            .contains("wireless.gate.password=new-password")
    }));
}

#[test]
fn gates_refuse_the_device_before_anything_is_compared() {
    let store = MapStore::with_test_secret();
    let live = synced_device(&store);
    let profile = parse(PROFILE);

    let error = compile(
        &profile,
        Some(&live),
        &DeviceState::SshOnly,
        &model("25.12.7", &[]),
        None,
    )
    .expect_err("unconfirmed device");
    assert_eq!(
        error,
        CompileError::Unsupported(Unsupported::UnconfirmedDeviceState(DeviceState::SshOnly))
    );

    let wants_wifi = parse(&PROFILE.replace("packages = [", "requires = [\"wifi\"]\npackages = ["));
    let error = compile(
        &wants_wifi,
        Some(&live),
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        None,
    )
    .expect_err("no wifi capability");
    assert_eq!(
        error,
        CompileError::Unsupported(Unsupported::MissingCapability {
            model: "test-model".into(),
            capability: "wifi".into()
        })
    );
    compile(
        &wants_wifi,
        Some(&live),
        &DeviceState::OpenWrt,
        &model("25.12.7", &["wifi"]),
        None,
    )
    .expect("the capability is there");

    // the floor is judged against the release the DEVICE reports; the
    // model's claim is only what an offline render falls back to
    let floor = parse(&PROFILE.replace("packages = [", "min_openwrt = \"25.12\"\npackages = ["));
    let mut device = live.clone();
    device.release = Some("24.10.2".into());
    let error = compile(
        &floor,
        Some(&device),
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        None,
    )
    .expect_err("the device is too old, whatever the model claims");
    assert_eq!(
        error,
        CompileError::Unsupported(Unsupported::OpenWrtTooOld {
            have: "24.10.2".into(),
            need: "25.12".into()
        })
    );
    // (at or above the repo minimum too: 25.12.0 and 25.12.6 are refused by it)
    for fine in ["25.12.7", "25.12.10", "26"] {
        device.release = Some(fine.into());
        compile(
            &floor,
            Some(&device),
            &DeviceState::OpenWrt,
            &model("24.10.2", &[]),
            None,
        )
        .expect("a device newer than its model's claim passes");
    }
    device.release = Some("SNAPSHOT".into());
    let error = compile(
        &floor,
        Some(&device),
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        None,
    )
    .expect_err("a snapshot has no version order");
    assert!(
        matches!(error, CompileError::Conflict(ref why) if why.contains("SNAPSHOT")),
        "{error}"
    );
    device.release = None;
    let error = compile(
        &floor,
        Some(&device),
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        None,
    )
    .expect_err("a device that reports no release cannot prove the floor");
    assert!(
        matches!(error, CompileError::LiveState(ref why) if why.contains("did not report")),
        "{error}"
    );
    compile(
        &floor,
        None,
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        None,
    )
    .expect("offline: the model's claim is new enough");
    let error = compile(
        &floor,
        None,
        &DeviceState::OpenWrt,
        &model("24.10.2", &[]),
        None,
    )
    .expect_err("offline: the model's claim is too old");
    assert_eq!(
        error,
        CompileError::Unsupported(Unsupported::OpenWrtTooOld {
            have: "24.10.2".into(),
            need: "25.12".into()
        })
    );

    // an incomplete read is refused in the same place
    let broken = LiveState::parse("@conwrt begin\n@packages\nbusybox\n");
    let error = compile(
        &profile,
        Some(&broken),
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        None,
    )
    .expect_err("truncated collector output");
    assert_eq!(
        error,
        CompileError::LiveState(
            "the device state could not be read completely: collector output truncated (end marker missing)"
                .into()
        )
    );
}

#[test]
fn contradictions_with_the_device_are_refused_not_planned_around() {
    let store = MapStore::with_test_secret();
    let profile = parse(PROFILE);
    let mut live = synced_device(&store);

    // a section without section_type that the device does not have
    live.uci.get_mut("dhcp").unwrap().sections.clear();
    let error = compile(
        &profile,
        Some(&live),
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        None,
    )
    .expect_err("anonymous section gone");
    assert_eq!(
        error,
        CompileError::Conflict(
            "dhcp.@dnsmasq[0] does not exist on the device and declares no section_type to \
             create it — add section_type, or name a section the device has"
                .into()
        )
    );
    live.uci.insert(
        "dhcp".into(),
        base_device().uci.remove("dhcp").expect("the base has dhcp"),
    );

    // a section of another type under the declared name
    live.uci
        .get_mut("wireless")
        .unwrap()
        .sections
        .iter_mut()
        .find(|s| s.name == "ap")
        .unwrap()
        .section_type = "wifi-device".into();
    let error = compile(
        &profile,
        Some(&live),
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        None,
    )
    .expect_err("type clash");
    assert_eq!(
        error,
        CompileError::Conflict(
            "wireless.ap exists on the device as `wifi-device` but the profile declares it \
             `wifi-iface` — remove it first (uci_absent) or use another section name"
                .into()
        )
    );
    live.uci
        .get_mut("wireless")
        .unwrap()
        .sections
        .iter_mut()
        .find(|s| s.name == "ap")
        .unwrap()
        .section_type = "wifi-iface".into();

    // a declared service without an init script
    live.init_scripts.remove("odhcpd");
    let error = compile(
        &profile,
        Some(&live),
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        None,
    )
    .expect_err("no init script");
    assert_eq!(
        error,
        CompileError::Conflict(
            "service odhcpd is declared but the device has no /etc/init.d/odhcpd".into()
        )
    );
    live.init_scripts.insert("odhcpd".into());

    // a reload hook without an init script
    live.init_scripts.remove("dnsmasq");
    let hook_only = parse(
        r#"
schema_version = "profile.v1"
id = "hook-only"
description = "a reload hook on a service the profile does not declare"

[uci."dhcp.@dnsmasq[0]"]
domainneeded = false

[hooks]
services = ["dnsmasq"]
"#,
    );
    let error = compile(
        &hook_only,
        Some(&live),
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        None,
    )
    .expect_err("no init script for the hook");
    assert_eq!(
        error,
        CompileError::Conflict(
            "hooks name service dnsmasq but the device has no /etc/init.d/dnsmasq".into()
        )
    );
}

#[test]
fn a_service_its_own_package_installs_bootstraps_instead_of_refusing() {
    // packages compile before services, so a same-named package+service
    // pair must plan against a device that has neither yet: the install
    // runs first, and the service op fails under `set -e` if the script
    // is still missing afterwards
    let profile = parse(
        r#"
schema_version = "profile.v1"
id = "bootstrap"
description = "a service its own package installs"

packages = ["mwan3"]

[[services]]
name = "mwan3"
enabled = true
running = true
"#,
    );
    let live = base_device();
    assert!(!live.init_scripts.contains("mwan3"));

    let compiled = compile_with(&profile, Some(&live), None);
    let install = compiled
        .plan
        .ops
        .iter()
        .position(|op| matches!(op, PlanOp::EnsurePackage { name } if name == "mwan3"))
        .expect("the package install");
    let enable = compiled
        .plan
        .ops
        .iter()
        .position(|op| matches!(op, PlanOp::Service { name, .. } if name == "mwan3"))
        .expect("the service op");
    assert!(install < enable, "install must precede the service ops");
    // the pre-install state is unknown, not converged
    let item = compiled
        .drift
        .iter()
        .find(|item| item.target == "service mwan3 enabled")
        .expect("the service drifts");
    assert_eq!(item.kind, DriftKind::Unverified);
    assert_eq!(item.detail, "enabled state unknown");
    // and the proof still demands the service on after installation
    assert!(
        compiled
            .plan
            .verification
            .iter()
            .any(|check| check.command.contains("/etc/init.d/mwan3"))
    );

    // the same shape without the package stays a refusal
    let bare = parse(
        r#"
schema_version = "profile.v1"
id = "bare"
description = "a service nothing installs"

[[services]]
name = "mwan3"
enabled = true
"#,
    );
    let error = compile(
        &bare,
        Some(&live),
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        None,
    )
    .expect_err("nothing installs it");
    assert_eq!(
        error,
        CompileError::Conflict(
            "service mwan3 is declared but the device has no /etc/init.d/mwan3".into()
        )
    );

    // a reload hook supplied by a planned package is bootstrap-able too
    let hook = parse(
        r#"
schema_version = "profile.v1"
id = "hook"
description = "a hook its own package installs"

packages = ["mwan3"]

[uci."mwan3.rule"]
section_type = "rule"

[hooks]
services = ["mwan3"]
"#,
    );
    let compiled = compile_with(&hook, Some(&live), None);
    assert!(compiled.plan.ops.iter().any(
        |op| matches!(op, PlanOp::Service { name, action: ServiceAction::Reload } if name == "mwan3")
    ));
}

#[test]
fn a_created_section_is_proved_option_by_option() {
    let store = MapStore::with_test_secret();
    let mut live = synced_device(&store);
    let exported = live.uci.get_mut("wireless").unwrap();
    exported.sections.retain(|s| s.name != "ap");
    live.digests.insert("wireless.ap.key".into(), None);

    let compiled = compile_with(&parse(PROFILE), Some(&live), Some(&store));
    let item = &compiled.drift[0];
    assert_eq!(item.target, "wireless.ap");
    assert_eq!(item.kind, DriftKind::Missing);
    assert_eq!(
        item.detail,
        "section absent; create as `wifi-iface` with 3 option(s)"
    );
    // one op (plus the placeholder digest); type + one proof per option
    let creates = compiled
        .plan
        .ops
        .iter()
        .filter(|op| matches!(op, PlanOp::SetUciSection { .. }))
        .count();
    assert_eq!(creates, 1);
    let descriptions: Vec<&str> = compiled
        .plan
        .verification
        .iter()
        .map(|check| check.description.as_str())
        .collect();
    assert_eq!(
        descriptions,
        vec![
            "wireless.ap is set",
            "wireless.ap.key carries secret secret://env/TEST_PSK",
            "wireless.ap.network is set",
            "wireless.ap.ssid is set",
        ]
    );
    assert_pairing(&compiled.plan);
}

#[test]
fn convergence_from_every_starting_point() {
    let store = MapStore::with_test_secret();
    let profile = parse(PROFILE);

    // a device with the base and nothing of the profile
    let bare = base_device();
    // a device with junk state next to the base
    let mut partial = base_device();
    partial.packages.insert("busybox".into());
    partial.services.get_mut("dnsmasq").unwrap().enabled = false;
    partial.services.get_mut("odhcpd").unwrap().running = false;
    // a wrong device: every value wrong, lists as scalars, junk sections
    let mut wrong = synced_device(&store);
    set_scalar(&mut wrong, "wireless", "radio0", "channel", "36");
    set_scalar(&mut wrong, "wireless", "radio0", "maclist", "junk");
    set_list(&mut wrong, "wireless", "ap", "ssid", ["a", "b"]);
    set_scalar(&mut wrong, "wireless", "ap", "key", "nope");
    set_list(
        &mut wrong,
        "dhcp",
        "@dnsmasq[0]",
        "domainneeded",
        ["0", "0"],
    );
    set_scalar(&mut wrong, "wireless", "radio0", "legacy_rates", "1");
    wrong
        .uci
        .get_mut("wireless")
        .unwrap()
        .sections
        .push(LiveSection {
            name: "default_radio0".into(),
            section_type: "wifi-iface".into(),
            options: Vec::new(),
        });
    wrong.services.get_mut("odhcpd").unwrap().enabled = true;
    wrong.services.get_mut("dnsmasq").unwrap().running = false;
    wrong.services.remove("dnsmasq");
    // anonymous sections before the target: the index must still land
    // an extra anonymous section ahead of the target: the index must
    // still land on position 0, whatever sits there
    let mut shifted = synced_device(&store);
    shifted.uci.get_mut("dhcp").unwrap().sections.insert(
        0,
        LiveSection {
            name: "@dnsmasq[0]".into(),
            section_type: "dnsmasq".into(),
            options: vec![("domainneeded".into(), LiveValue::Scalar("0".into()))],
        },
    );
    for (name, mut start) in [
        ("bare", bare),
        ("partial", partial),
        ("wrong", wrong),
        ("shifted", shifted),
    ] {
        refresh_digests(&mut start, &profile);
        let mut rounds = 0;
        let mut live = start;
        loop {
            let compiled = compile_with(&profile, Some(&live), Some(&store));
            assert_pairing(&compiled.plan);
            assert!(
                compiled.unresolved.is_empty(),
                "{name}: {:?}",
                compiled.unresolved
            );
            if compiled.in_sync() {
                break;
            }
            let exec = compiled.instantiate();
            assert!(carries_placeholders(&exec).is_empty(), "{name}");
            apply(&mut live, &exec);
            refresh_digests(&mut live, &profile);
            rounds += 1;
            assert!(
                rounds <= 2,
                "{name}: not converging; still drifting: {:?}",
                compiled.drift
            );
        }
        assert_eq!(rounds, 1, "{name}: one delta must be enough");
        assert!(live.packages.contains("ip-bridge"), "{name}");
        assert!(
            !live.section("wireless", "default_radio0").is_some(),
            "{name}"
        );
        assert_eq!(
            option_of(&live, "dhcp", "@dnsmasq[0]", "domainneeded"),
            Some(&LiveValue::Scalar("1".into())),
            "{name}: the positional reference must land on the right section"
        );
        let dnsmasq = live.services["dnsmasq"];
        assert!(dnsmasq.enabled && dnsmasq.running, "{name}");
        let odhcpd = live.services["odhcpd"];
        assert!(!odhcpd.enabled && !odhcpd.running, "{name}");
    }
}

#[test]
fn staged_changes_and_channel_hooks_are_called_out() {
    let store = MapStore::with_test_secret();
    let mut live = synced_device(&store);
    live.staged_changes
        .push("wireless.radio0.channel='1'".into());
    live.staged_changes
        .push("system.system.hostname='other'".into());
    set_scalar(&mut live, "wireless", "radio0", "channel", "1");

    let compiled = compile_with(&parse(PROFILE), Some(&live), Some(&store));
    assert_eq!(
        compiled.plan.warnings,
        vec![String::from(
            "2 staged uci change(s) are pending on the device; the live view is the merged one, \
             and committing their config would keep them for good — commit or revert them first"
        )]
    );
    // `uci commit <config>` writes the WHOLE staging delta of a config:
    // the pending change in wireless would be kept by this plan's commit,
    // the one in system (which the plan does not touch) would not.
    // Only the option PATH is reported — the staged value is device data
    // (a credential can be staged out-of-band) and must not reach logs.
    assert_eq!(
        staged_the_apply_would_commit(&live, &compiled.plan),
        vec!["wireless.radio0.channel"]
    );
    assert!(staged_the_apply_would_commit(&synced_device(&store), &compiled.plan).is_empty());

    // a reload of `network` is the channel-severing class too: the
    // deadman arms for it (netifd reload applies interface changes)
    let text = PROFILE.replace("services = [\"dnsmasq\"]", "services = [\"network\"]");
    let networked = parse(&text);
    let mut live = synced_device(&store);
    live.init_scripts.insert("network".into());
    set_scalar(&mut live, "wireless", "radio0", "channel", "1");
    let compiled = compile_with(&networked, Some(&live), Some(&store));
    assert!(compiled.plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::Service { name, action: ServiceAction::Reload } if name == "network"
    )));
    assert!(compiled.plan.restarts_network());
    // and it is an arm in fact: a reload hook is planned only when a
    // config was touched, and every touched config is committed — so a
    // compiled plan never restarts networking with nothing to restore
    assert!(compiled.plan.arms_deadman());
    assert!(compiled.plan.rollback_limits().deadman_armed);
    assert_eq!(
        compiled.plan.warnings,
        vec![String::from(
            "reloading `network` can move or sever the management channel; the plan arms the \
             network deadman for it — cancel the timer once the new state is verified"
        )]
    );
}

#[test]
fn the_collector_script_only_reads() {
    let script = render_collect_script(&parse(PROFILE));
    for line in script.lines() {
        let command = line.trim_start();
        for verb in [
            "uci set ",
            "uci commit",
            "uci delete",
            "uci add_list",
            "uci revert",
            "apk add",
            "apk del",
            "opkg install",
            "opkg remove",
            "reboot",
            "wifi",
            " >/etc/",
            "rm ",
            "mv ",
            "sysupgrade",
        ] {
            assert!(
                !command.contains(verb),
                "the collector must not contain {verb:?}: {line:?}"
            );
        }
    }
    // and it asks for exactly what the profile needs
    for needle in [
        "echo '@conwrt begin'",
        "r=$( . /etc/openwrt_release 2>/dev/null && echo \"${DISTRIB_RELEASE:-}\" )",
        "echo \"@release $r\"",
        "apk info 2>/dev/null",
        "[ -e \"/etc/init.d/dnsmasq\" ]",
        "[ -e \"/etc/init.d/odhcpd\" ]",
        "if \"/etc/init.d/odhcpd\" enabled",
        "if \"/etc/init.d/odhcpd\" running",
        "uci -q export 'wireless'",
        "uci -q export 'dhcp'",
        // a failed export distinguishes unreadable from absent
        "[ -e '/etc/config/wireless' ]",
        "echo '@config-error wireless'",
        "echo '@config-missing wireless'",
        "v=$(uci -q get 'wireless.ap.key')",
        "| sha256sum | cut -d' ' -f1",
        "echo '@changes'",
        "uci -q changes 2>/dev/null",
        // the interface read (#1278): netlink queries only
        "echo '@if'",
        "command -v iw",
        "iw dev \"$i\" info 2>/dev/null",
        "echo '@conwrt end'",
    ] {
        assert!(script.contains(needle), "missing {needle:?} in:\n{script}");
    }
    // every secret key has a digest line, and only those
    let digest_lines = script
        .lines()
        .filter(|line| line.starts_with("v=$(uci -q get "))
        .count();
    assert_eq!(digest_lines, 1);
}

#[test]
fn the_collector_release_line_works_under_a_real_shell() {
    // 2026-12-19: the first form sourced the file in a plain subshell and
    // left the parent's variable empty — every live unit reported no
    // release. A scripted collector output cannot see that; a shell can.
    let script = render_collect_script(&parse(PROFILE));
    let line = script
        .lines()
        .find(|line| line.starts_with("r=$( . /etc/openwrt_release"))
        .expect("the release line");
    let echo = script
        .lines()
        .find(|line| line.trim_start().starts_with("echo \"@release"))
        .expect("the release marker line");
    let release = tempfile::NamedTempFile::new().expect("temp file");
    std::fs::write(
        release.path(),
        "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='25.12.6'\n",
    )
    .expect("write the release file");
    let run = |path: &str| {
        let text = format!("{}\n{}", line.replace("/etc/openwrt_release", path), echo);
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(&text)
            .output()
            .expect("the host has a POSIX sh");
        assert!(output.status.success(), "{:?}", output.stderr);
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    assert_eq!(run(release.path().to_str().unwrap()), "@release 25.12.6\n");
    // absent file (stock firmware): the marker is still printed, empty
    assert_eq!(run("/nonexistent/openwrt_release"), "@release \n");
}

/// A stand-in for `iw` that prints what the real one prints, in the shapes
/// it prints them (addresses synthetic, locally administered), and records
/// anything else it is asked for in `$IW_ASKED`.
const IW_STUB: &str = r#"#!/bin/sh
case "$*" in
  dev) printf 'phy#0\n\tUnnamed/non-netdev interface\n\t\twdev 0x1\n\t\taddr 02:00:00:00:00:01\n\t\ttype P2P-device\n\tInterface phy0-ap0\n\t\tifindex 5\n\t\taddr 02:00:00:00:00:02\n\t\ttype AP\n\tInterface phy0-sta0\n\t\tifindex 6\n\t\taddr 02:00:00:00:00:03\n\t\ttype managed\n\tInterface phy1-ap0.sta0\n\t\tifindex 7\n\t\taddr 02:00:00:00:00:04\n\t\ttype AP\n\tInterface phy2-ap0\n\t\tifindex 8\n\t\taddr 02:00:00:00:00:06\n\t\ttype AP\n' ;;
  "dev phy0-ap0 info") printf 'Interface phy0-ap0\n\tifindex 5\n\twdev 0x2\n\taddr 02:00:00:00:00:02\n\tssid home\n\ttype AP\n\tchannel 11 (2437 MHz), width: 20 MHz, center1: 2437 MHz\n\ttxpower 20.00 dBm\n' ;;
  "dev phy1-ap0.sta0 info") printf 'Interface phy1-ap0.sta0\n\tifindex 7\n\twdev 0x3\n\taddr 02:00:00:00:00:04\n\tssid home\n\ttype AP\n\t4addr: on\n' ;;
  "dev phy2-ap0 info") printf 'Interface phy2-ap0\n\tifindex 8\n\twdev 0x4\n\taddr 02:00:00:00:00:06\n\tssid home\n\ttype AP\n\tMLD with links:\n\t\t - link\n\t\t ID  0\n\t\t link addr 02:00:00:00:00:06\n\t\t - link\n\t\t ID  1\n\t\t link addr 02:00:00:00:00:07\n' ;;
  "dev phy0-sta0 info") echo "command failed: No such device (-19)" >&2; exit 255 ;;
  *) : > "$IW_ASKED"; exit 1 ;;
esac
"#;

#[test]
fn the_collector_interface_block_works_under_a_real_shell() {
    // 2026-12-23 (#1278): `profile check` reads the device's own BSSIDs
    // from this block, and the block is awk over `iw`. Checked here with a
    // stub `iw` under the host's sh and awk — a scripted collector output
    // cannot see a broken pipeline, a shell can. The stub records anything
    // else it is asked for: the block must ask for `dev` and `dev <if>
    // info` and nothing else — a scan is the operator's to run.
    let script = render_collect_script(&parse(PROFILE));
    let block: String = script
        .lines()
        .skip_while(|line| *line != "echo '@if'")
        .take_while(|line| *line != "echo '@conwrt end'")
        .collect::<Vec<_>>()
        .join("\n");
    assert!(block.contains("command -v iw"), "{block}");

    let stub = tempfile::tempdir().expect("temp dir");
    let bin = stub.path().join("bin");
    std::fs::create_dir(&bin).expect("bin dir");
    let iw = bin.join("iw");
    std::fs::write(&iw, IW_STUB).expect("write the iw stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&iw, std::fs::Permissions::from_mode(0o755))
            .expect("make the stub executable");
    }
    let asked = stub.path().join("asked");
    // by absolute path: a child PATH is also where `sh` itself is looked up
    let host = |tool: &str| {
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {tool}"))
            .output()
            .expect("the host has a POSIX sh");
        assert!(output.status.success(), "the host has {tool}");
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    };
    let (sh, awk) = (host("sh"), host("awk"));
    let run = |path: String| {
        let output = std::process::Command::new(&sh)
            .arg("-c")
            .arg(&block)
            .env("PATH", path)
            .env("IW_ASKED", &asked)
            .output()
            .expect("the host has a POSIX sh");
        assert!(output.status.success(), "{:?}", output.stderr);
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let host_path = std::env::var("PATH").expect("PATH");

    let output = run(format!("{}:{host_path}", bin.display()));
    assert_eq!(
        output,
        "@if\n\
         @if-name phy0-ap0\n\
         @if-type AP\n\
         @if-addr 02:00:00:00:00:02\n\
         @if-ssid home\n\
         @if-4addr off\n\
         @if-failed phy0-sta0\n\
         @if-name phy1-ap0.sta0\n\
         @if-type AP\n\
         @if-addr 02:00:00:00:00:04\n\
         @if-ssid home\n\
         @if-4addr on\n\
         @if-name phy2-ap0\n\
         @if-links phy2-ap0\n\
         @if-end read\n"
    );
    assert!(!asked.exists(), "the block asked `iw` for more than it may");
    // and the parser reads what the shell wrote
    let live = LiveState::parse(&format!("@conwrt begin\n{output}@conwrt end\n"));
    assert!(live.parse_errors.is_empty(), "{:?}", live.parse_errors);
    // the one failed interface makes the read incomplete — said, with the
    // command that failed, and nothing lands in parse_errors
    assert_eq!(
        live.interfaces_read,
        conwrt_profiles::InterfaceRead::Unreadable("iw dev phy0-sta0 info failed".into())
    );
    let names: Vec<&str> = live
        .interfaces
        .iter()
        .map(|iface| iface.ifname.as_str())
        .collect();
    assert_eq!(names, vec!["phy0-ap0", "phy1-ap0.sta0", "phy2-ap0"]);
    assert_eq!(live.interfaces[0].addr, "02:00:00:00:00:02");

    // a device without `iw` says so: PATH holds awk and nothing else
    // (this host may well have a real `iw` — it must not be found)
    let only_awk = stub.path().join("only-awk");
    std::fs::create_dir(&only_awk).expect("only-awk dir");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&awk, only_awk.join("awk")).expect("link awk");
    assert_eq!(run(only_awk.display().to_string()), "@if\n@if-end no-iw\n");
}

#[test]
fn the_collector_distinguishes_unreadable_configs_from_missing_ones() {
    // a failed `uci export` is only "missing" when the file is absent —
    // a config that exists but cannot be exported is an error state.
    // Verified under a real shell with a stub `uci` that always fails.
    let script = render_collect_script(&parse(PROFILE));
    let line = script
        .lines()
        .find(|line| line.trim_start().starts_with("uci -q export 'wireless'"))
        .expect("the wireless export line");
    assert!(line.contains("@config-error wireless"), "{line}");

    let stub = tempfile::tempdir().expect("temp dir");
    let uci = stub.path().join("uci");
    std::fs::write(&uci, "#!/bin/sh\nexit 1\n").expect("write the uci stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&uci, std::fs::Permissions::from_mode(0o755))
            .expect("make the stub executable");
    }

    let run = |path: &str| {
        let text = line
            .trim_start()
            .replace(
                "uci -q export",
                format!("{}/uci -q export", stub.path().display()).as_str(),
            )
            .replace("/etc/config/wireless", path);
        let output = std::process::Command::new("sh")
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    stub.path().display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .arg("-c")
            .arg(&text)
            .output()
            .expect("the host has a POSIX sh");
        assert!(output.status.success(), "{:?}", output.stderr);
        String::from_utf8_lossy(&output.stdout).into_owned()
    };

    // the file exists but the export fails: unreadable, not missing
    let existing = tempfile::NamedTempFile::new().expect("temp file");
    assert_eq!(
        run(existing.path().to_str().unwrap()),
        "@config-error wireless\n"
    );
    // the file is absent too: a known-empty config
    assert_eq!(
        run("/nonexistent/config/wireless"),
        "@config-missing wireless\n"
    );
}

#[test]
fn the_parsed_collector_output_feeds_the_compiler() {
    // a real collector transcript, shaped like what OpenWrt prints
    let transcript = "\
@conwrt begin
@packages
apk-mbedtls
base-files
ip-bridge
@init
dnsmasq 1
odhcpd 1
@services
odhcpd 1 1
dnsmasq 1 1
@uci
@config wireless
package wireless

config wifi-device 'radio0'
	option channel '11'
	option disabled '0'
	list maclist 'aa:bb:cc:dd:ee:02'
	list maclist 'aa:bb:cc:dd:ee:01'

config wifi-iface 'default_radio0'
	option device 'radio0'

config wifi-iface 'ap'
	option ssid 'home'
	option key 'not-the-secret'
	option network 'lan'

config wifi-iface 'ghost'
	option ssid 'other'

@config dhcp
package dhcp

config dnsmasq
	option domainneeded '1'

config dhcp 'wan'
	option dhcpv6 'server'

@digests
wireless.ap.key 0000000000000000000000000000000000000000000000000000000000000000
@changes
@conwrt end
";
    let store = MapStore::with_test_secret();
    let live = LiveState::parse(transcript);
    assert!(live.parse_errors.is_empty(), "{:?}", live.parse_errors);
    let compiled = compile_with(&parse(PROFILE), Some(&live), Some(&store));
    assert_eq!(
        targets(&compiled.drift),
        vec![
            "wireless.ap.key",
            "wireless.radio0.maclist",
            "wireless.default_radio0",
            "service odhcpd enabled",
            "service odhcpd running",
        ]
    );
    // `ghost` is undeclared: never reported, never touched
    assert!(!format!("{:?}", compiled.plan).contains("other"));
    assert!(
        compiled
            .plan
            .ops
            .iter()
            .all(|op| !op.to_string().contains("ghost"))
    );
}

#[test]
fn a_live_state_without_a_secret_store_reports_every_secret_unresolved() {
    let profile = parse(PROFILE);
    let store = MapStore::with_test_secret();
    // both secret paths: the section exists, and the section is created
    let existing = synced_device(&store);
    let created = base_device();
    for (name, live) in [("existing", &existing), ("created", &created)] {
        let compiled = compile_with(&profile, Some(live), None);
        assert_eq!(
            compiled.unresolved,
            vec![format!(
                "wireless.ap.key: {SECRET_SCHEME}env/TEST_PSK (no secret store was given)"
            )],
            "{name}"
        );
        // an existing section reports the option; a created one is one
        // drift item, the section
        let reported = compiled
            .drift
            .iter()
            .find(|item| {
                item.target
                    == if name == "existing" {
                        "wireless.ap.key"
                    } else {
                        "wireless.ap"
                    }
            })
            .unwrap_or_else(|| panic!("{name}: {:?}", compiled.drift));
        assert_eq!(
            reported.kind,
            if name == "existing" {
                DriftKind::Unverified
            } else {
                DriftKind::Missing
            },
            "{name}"
        );
        assert_eq!(
            reported.detail,
            if name == "existing" {
                "not compared (no secret store)"
            } else {
                "section absent; create as `wifi-iface` with 3 option(s)"
            },
            "{name}"
        );
        // and what it planned may not be applied
        let exec = compiled.instantiate();
        assert_eq!(
            carries_placeholders(&exec),
            vec![
                format!("{SECRET_SCHEME}env/TEST_PSK"),
                format!("{DIGEST_PLACEHOLDER}{SECRET_SCHEME}env/TEST_PSK' && echo ok")
            ],
            "{name}"
        );
    }
}

#[test]
fn carries_placeholders_flags_exactly_the_uninstantiated_parts() {
    fn options(pairs: &[(&str, &str)]) -> Vec<(String, UciValue)> {
        pairs
            .iter()
            .map(|(name, value)| (name.to_string(), UciValue::Literal(value.to_string())))
            .collect()
    }
    let reference = format!("{SECRET_SCHEME}env/X");
    let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let plan = Plan {
        profile_id: "profile.v1:table".into(),
        model_id: "test-model".into(),
        ops: vec![],
        verification: vec![],
        warnings: vec![],
    };
    // MUST stay silent: an empty plan (the rows below prove this is not
    // an empty control)
    assert_eq!(carries_placeholders(&plan), Vec::<String>::new());

    let mut must_flag: Vec<(&str, Plan)> = Vec::new();
    let mut base = plan.clone();
    base.ops.push(PlanOp::SetUciSection {
        config: "wireless".into(),
        section: "ap".into(),
        section_type: "wifi-iface".into(),
        options: options(&[("ssid", "home"), ("key", &reference)]),
    });
    must_flag.push(("a reference in a created section", base));
    let mut base = plan.clone();
    base.ops.push(PlanOp::SetUciOptions {
        config: "wireless".into(),
        section: "ap".into(),
        options: options(&[("key", &reference)]),
    });
    must_flag.push(("a reference in a set-options op", base));
    let mut base = plan.clone();
    base.verification
        .push(conwrt_core::plan::VerificationCheck {
            description: "wireless.ap.key carries secret".into(),
            // the exact shape the compiler emits: the placeholder in quotes
            command: format!("test \"$(true)\" = '{DIGEST_PLACEHOLDER}{reference}' && echo ok"),
            expect_contains: "ok".into(),
        });
    must_flag.push(("a digest placeholder in a proof, quoted", base));
    let mut base = plan.clone();
    base.verification
        .push(conwrt_core::plan::VerificationCheck {
            description: "wireless.ap.key carries secret".into(),
            command: format!("test x = {DIGEST_PLACEHOLDER}{reference} && echo ok"),
            expect_contains: "ok".into(),
        });
    must_flag.push(("a digest placeholder in a proof, bare", base));
    for (row, plan) in &must_flag {
        assert!(
            !carries_placeholders(plan).is_empty(),
            "MUST flag, flagged nothing: {row}"
        );
    }

    let mut must_stay_silent: Vec<(&str, Plan)> = Vec::new();
    let mut base = plan.clone();
    base.ops.push(PlanOp::SetUciSection {
        config: "wireless".into(),
        section: "ap".into(),
        section_type: "wifi-iface".into(),
        options: options(&[
            ("ssid", "home"),
            // look-alikes: not a reference, not a placeholder
            ("key", "my-secret-value"),
            ("note", "secret:"),
            ("other", "see secret:// later"),
            ("digest", DIGEST_PLACEHOLDER),
        ]),
    });
    must_stay_silent.push(("secret-ish literals", base));
    let mut base = plan.clone();
    base.verification
        .push(conwrt_core::plan::VerificationCheck {
            description: "wireless.ap.key carries secret secret://env/X".into(),
            command: format!("test \"$(true)\" = '{digest}' && echo ok"),
            expect_contains: "ok".into(),
        });
    must_stay_silent.push(("an instantiated proof", base));
    for (row, plan) in &must_stay_silent {
        assert_eq!(
            carries_placeholders(plan),
            Vec::<String>::new(),
            "MUST stay silent, flagged: {row}"
        );
    }
}

#[test]
fn the_host_store_is_wired_for_cli_use() {
    let store = HostSecretStore;
    let missing = SecretRef::Env("CONWRT_PROFILE_TEST_UNSET_9c1f".into());
    assert_eq!(
        store.resolve(&missing),
        Err(SecretError::NotFound(
            "secret://env/CONWRT_PROFILE_TEST_UNSET_9c1f".into()
        ))
    );
}

#[test]
fn a_section_that_only_asserts_it_exists_plans_nothing() {
    // found by the CLI's own tests (2026-12-19): an empty table touched
    // its config offline, and the render planned a commit with no proof
    let profile = parse(
        r#"
schema_version = "profile.v1"
id = "exists"
description = "d"

[uci."wireless.radio1"]
"#,
    );
    let offline = compile(
        &profile,
        None,
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        None,
    )
    .expect("renders");
    assert!(offline.plan.ops.is_empty());
    assert!(offline.plan.verification.is_empty());
    assert_eq!(offline.declared, 0);
    assert_eq!(
        offline.drift,
        vec![DriftItem {
            target: "wireless.radio1".into(),
            kind: DriftKind::Unverified,
            detail: "0 declared option(s), not compared".into(),
            // a section is not an option: there is no declared value and no
            // live one to carry (#1405) — null in the object, not a guess
            declared: None,
            live: None,
        }]
    );

    // present on the device: nothing to do, nothing declared
    let present = LiveState::parse(
        "@conwrt begin\n@uci\n@config wireless\npackage wireless\n\nconfig wifi-device 'radio1'\n\x20option type 'mac80211'\n@conwrt end\n",
    );
    let live = compile(
        &profile,
        Some(&present),
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        None,
    )
    .expect("compiles");
    assert!(live.in_sync(), "{:?}", live.drift);
    assert!(live.drift.is_empty(), "{:?}", live.drift);
    assert_eq!(live.declared, 0);

    // absent on the device: the assertion fails, loudly
    let absent =
        LiveState::parse("@conwrt begin\n@uci\n@config wireless\npackage wireless\n@conwrt end\n");
    let error = compile(
        &profile,
        Some(&absent),
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        None,
    )
    .expect_err("the section is not there");
    assert!(
        matches!(error, CompileError::Conflict(ref why) if why.contains("wireless.radio1 does not exist")),
        "{error}"
    );
}

#[test]
fn the_shipped_example_is_a_valid_profile() {
    // docs/PROFILE-V1.md points at it; it must never drift from the parser
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/profile.v1/dumb-ap.toml");
    let text = std::fs::read_to_string(&path).expect("examples/profile.v1/dumb-ap.toml");
    let profile = parse(&text);
    assert_eq!(profile.id, "dumb-ap");
    assert_eq!(profile.model.as_deref(), Some("dlink-covr-x1860-a1"));
    assert_eq!(profile.state.uci.len(), 2);
    assert_eq!(
        profile.state.uci_absent.sections,
        ["wireless.default_radio0"]
    );
    assert!(profile.state.hooks.wifi);
    // and it renders: an offline plan with a proof for every operation
    let offline = compile(
        &profile,
        None,
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        None,
    )
    .expect("the example renders");
    assert_eq!(
        offline.plan.ops.is_empty(),
        offline.plan.verification.is_empty()
    );
    assert!(offline.plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::Shell { command } if command == "wifi reload"
    )));
}

#[test]
fn the_shipped_wds_examples_are_valid_profiles() {
    // docs/REPEATER-BACKHAUL.md points at both; they must never drift
    // from the parser or the compiler. Field-proven shape: 2026-12-20,
    // EX5700 pair, OpenWrt 25.12.6 (gangap + gangap-ext).
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/profile.v1");

    let repeater_text =
        std::fs::read_to_string(root.join("wds-repeater.toml")).expect("wds-repeater.toml");
    let repeater = parse(&repeater_text);
    assert_eq!(repeater.id, "wds-repeater");
    assert_eq!(repeater.model.as_deref(), Some("zyxel-ex5700-telenor"));
    assert_eq!(repeater.state.uci.len(), 13);
    assert_eq!(
        repeater.state.uci_absent.sections,
        [
            "wireless.default_radio0",
            "wireless.default_radio1",
            "wireless.default_radio2"
        ]
    );
    assert_eq!(
        repeater.state.uci_absent.options,
        [
            "network.lan.ipaddr",
            "network.lan.ip6assign",
            "wireless.radio0.disabled",
            "wireless.radio1.disabled",
            "wireless.radio2.disabled"
        ]
    );
    assert!(repeater.state.hooks.wifi);
    assert_eq!(repeater.state.hooks.services, ["network"]);

    let offline = compile(
        &repeater,
        None,
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        None,
    )
    .expect("the repeater example renders");
    assert_eq!(
        offline.plan.ops.is_empty(),
        offline.plan.verification.is_empty()
    );
    // the WDS flag rides the backhaul STA section
    assert!(offline.plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::SetUciSection { section, options, .. }
            if section == "backhaul"
                && options.contains(&("wds".to_string(), UciValue::Literal("1".to_string())))
                && options.contains(&("mode".to_string(), UciValue::Literal("sta".to_string())))
    )));
    // the bridge ports are a proper uci list: delete first, then append
    let ports: Vec<&str> = offline
        .plan
        .ops
        .iter()
        .filter_map(|op| match op {
            PlanOp::UciAddList {
                section,
                option,
                value,
                ..
            } if section == "@device[0]" && option == "ports" => Some(value.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(ports, ["lan2", "lan3", "lan4"]);
    // the isolated lan1 mgmt door
    assert!(offline.plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::SetUciSection { section, options, .. }
            if section == "mgmt"
                && options.contains(&("ipaddr".to_string(), UciValue::Literal("192.168.1.1/24".to_string())))
                && options.contains(&("device".to_string(), UciValue::Literal("lan1".to_string())))
    )));
    // the rogue-DHCP disarm (a bridge is never a DHCP/RA authority)
    assert!(offline.plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::SetUciOptions { config, section, options, .. }
            if config == "dhcp" && section == "lan"
                && options.contains(&("ignore".to_string(), UciValue::Literal("1".to_string())))
    )));
    assert!(offline.plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::SetUciOptions { config, section, options, .. }
            if config == "dhcp" && section == "@dnsmasq[0]"
                && options.contains(&("interface".to_string(), UciValue::Literal("lo".to_string())))
    )));

    let ap_text =
        std::fs::read_to_string(root.join("wds-backhaul-ap.toml")).expect("wds-backhaul-ap.toml");
    let ap = parse(&ap_text);
    assert_eq!(ap.id, "wds-backhaul-ap");
    assert_eq!(ap.state.uci.len(), 2);
    assert_eq!(ap.state.uci_absent.options, ["wireless.radio1.disabled"]);
    let offline_ap = compile(
        &ap,
        None,
        &DeviceState::OpenWrt,
        &model("25.12.7", &[]),
        None,
    )
    .expect("the backhaul-ap example renders");
    assert!(offline_ap.plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::SetUciSection { section, options, .. }
            if section == "backhaul"
                && options.contains(&("wds".to_string(), UciValue::Literal("1".to_string())))
                && options.contains(&("mode".to_string(), UciValue::Literal("ap".to_string())))
                && options.contains(&("encryption".to_string(), UciValue::Literal("sae".to_string())))
    )));
    // the fragment arms the radio: the disabled flag must go
    assert!(
        offline_ap
            .plan
            .ops
            .iter()
            .any(|op| matches!(op, PlanOp::UciDeleteOption { option, .. } if option == "disabled"))
    );
}
