//! TOML parsing for `profile.v1` (feature `toml`).
//!
//! A checked walk over the `toml` crate's parse tree — no derive — so
//! every problem is collected with its key path and all of them are
//! reported in one pass: an unknown key, a wrong type, a malformed
//! reference. What parses is then handed to [`DesiredProfile::resolve`],
//! which owns the semantic checks (identifiers, values, conflicts).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::str::FromStr;

use toml::{Table, Value};

use crate::desired::{
    DesiredProfile, Hooks, Module, ProfileError, ProfileHeader, ProfileValue, ServiceState,
    StateBlock, UciAbsent, UciSection, parse_section_ref,
};
use crate::secrets::{SECRET_SCHEME, SecretRef};

/// The keys a state block accepts.
const STATE_KEYS: [&str; 5] = ["packages", "uci", "uci_absent", "services", "hooks"];
/// The keys the profile root accepts.
const ROOT_KEYS: [&str; 12] = [
    "schema_version",
    "id",
    "description",
    "model",
    "min_openwrt",
    "requires",
    "packages",
    "uci",
    "uci_absent",
    "services",
    "hooks",
    "modules",
];
/// The keys a `[[services]]` entry accepts.
const SERVICE_KEYS: [&str; 3] = ["name", "enabled", "running"];
/// The keys a `[[modules]]` entry accepts beyond the state keys.
const MODULE_KEYS: [&str; 2] = ["id", "conflicts"];
/// The header keys, which share the root table with the body.
const HEADER_KEYS: [&str; 6] = [
    "schema_version",
    "id",
    "description",
    "model",
    "min_openwrt",
    "requires",
];

/// Parse a `profile.v1` TOML document.
///
/// # Errors
///
/// [`ProfileError`] with every problem found: TOML syntax (one, the
/// first), then structural and semantic ones together.
pub fn parse_profile(text: &str) -> Result<DesiredProfile, ProfileError> {
    let table = Table::from_str(text).map_err(|error| {
        let location = error
            .span()
            .map(|span| format!(" at byte {}", span.start))
            .unwrap_or_default();
        ProfileError {
            problems: vec![format!("TOML syntax error{location}: {}", error.message())],
        }
    })?;

    let mut problems = Vec::new();
    let header = read_header(&table, &mut problems);
    let mut root_skip: Vec<&str> = HEADER_KEYS.to_vec();
    root_skip.push("modules");
    let body = read_state_block(&table, "", "the profile body", &root_skip, &mut problems);
    let modules = read_modules(table.get("modules"), &mut problems);

    match DesiredProfile::resolve(header, body, modules) {
        Ok(profile) if problems.is_empty() => Ok(profile),
        Ok(_) => Err(ProfileError { problems }),
        Err(error) => {
            let mut all = problems;
            all.extend(error.problems);
            Err(ProfileError { problems: all })
        }
    }
}

fn quoted(key: &str) -> String {
    if key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        key.to_string()
    } else {
        format!("\"{key}\"")
    }
}

fn unknown_key(key: &str, path: &str, known: &[&str]) -> String {
    let near = known
        .iter()
        .filter_map(|candidate| {
            let distance = edit_distance(key, candidate);
            (distance <= 2).then_some((distance, *candidate))
        })
        .min_by_key(|&(distance, _)| distance)
        .map(|(_, candidate)| candidate);
    match near {
        Some(candidate) if key != candidate => {
            format!("unknown key `{path}{key}` — did you mean `{candidate}`?")
        }
        _ => format!(
            "unknown key `{path}{key}` (expected one of: {})",
            known.join(", ")
        ),
    }
}

/// Levenshtein distance over characters — enough for a did-you-mean.
fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut current = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let substitute = previous[j] + usize::from(ca != *cb);
            current.push(substitute.min(previous[j + 1] + 1).min(current[j] + 1));
        }
        previous = current;
    }
    previous[b.len()]
}

fn read_text(value: &Value, path: &str, problems: &mut Vec<String>) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => {
            problems.push(format!(
                "`{path}`: expected a string, found {}",
                kind(other)
            ));
            String::new()
        }
    }
}

fn read_bool(value: &Value, path: &str, problems: &mut Vec<String>) -> bool {
    match value {
        Value::Boolean(flag) => *flag,
        other => {
            problems.push(format!(
                "`{path}`: expected true or false, found {}",
                kind(other)
            ));
            false
        }
    }
}

fn read_text_list(value: &Value, path: &str, problems: &mut Vec<String>) -> Vec<String> {
    let Value::Array(items) = value else {
        problems.push(format!(
            "`{path}`: expected a list of strings, found {}",
            kind(value)
        ));
        return Vec::new();
    };
    items
        .iter()
        .enumerate()
        .map(|(index, item)| read_text(item, &format!("{path}[{index}]"), problems))
        .collect()
}

fn kind(value: &Value) -> &'static str {
    match value {
        Value::String(_) => "a string",
        Value::Integer(_) => "an integer",
        Value::Float(_) => "a float",
        Value::Boolean(_) => "a boolean",
        Value::Datetime(_) => "a datetime",
        Value::Array(_) => "a list",
        Value::Table(_) => "a table",
    }
}

fn read_value(value: &Value, path: &str, problems: &mut Vec<String>) -> ProfileValue {
    match value {
        Value::String(text) => {
            if text.starts_with(SECRET_SCHEME) {
                return match SecretRef::parse(text) {
                    Ok(reference) => ProfileValue::Secret(reference),
                    Err(why) => {
                        problems.push(format!("`{path}`: {why}"));
                        ProfileValue::Scalar(String::new())
                    }
                };
            }
            ProfileValue::Scalar(text.clone())
        }
        Value::Integer(number) => ProfileValue::Scalar(number.to_string()),
        Value::Boolean(flag) => ProfileValue::Scalar(if *flag { "1" } else { "0" }.into()),
        Value::Float(_) => {
            problems.push(format!(
                "`{path}`: a float is not a uci scalar — write the value as a string"
            ));
            ProfileValue::Scalar(String::new())
        }
        Value::Datetime(_) => {
            problems.push(format!(
                "`{path}`: a datetime is not a uci scalar — write the value as a string"
            ));
            ProfileValue::Scalar(String::new())
        }
        Value::Array(items) => ProfileValue::List(
            items
                .iter()
                .enumerate()
                .map(|(index, item)| read_text(item, &format!("{path}[{index}]"), problems))
                .collect(),
        ),
        Value::Table(_) => {
            problems.push(format!(
                "`{path}`: expected a scalar, a list or a {SECRET_SCHEME} reference"
            ));
            ProfileValue::Scalar(String::new())
        }
    }
}

fn read_state_keys(
    table: &Table,
    path: &str,
    skip: &[&str],
    problems: &mut Vec<String>,
) -> StateBlock {
    let mut block = StateBlock::default();
    for (key, value) in table {
        if skip.contains(&key.as_str()) {
            continue;
        }
        let key_path = format!("{path}{}", quoted(key));
        match key.as_str() {
            "packages" => block.packages = read_text_list(value, &key_path, problems),
            "uci" => read_uci(value, &key_path, &mut block.uci, problems),
            "uci_absent" => read_absent(value, &key_path, &mut block.uci_absent, problems),
            "services" => read_services(value, &key_path, &mut block.services, problems),
            "hooks" => read_hooks(value, &key_path, &mut block.hooks, problems),
            _ => problems.push(unknown_key(key, path, &STATE_KEYS)),
        }
    }
    block
}

fn read_state_block(
    table: &Table,
    path: &str,
    label: &str,
    skip: &[&str],
    problems: &mut Vec<String>,
) -> StateBlock {
    let before = problems.len();
    let block = read_state_keys(table, path, skip, problems);
    if problems.len() > before {
        // label the structural problems with where they came from
        for problem in &mut problems[before..] {
            *problem = format!("{label}: {problem}");
        }
    }
    block
}

fn read_header(table: &Table, problems: &mut Vec<String>) -> ProfileHeader {
    let mut header = ProfileHeader::default();
    for (key, value) in table {
        match key.as_str() {
            "schema_version" => {
                header.schema_version = read_text(value, "schema_version", problems);
            }
            "id" => header.id = read_text(value, "id", problems),
            "description" => header.description = read_text(value, "description", problems),
            "model" => header.model = Some(read_text(value, "model", problems)),
            "min_openwrt" => header.min_openwrt = Some(read_text(value, "min_openwrt", problems)),
            "requires" => header.requires = read_text_list(value, "requires", problems),
            key if STATE_KEYS.contains(&key) || key == "modules" => {}
            _ => problems.push(unknown_key(key, "", &ROOT_KEYS)),
        }
    }
    header
}

fn read_uci(value: &Value, path: &str, sections: &mut Vec<UciSection>, problems: &mut Vec<String>) {
    let Value::Table(table) = value else {
        problems.push(format!(
            "`{path}`: expected a table of sections, found {}",
            kind(value)
        ));
        return;
    };
    for (reference, section) in table {
        let section_path = format!("{path}.{}", quoted(reference));
        let mut parsed = UciSection {
            config: String::new(),
            section: String::new(),
            section_type: None,
            options: Vec::new(),
        };
        match parse_section_ref(reference) {
            Some((config, name)) => {
                parsed.config = config.to_string();
                parsed.section = name.to_string();
            }
            None => problems.push(format!(
                "`{section_path}`: a section reference is `config.section`, for example \
                 `[uci.\"wireless.radio0\"]`"
            )),
        }
        let Value::Table(options) = section else {
            problems.push(format!(
                "`{section_path}`: expected a table of options, found {}",
                kind(section)
            ));
            continue;
        };
        for (key, value) in options {
            let option_path = format!("{section_path}.{key}");
            if key == "section_type" {
                parsed.section_type = Some(read_text(value, &option_path, problems));
            } else {
                parsed
                    .options
                    .push((key.clone(), read_value(value, &option_path, problems)));
            }
        }
        sections.push(parsed);
    }
}

fn read_absent(value: &Value, path: &str, absent: &mut UciAbsent, problems: &mut Vec<String>) {
    let Value::Table(table) = value else {
        problems.push(format!("`{path}`: expected a table, found {}", kind(value)));
        return;
    };
    for (key, value) in table {
        match key.as_str() {
            "sections" => {
                absent.sections = read_text_list(value, &format!("{path}.sections"), problems)
            }
            "options" => {
                absent.options = read_text_list(value, &format!("{path}.options"), problems)
            }
            _ => problems.push(unknown_key(
                key,
                &format!("{path}."),
                &["sections", "options"],
            )),
        }
    }
}

fn read_services(
    value: &Value,
    path: &str,
    services: &mut Vec<ServiceState>,
    problems: &mut Vec<String>,
) {
    let Value::Array(entries) = value else {
        problems.push(format!(
            "`{path}`: expected a list of tables (`[[services]]`), found {}",
            kind(value)
        ));
        return;
    };
    for (index, entry) in entries.iter().enumerate() {
        let entry_path = format!("{path}[{index}]");
        let Value::Table(table) = entry else {
            problems.push(format!(
                "`{entry_path}`: expected a table, found {}",
                kind(entry)
            ));
            continue;
        };
        let mut service = ServiceState::default();
        for (key, value) in table {
            let key_path = format!("{entry_path}.{key}");
            match key.as_str() {
                "name" => service.name = read_text(value, &key_path, problems),
                "enabled" => service.enabled = Some(read_bool(value, &key_path, problems)),
                "running" => service.running = Some(read_bool(value, &key_path, problems)),
                _ => problems.push(unknown_key(key, &format!("{entry_path}."), &SERVICE_KEYS)),
            }
        }
        if !table.contains_key("name") {
            problems.push(format!("`{entry_path}`: a service needs a `name`"));
        }
        services.push(service);
    }
}

fn read_hooks(value: &Value, path: &str, hooks: &mut Hooks, problems: &mut Vec<String>) {
    let Value::Table(table) = value else {
        problems.push(format!("`{path}`: expected a table, found {}", kind(value)));
        return;
    };
    for (key, value) in table {
        match key.as_str() {
            "services" => {
                hooks.services = read_text_list(value, &format!("{path}.services"), problems)
            }
            "wifi" => hooks.wifi = read_bool(value, &format!("{path}.wifi"), problems),
            _ => problems.push(unknown_key(key, &format!("{path}."), &["services", "wifi"])),
        }
    }
}

fn read_modules(value: Option<&Value>, problems: &mut Vec<String>) -> Vec<Module> {
    let Some(value) = value else {
        return Vec::new();
    };
    let Value::Array(entries) = value else {
        problems.push("`modules`: expected a list of tables (`[[modules]]`)".to_string());
        return Vec::new();
    };
    let mut modules = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let entry_path = format!("modules[{index}]");
        let Value::Table(table) = entry else {
            problems.push(format!(
                "`{entry_path}`: expected a table, found {}",
                kind(entry)
            ));
            continue;
        };
        let id = table
            .get("id")
            .map(|value| read_text(value, &format!("{entry_path}.id"), problems))
            .unwrap_or_default();
        if id.is_empty() {
            problems.push(format!("`{entry_path}`: a module needs an `id`"));
        }
        let mut module = Module {
            id: id.clone(),
            conflicts: Vec::new(),
            state: StateBlock::default(),
        };
        for (key, value) in table {
            match key.as_str() {
                "id" => {}
                "conflicts" => {
                    module.conflicts =
                        read_text_list(value, &format!("{entry_path}.conflicts"), problems)
                }
                key if STATE_KEYS.contains(&key) => {}
                _ => problems.push(unknown_key(key, &format!("{entry_path}."), &MODULE_KEYS)),
            }
        }
        module.state = read_state_block(
            table,
            &format!("{entry_path}."),
            &format!("module `{id}`"),
            &MODULE_KEYS,
            problems,
        );
        modules.push(module);
    }
    modules
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desired::SCHEMA_VERSION;

    const FULL: &str = r#"
schema_version = "profile.v1"
id = "dumb-ap"
description = "An AP that only bridges"
model = "dlink_covr-x1860-a1"
min_openwrt = "24.10"
requires = ["wifi"]

packages = ["ip-bridge"]

[uci."wireless.radio0"]
section_type = "wifi-device"
channel = 11
disabled = false

[uci."wireless.house2g"]
section_type = "wifi-iface"
ssid = "home"
key = "secret://env/HOUSE_PSK"
network = "lan"
maclist = ["02:00:00:00:00:02"]

[uci_absent]
sections = ["wireless.default_radio0"]

[[services]]
name = "odhcpd"
enabled = false
running = false

[hooks]
services = ["dnsmasq"]
wifi = true

[[modules]]
id = "bridged"
conflicts = ["routed"]
packages = ["vxlan"]
"#;

    fn problem_list(text: &str) -> Vec<String> {
        parse_profile(text).expect_err("must not parse").problems
    }

    #[test]
    fn a_full_profile_parses_into_the_model() {
        let profile = parse_profile(FULL).expect("parses");
        assert_eq!(profile.schema_version, SCHEMA_VERSION);
        assert_eq!(profile.id, "dumb-ap");
        assert_eq!(profile.model.as_deref(), Some("dlink_covr-x1860-a1"));
        assert_eq!(profile.min_openwrt.as_deref(), Some("24.10"));
        assert_eq!(profile.requires, vec!["wifi"]);
        assert_eq!(profile.state.packages, vec!["ip-bridge", "vxlan"]);

        let radio = profile
            .state
            .uci
            .iter()
            .find(|section| section.section == "radio0")
            .expect("radio0");
        assert_eq!(radio.section_type.as_deref(), Some("wifi-device"));
        // integers and booleans land as uci scalars
        assert!(
            radio
                .options
                .contains(&("channel".into(), ProfileValue::Scalar("11".into())))
        );
        assert!(
            radio
                .options
                .contains(&("disabled".into(), ProfileValue::Scalar("0".into())))
        );

        let vif = profile
            .state
            .uci
            .iter()
            .find(|section| section.section == "house2g")
            .expect("house2g");
        assert_eq!(
            vif.options,
            vec![
                (
                    "key".to_string(),
                    ProfileValue::Secret(SecretRef::Env("HOUSE_PSK".into()))
                ),
                (
                    "maclist".to_string(),
                    ProfileValue::List(vec!["02:00:00:00:00:02".into()])
                ),
                ("network".to_string(), ProfileValue::Scalar("lan".into())),
                ("ssid".to_string(), ProfileValue::Scalar("home".into())),
            ]
        );
        assert_eq!(
            profile.state.uci_absent.sections,
            vec!["wireless.default_radio0"]
        );
        assert_eq!(profile.state.services.len(), 1);
        assert_eq!(profile.state.services[0].name, "odhcpd");
        assert_eq!(profile.state.hooks.services, vec!["dnsmasq"]);
        assert!(profile.state.hooks.wifi);
        assert_eq!(profile.modules.len(), 1);
        assert_eq!(profile.modules[0].conflicts, vec!["routed"]);
        assert!(profile.warnings.iter().any(|w| w.contains("`routed`")));
    }

    #[test]
    fn a_syntax_error_is_reported_with_its_position() {
        let problems = problem_list("id = \"x\"\nschema_version = \n");
        assert_eq!(problems.len(), 1);
        assert!(
            problems[0].starts_with("TOML syntax error at byte "),
            "{problems:?}"
        );
    }

    #[test]
    fn structural_problems_are_all_reported_with_their_key_paths() {
        let problems = problem_list(
            r#"
schema_version = "profile.v1"
id = "x"
pakcages = ["ip-bridge"]
requires = "wifi"
[uci]
"wireless.radio0" = "wifi-device"
[uci."wireless.radio1"]
channel = 11.5
ssid = "home"
ssid2 = 1979-05-27T07:32:00Z
key = "secret://nope/x"
list = ["a", 1]
[uci_absent]
sections = ["wireless.old"]
option = ["x"]
[[services]]
name = 7
enable = true
[hooks]
wifi = "yes"
[[modules]]
conflicts = ["y"]
"#,
        );
        let text = problems.join("\n");
        for needle in [
            "unknown key `pakcages` — did you mean `packages`?",
            "`requires`: expected a list of strings, found a string",
            "`uci.\"wireless.radio0\"`: expected a table of options, found a string",
            "`uci.\"wireless.radio1\".channel`: a float is not a uci scalar",
            "`uci.\"wireless.radio1\".ssid2`: a datetime is not a uci scalar",
            "`uci.\"wireless.radio1\".key`: malformed secret reference \"secret://nope/x\"",
            "`uci.\"wireless.radio1\".list[1]`: expected a string, found an integer",
            "unknown key `uci_absent.option` — did you mean `options`?",
            "`services[0].name`: expected a string, found an integer",
            "unknown key `services[0].enable` — did you mean `enabled`?",
            "`hooks.wifi`: expected true or false, found a string",
            "`modules[0]`: a module needs an `id`",
        ] {
            assert!(text.contains(needle), "missing {needle:?} in:\n{text}");
        }
        // the semantic checks still ran and landed in the same list
        assert!(
            text.contains("the profile body: service \"\": declares neither"),
            "{text}"
        );
    }

    #[test]
    fn unknown_keys_name_their_alternatives() {
        let problems = problem_list(
            "schema_version = \"profile.v1\"\nid = \"x\"\nservices = []\nmdules = []\nzzzzzzzz = 1\n",
        );
        let text = problems.join("\n");
        assert!(
            text.contains("unknown key `mdules` — did you mean `modules`?"),
            "{text}"
        );
        assert!(text.contains("unknown key `zzzzzzzz` (expected one of: schema_version, id, description, model, min_openwrt, requires, packages, uci, uci_absent, services, hooks, modules)"), "{text}");
    }

    #[test]
    fn a_missing_config_still_reads_as_an_empty_body() {
        let profile =
            parse_profile("schema_version = \"profile.v1\"\nid = \"x\"\n").expect("parses");
        assert!(profile.state == StateBlock::default());
        assert!(profile.touched_configs().is_empty());
    }
}
