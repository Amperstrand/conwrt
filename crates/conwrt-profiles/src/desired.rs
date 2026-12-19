//! The `profile.v1` data model and its validator.
//!
//! A profile is a header, a body of desired state, and any number of
//! inline modules — named blocks of desired state that may declare
//! conflicts with other modules. [`DesiredProfile::resolve`] validates the
//! header and every state block, then composes the body and the modules
//! into ONE merged state, refusing every conflict along the way: the same
//! option declared with two values, a section declared both present and
//! absent, a service declared both on and off, and any pair of modules
//! that declare each other as conflicts.
//!
//! The model carries no parsing and no I/O, so a TOML file, a JSON API and
//! a UI all validate through the same code.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use conwrt_core::parse_openwrt_version;

use crate::secrets::SecretRef;

/// The only schema version this crate reads.
pub const SCHEMA_VERSION: &str = "profile.v1";

const MAX_ID_LEN: usize = 64;
const MAX_NAME_LEN: usize = 64;
const MAX_DESCRIPTION_LEN: usize = 128;
const MAX_VALUE_LEN: usize = 4096;
const BODY: &str = "the profile body";

/// Everything in the profile except its desired state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProfileHeader {
    /// Must equal [`SCHEMA_VERSION`].
    pub schema_version: String,
    /// A short name; the planned `profile_id` is `profile.v1:<id>`.
    pub id: String,
    /// One line, for humans.
    pub description: String,
    /// Registry model id the profile is written for (the board gate).
    pub model: Option<String>,
    /// OpenWrt floor, `major` or `major.minor`.
    pub min_openwrt: Option<String>,
    /// Capability tags the model must carry.
    pub requires: Vec<String>,
}

/// One desired state: what a profile body or a module declares.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StateBlock {
    /// Packages that must be installed.
    pub packages: Vec<String>,
    /// UCI sections with the options they declare. Options a section does
    /// not declare are left alone.
    pub uci: Vec<UciSection>,
    /// Sections and options that must NOT exist.
    pub uci_absent: UciAbsent,
    /// Services with their declared enable/running state.
    pub services: Vec<ServiceState>,
    /// What to do after the uci commits.
    pub hooks: Hooks,
}

/// A declared UCI section: a named section or a positional reference to
/// an anonymous one (`@dnsmasq[0]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UciSection {
    /// UCI config name (`wireless`).
    pub config: String,
    /// Section name (`radio0`) or anonymous reference (`@wifi-iface[0]`).
    pub section: String,
    /// Section type. Present means the section is created when missing.
    pub section_type: Option<String>,
    /// The declared options, each a scalar, a list or a secret reference.
    pub options: Vec<(String, ProfileValue)>,
}

/// A declared option value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileValue {
    /// A scalar option.
    Scalar(String),
    /// A list option, compared item by item in order.
    List(Vec<String>),
    /// A scalar option whose value is a secret held outside the profile.
    Secret(SecretRef),
}

impl fmt::Display for ProfileValue {
    /// The value, or the reference for a secret — never the secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Scalar(text) => write!(f, "`{text}`"),
            Self::List(items) => write!(f, "list [`{}`]", items.join(" ")),
            Self::Secret(reference) => write!(f, "secret {reference}"),
        }
    }
}

/// Sections and options that must not exist.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UciAbsent {
    /// `config.section` references.
    pub sections: Vec<String>,
    /// `config.section.option` references.
    pub options: Vec<String>,
}

/// The declared state of one init-script service.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceState {
    /// Init script name (`dnsmasq`).
    pub name: String,
    /// Enabled at boot?
    pub enabled: Option<bool>,
    /// Running now?
    pub running: Option<bool>,
}

/// Actions that run after the uci commits, only when the plan changed uci.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hooks {
    /// Services to reload: `/etc/init.d/<name> reload`.
    pub services: Vec<String>,
    /// Run `wifi reload`, so hostapd picks up `wireless` changes without
    /// the vif teardown of a bare `wifi`.
    pub wifi: bool,
}

/// A named block of desired state composed into the profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    /// Module id.
    pub id: String,
    /// Ids of modules this one must not be composed with.
    pub conflicts: Vec<String>,
    /// What the module declares.
    pub state: StateBlock,
}

/// A validated profile: the header, the modules as written, and the merged
/// desired state every consumer (collector, compiler, report) works from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredProfile {
    /// The schema version the file carried (equal to [`SCHEMA_VERSION`]).
    pub schema_version: String,
    /// Profile id.
    pub id: String,
    /// One line, for humans.
    pub description: String,
    /// Registry model id, when the profile names one.
    pub model: Option<String>,
    /// OpenWrt floor, when the profile declares one.
    pub min_openwrt: Option<String>,
    /// Capability tags the model must carry.
    pub requires: Vec<String>,
    /// The modules as written.
    pub modules: Vec<Module>,
    /// The merged desired state (body + every module).
    pub state: StateBlock,
    /// What was accepted but is worth a look.
    pub warnings: Vec<String>,
}

/// Everything wrong with a profile, all at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileError {
    /// One line per problem.
    pub problems: Vec<String>,
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let plural = if self.problems.len() == 1 { "" } else { "s" };
        write!(
            f,
            "invalid profile ({} problem{plural}):",
            self.problems.len()
        )?;
        for problem in &self.problems {
            write!(f, "\n  - {problem}")?;
        }
        Ok(())
    }
}

/// Split `config.section` (the section part may be an anonymous ref).
pub(crate) fn parse_section_ref(reference: &str) -> Option<(&str, &str)> {
    let (config, section) = reference.split_once('.')?;
    if config.is_empty() || section.is_empty() || section.contains('.') {
        return None;
    }
    Some((config, section))
}

/// Split `config.section.option`.
pub(crate) fn parse_option_ref(reference: &str) -> Option<(&str, &str, &str)> {
    let (head, option) = reference.rsplit_once('.')?;
    let (config, section) = parse_section_ref(head)?;
    if option.is_empty() {
        return None;
    }
    Some((config, section, option))
}

fn is_id(text: &str) -> bool {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    text.len() <= MAX_ID_LEN
        && (first.is_ascii_alphanumeric() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn is_word(text: &str, extra: &[char]) -> bool {
    !text.is_empty()
        && text.len() <= MAX_NAME_LEN
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || extra.contains(&c))
}

fn check_config_name(name: &str) -> Result<(), String> {
    if is_word(name, &[]) {
        Ok(())
    } else {
        Err(format!(
            "a config name is [A-Za-z0-9_]+, at most {MAX_NAME_LEN} characters"
        ))
    }
}

fn check_section_ref(section: &str) -> Result<(), String> {
    let positional = section
        .strip_prefix('@')
        .and_then(|rest| rest.strip_suffix(']'))
        .and_then(|body| body.rsplit_once('['))
        .is_some_and(|(ty, idx)| {
            !ty.is_empty()
                && is_word(ty, &['-'])
                && !idx.is_empty()
                // one spelling per section: `@t[0]`, never `@t[00]`
                && (idx == "0" || !idx.starts_with('0'))
                && idx.bytes().all(|b| b.is_ascii_digit())
        });
    if is_word(section, &['-']) || positional {
        Ok(())
    } else {
        Err("a section is a name [A-Za-z0-9_-]+ or an anonymous reference @type[index]".to_string())
    }
}

fn check_type_name(section_type: &str) -> Result<(), String> {
    if is_word(section_type, &['-']) {
        Ok(())
    } else {
        Err("a section type is [A-Za-z0-9_-]+".into())
    }
}

fn check_option_name(option: &str) -> Result<(), String> {
    if is_word(option, &[]) {
        Ok(())
    } else {
        Err(format!(
            "an option name is [A-Za-z0-9_]+, at most {MAX_NAME_LEN} characters (anything else \
             would be rewritten on the way to uci)"
        ))
    }
}

fn check_package_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '+' | '-'));
    if ok {
        Ok(())
    } else {
        Err("a package name is [A-Za-z0-9][A-Za-z0-9._+-]*".into())
    }
}

fn check_service_name(name: &str) -> Result<(), String> {
    if is_word(name, &['-']) {
        Ok(())
    } else {
        Err("a service is an init script name [A-Za-z0-9_-]+ (no path)".into())
    }
}

fn check_scalar(value: &str) -> Result<(), String> {
    if value.starts_with(crate::secrets::SECRET_SCHEME) {
        Err(format!(
            "a string starting with {} is a reference: use {}env/NAME or {}file/abs/path",
            crate::secrets::SECRET_SCHEME,
            crate::secrets::SECRET_SCHEME,
            crate::secrets::SECRET_SCHEME
        ))
    } else if value.len() > MAX_VALUE_LEN {
        Err(format!("a value is at most {MAX_VALUE_LEN} bytes"))
    } else if value.chars().any(char::is_control) {
        Err("a value may not contain control characters".into())
    } else {
        Ok(())
    }
}

fn check_list(option: &str, items: &[String]) -> Result<(), String> {
    if items.is_empty() {
        return Err(format!(
            "an empty list cannot be enforced — to remove an option, list it under \
             uci_absent.options ({option})"
        ));
    }
    for item in items {
        let simple = !item.is_empty()
            && item.len() <= 1024
            && !item
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '\'');
        if !simple {
            return Err(
                "list items must be non-empty strings without whitespace or single quotes — uci \
                 prints a list space-joined, so such an item could not be verified; declare the \
                 value as one quoted scalar instead"
                    .into(),
            );
        }
    }
    Ok(())
}

fn check_block(block: &StateBlock, label: &str, problems: &mut Vec<String>) {
    for name in &block.packages {
        if let Err(why) = check_package_name(name) {
            problems.push(format!("{label}: packages entry {name:?}: {why}"));
        }
    }
    for section in &block.uci {
        let target = format!("{}.{}", section.config, section.section);
        if let Err(why) = check_config_name(&section.config) {
            problems.push(format!("{label}: uci {target}: {why}"));
        }
        if let Err(why) = check_section_ref(&section.section) {
            problems.push(format!("{label}: uci {target}: {why}"));
        }
        if let Some(section_type) = &section.section_type {
            if section.section.starts_with('@') {
                problems.push(format!(
                    "{label}: uci {target}: an anonymous section is matched by position and \
                     cannot be created — drop section_type, or declare a named section"
                ));
            }
            if let Err(why) = check_type_name(section_type) {
                problems.push(format!("{label}: uci {target}: {why}"));
            }
        }
        for (index, (option, value)) in section.options.iter().enumerate() {
            if let Err(why) = check_option_name(option) {
                problems.push(format!("{label}: uci {target}.{option}: {why}"));
            }
            let why = match value {
                ProfileValue::Scalar(text) => check_scalar(text).err(),
                ProfileValue::List(items) => check_list(option, items).err(),
                ProfileValue::Secret(_) => None,
            };
            if let Some(why) = why {
                problems.push(format!("{label}: uci {target}.{option}: {why}"));
            }
            if section.options[..index]
                .iter()
                .any(|(seen, _)| seen == option)
            {
                problems.push(format!("{label}: uci {target}.{option}: declared twice"));
            }
        }
    }
    for (index, reference) in block.uci_absent.sections.iter().enumerate() {
        match parse_section_ref(reference) {
            Some((config, section))
                if check_config_name(config).is_ok() && check_section_ref(section).is_ok() => {}
            _ => problems.push(format!(
                "{label}: uci_absent.sections entry {reference:?}: expected `config.section`"
            )),
        }
        // deleting a section shifts the position of every later section of
        // that type, so an anonymous reference would stop meaning what it
        // meant
        if reference
            .rsplit_once('.')
            .is_some_and(|(_, section)| section.starts_with('@'))
        {
            problems.push(format!(
                "{label}: uci_absent.sections entry {reference:?}: an anonymous section cannot \
                 be removed by reference — declare a scalar option of that section instead, or \
                 name the section on the device first"
            ));
        }
        if block.uci_absent.sections[..index].contains(reference) {
            problems.push(format!(
                "{label}: uci_absent.sections entry {reference:?}: declared twice"
            ));
        }
    }
    for (index, reference) in block.uci_absent.options.iter().enumerate() {
        match parse_option_ref(reference) {
            Some((config, section, option))
                if check_config_name(config).is_ok()
                    && check_section_ref(section).is_ok()
                    && check_option_name(option).is_ok() => {}
            _ => problems.push(format!(
                "{label}: uci_absent.options entry {reference:?}: expected `config.section.option`"
            )),
        }
        if block.uci_absent.options[..index].contains(reference) {
            problems.push(format!(
                "{label}: uci_absent.options entry {reference:?}: declared twice"
            ));
        }
    }
    for (index, service) in block.services.iter().enumerate() {
        if let Err(why) = check_service_name(&service.name) {
            problems.push(format!("{label}: service {:?}: {why}", service.name));
        }
        if service.enabled.is_none() && service.running.is_none() {
            problems.push(format!(
                "{label}: service {:?}: declares neither `enabled` nor `running`",
                service.name
            ));
        }
        if block.services[..index]
            .iter()
            .any(|seen| seen.name == service.name)
        {
            problems.push(format!(
                "{label}: service {:?}: declared twice",
                service.name
            ));
        }
    }
    for (index, name) in block.hooks.services.iter().enumerate() {
        if let Err(why) = check_service_name(name) {
            problems.push(format!("{label}: hooks.services entry {name:?}: {why}"));
        }
        if block.hooks.services[..index].contains(name) {
            problems.push(format!(
                "{label}: hooks.services entry {name:?}: declared twice"
            ));
        }
    }
}

fn check_header(header: &ProfileHeader, problems: &mut Vec<String>) {
    if header.schema_version != SCHEMA_VERSION {
        problems.push(format!(
            "schema_version {:?}: this conwrt reads {SCHEMA_VERSION} — an older file needs \
             migrating, a newer one needs a newer conwrt",
            header.schema_version
        ));
    }
    if !is_id(&header.id) {
        problems.push(format!(
            "id {:?}: expected [A-Za-z0-9_][A-Za-z0-9_.-]*, at most {MAX_ID_LEN} characters",
            header.id
        ));
    }
    if header.description.chars().count() > MAX_DESCRIPTION_LEN
        || header.description.chars().any(char::is_control)
    {
        problems.push(format!(
            "description: at most {MAX_DESCRIPTION_LEN} characters on one line"
        ));
    }
    if let Some(model) = &header.model {
        if model.is_empty() || model.chars().any(char::is_whitespace) {
            problems.push(format!(
                "model {model:?}: a registry model id, or omit the key"
            ));
        }
    }
    if let Some(floor) = &header.min_openwrt {
        if parse_openwrt_version(floor).is_none() {
            problems.push(format!(
                "min_openwrt {floor:?}: expected `major` or `major.minor`"
            ));
        }
    }
    for tag in &header.requires {
        if tag.trim().is_empty() {
            problems.push("requires: an empty capability tag".into());
        }
    }
}

fn merge(
    state: &mut StateBlock,
    uci_origins: &mut Vec<String>,
    service_origins: &mut Vec<String>,
    block: StateBlock,
    label: &str,
    problems: &mut Vec<String>,
) {
    for name in block.packages {
        if !state.packages.contains(&name) {
            state.packages.push(name);
        }
    }
    for section in block.uci {
        let target = format!("{}.{}", section.config, section.section);
        let existing = state
            .uci
            .iter()
            .position(|seen| seen.config == section.config && seen.section == section.section);
        let Some(index) = existing else {
            state.uci.push(section);
            uci_origins.push(label.to_string());
            continue;
        };
        let other = &uci_origins[index];
        let merged = &mut state.uci[index];
        let clash = match (&merged.section_type, &section.section_type) {
            (Some(have), Some(want)) if have != want => Some((have.clone(), want.clone())),
            _ => None,
        };
        if let Some((have, want)) = clash {
            problems.push(format!(
                "{other} and {label} declare {target} as `{have}` and `{want}`"
            ));
        } else if merged.section_type.is_none() {
            merged.section_type = section.section_type;
        }
        for (option, value) in section.options {
            let seen = merged
                .options
                .iter()
                .find(|(name, _)| *name == option)
                .map(|(_, value)| value);
            match seen {
                Some(have) if *have == value => {}
                Some(have) => problems.push(format!(
                    "{other} and {label} declare {target}.{option} as {have} and {value}"
                )),
                None => merged.options.push((option, value)),
            }
        }
    }
    for reference in block.uci_absent.sections {
        if !state.uci_absent.sections.contains(&reference) {
            state.uci_absent.sections.push(reference);
        }
    }
    for reference in block.uci_absent.options {
        if !state.uci_absent.options.contains(&reference) {
            state.uci_absent.options.push(reference);
        }
    }
    for service in block.services {
        let existing = state
            .services
            .iter()
            .position(|seen| seen.name == service.name);
        let Some(index) = existing else {
            state.services.push(service);
            service_origins.push(label.to_string());
            continue;
        };
        let other = &service_origins[index];
        let merged = &mut state.services[index];
        for (field, want) in [("enabled", service.enabled), ("running", service.running)] {
            match (
                want,
                match field {
                    "enabled" => merged.enabled,
                    _ => merged.running,
                },
            ) {
                (Some(want), Some(have)) if have != want => problems.push(format!(
                    "{other} and {label} declare service {} {field} as {have} and {want}",
                    service.name
                )),
                (Some(want), None) => {
                    if field == "enabled" {
                        merged.enabled = Some(want);
                    } else {
                        merged.running = Some(want);
                    }
                }
                _ => {}
            }
        }
    }
    for name in block.hooks.services {
        if !state.hooks.services.contains(&name) {
            state.hooks.services.push(name);
        }
    }
    state.hooks.wifi |= block.hooks.wifi;
}

impl DesiredProfile {
    /// Validate and compose a profile. Every problem is collected and
    /// reported together.
    ///
    /// # Errors
    ///
    /// [`ProfileError`] listing each problem.
    pub fn resolve(
        header: ProfileHeader,
        body: StateBlock,
        modules: Vec<Module>,
    ) -> Result<Self, ProfileError> {
        let mut problems = Vec::new();
        let mut warnings = Vec::new();

        check_header(&header, &mut problems);

        for (index, module) in modules.iter().enumerate() {
            if !is_id(&module.id) {
                problems.push(format!(
                    "module {:?}: an id is [A-Za-z0-9_][A-Za-z0-9_.-]*, at most {MAX_ID_LEN} \
                     characters",
                    module.id
                ));
            }
            if modules[..index].iter().any(|seen| seen.id == module.id) {
                problems.push(format!("module {:?}: declared twice", module.id));
            }
            for other in &module.conflicts {
                match modules.iter().find(|seen| seen.id == *other) {
                    Some(target) if target.id == module.id => {
                        problems.push(format!("module {:?} conflicts with itself", module.id));
                    }
                    Some(target) => problems.push(format!(
                        "modules `{}` and `{}` conflict (declared by `{}`)",
                        module.id, target.id, module.id
                    )),
                    None if is_id(other) => warnings.push(format!(
                        "module `{}` declares a conflict with `{other}`, which this file does \
                         not define",
                        module.id
                    )),
                    None => problems.push(format!(
                        "module {:?}: conflicts entry {other:?} is not a module id",
                        module.id
                    )),
                }
            }
            check_block(
                &module.state,
                &format!("module `{}`", module.id),
                &mut problems,
            );
        }
        check_block(&body, BODY, &mut problems);

        let mut state = StateBlock::default();
        let mut uci_origins = Vec::new();
        let mut service_origins = Vec::new();
        merge(
            &mut state,
            &mut uci_origins,
            &mut service_origins,
            body,
            BODY,
            &mut problems,
        );
        for module in &modules {
            merge(
                &mut state,
                &mut uci_origins,
                &mut service_origins,
                module.state.clone(),
                &format!("module `{}`", module.id),
                &mut problems,
            );
        }

        for reference in &state.uci_absent.sections {
            if state
                .uci
                .iter()
                .any(|section| format!("{}.{}", section.config, section.section) == *reference)
            {
                problems.push(format!(
                    "{reference}: declared both present (uci) and absent (uci_absent.sections)"
                ));
            }
        }
        for section in &state.uci {
            for (option, _) in &section.options {
                let key = format!("{}.{}.{}", section.config, section.section, option);
                if state.uci_absent.options.contains(&key) {
                    problems.push(format!(
                        "{key}: declared both present (uci) and absent (uci_absent.options)"
                    ));
                }
            }
        }

        if problems.is_empty() {
            Ok(Self {
                schema_version: header.schema_version,
                id: header.id,
                description: header.description,
                model: header.model,
                min_openwrt: header.min_openwrt,
                requires: header.requires,
                modules,
                state,
                warnings,
            })
        } else {
            Err(ProfileError { problems })
        }
    }

    /// Every UCI config the profile touches, sorted and unique — what the
    /// collector exports.
    #[must_use]
    pub fn touched_configs(&self) -> Vec<String> {
        let mut configs = BTreeSet::new();
        for section in &self.state.uci {
            configs.insert(section.config.clone());
        }
        for reference in &self.state.uci_absent.sections {
            if let Some((config, _)) = parse_section_ref(reference) {
                configs.insert(config.to_string());
            }
        }
        for reference in &self.state.uci_absent.options {
            if let Some((config, _, _)) = parse_option_ref(reference) {
                configs.insert(config.to_string());
            }
        }
        configs.into_iter().collect()
    }

    /// Every service whose init script the collector must find: declared
    /// services and reload hooks, sorted and unique.
    #[must_use]
    pub fn service_names(&self) -> Vec<String> {
        let mut names: BTreeSet<String> = self
            .state
            .services
            .iter()
            .map(|service| service.name.clone())
            .collect();
        names.extend(self.state.hooks.services.iter().cloned());
        names.into_iter().collect()
    }

    /// Every secret-valued option as `(config.section.option, reference)`,
    /// in declared order.
    #[must_use]
    pub fn secret_keys(&self) -> Vec<(String, SecretRef)> {
        let mut keys = Vec::new();
        for section in &self.state.uci {
            for (option, value) in &section.options {
                if let ProfileValue::Secret(reference) = value {
                    keys.push((
                        format!("{}.{}.{}", section.config, section.section, option),
                        reference.clone(),
                    ));
                }
            }
        }
        keys
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> ProfileHeader {
        ProfileHeader {
            schema_version: SCHEMA_VERSION.into(),
            id: "test".into(),
            description: String::new(),
            ..ProfileHeader::default()
        }
    }

    fn section(config: &str, section: &str, options: &[(&str, ProfileValue)]) -> UciSection {
        UciSection {
            config: config.into(),
            section: section.into(),
            section_type: Some("wifi-iface".into()),
            options: options
                .iter()
                .map(|(name, value)| ((*name).to_string(), value.clone()))
                .collect(),
        }
    }

    fn scalar(value: &str) -> ProfileValue {
        ProfileValue::Scalar(value.into())
    }

    #[test]
    fn a_well_formed_profile_resolves_and_merges_its_modules() {
        let body = StateBlock {
            packages: vec!["ip-bridge".into()],
            uci: vec![section(
                "wireless",
                "house2g",
                &[("ssid", scalar("home")), ("channel", scalar("11"))],
            )],
            hooks: Hooks {
                services: vec!["dnsmasq".into()],
                wifi: true,
            },
            ..StateBlock::default()
        };
        let module = Module {
            id: "mgmt".into(),
            conflicts: vec!["router-mode".into()],
            state: StateBlock {
                packages: vec!["ip-bridge".into(), "vxlan".into()],
                uci: vec![section(
                    "wireless",
                    "house2g",
                    &[("ssid", scalar("home")), ("network", scalar("lan"))],
                )],
                services: vec![ServiceState {
                    name: "odhcpd".into(),
                    enabled: Some(false),
                    running: None,
                }],
                ..StateBlock::default()
            },
        };

        let profile = DesiredProfile::resolve(header(), body, vec![module]).expect("resolves");

        // merged: equal declarations collapse, new ones append, order kept
        assert_eq!(profile.state.packages, vec!["ip-bridge", "vxlan"]);
        assert_eq!(profile.state.uci.len(), 1);
        let options: Vec<(&str, &ProfileValue)> = profile.state.uci[0]
            .options
            .iter()
            .map(|(name, value)| (name.as_str(), value))
            .collect();
        assert_eq!(
            options,
            vec![
                ("ssid", &scalar("home")),
                ("channel", &scalar("11")),
                ("network", &scalar("lan")),
            ]
        );
        assert_eq!(profile.state.services.len(), 1);
        assert!(profile.state.hooks.wifi);
        // a conflict with a module this file does not define is a warning
        assert_eq!(
            profile.warnings,
            vec![
                "module `mgmt` declares a conflict with `router-mode`, which this file does \
                 not define"
            ]
        );
        assert_eq!(profile.touched_configs(), vec!["wireless"]);
        assert_eq!(profile.service_names(), vec!["dnsmasq", "odhcpd"]);
    }

    #[test]
    fn conflicts_are_all_reported_together() {
        let a = Module {
            id: "ap".into(),
            conflicts: vec!["router-mode".into()],
            state: StateBlock {
                uci: vec![section("wireless", "ap", &[("ssid", scalar("ap"))])],
                services: vec![ServiceState {
                    name: "dnsmasq".into(),
                    enabled: Some(true),
                    running: None,
                }],
                ..StateBlock::default()
            },
        };
        let b = Module {
            id: "router-mode".into(),
            conflicts: Vec::new(),
            state: StateBlock {
                uci: vec![section("wireless", "ap", &[("ssid", scalar("router"))])],
                services: vec![ServiceState {
                    name: "dnsmasq".into(),
                    enabled: Some(false),
                    running: None,
                }],
                ..StateBlock::default()
            },
        };
        let body = StateBlock {
            uci_absent: UciAbsent {
                sections: vec!["wireless.ap".into()],
                ..UciAbsent::default()
            },
            ..StateBlock::default()
        };

        let err = DesiredProfile::resolve(header(), body, vec![a, b]).expect_err("conflicts");
        let text = err.to_string();
        assert_eq!(err.problems.len(), 4, "{text}");
        assert!(
            err.problems
                .iter()
                .any(|p| p == "modules `ap` and `router-mode` conflict (declared by `ap`)"),
            "{text}"
        );
        assert!(
            err.problems.iter().any(|p| p
                == "module `ap` and module `router-mode` declare \
             wireless.ap.ssid as `ap` and `router`"),
            "{text}"
        );
        assert!(
            err.problems.iter().any(|p| p
                == "module `ap` and module `router-mode` declare \
             service dnsmasq enabled as true and false"),
            "{text}"
        );
        assert!(
            err.problems.iter().any(|p| p
                == "wireless.ap: declared both present (uci) and \
             absent (uci_absent.sections)"),
            "{text}"
        );
        assert!(text.starts_with("invalid profile (4 problems):\n  - "));
    }

    #[test]
    fn a_section_declared_with_two_types_conflicts_with_the_body() {
        let body = StateBlock {
            uci: vec![section("dhcp", "lan", &[("ignore", scalar("1"))])],
            ..StateBlock::default()
        };
        let mut other = section("dhcp", "lan", &[("ignore", scalar("1"))]);
        other.section_type = Some("other-type".into());
        let module = Module {
            id: "m".into(),
            conflicts: Vec::new(),
            state: StateBlock {
                uci: vec![other],
                ..StateBlock::default()
            },
        };
        let err = DesiredProfile::resolve(header(), body, vec![module]).expect_err("conflict");
        assert_eq!(
            err.problems,
            vec![
                "the profile body and module `m` declare dhcp.lan as `wifi-iface` and \
                 `other-type`"
            ]
        );
    }

    #[test]
    fn an_option_declared_present_and_absent_conflicts() {
        let body = StateBlock {
            uci: vec![section("wireless", "radio0", &[("disabled", scalar("0"))])],
            uci_absent: UciAbsent {
                options: vec!["wireless.radio0.disabled".into()],
                ..UciAbsent::default()
            },
            ..StateBlock::default()
        };
        let err = DesiredProfile::resolve(header(), body, Vec::new()).expect_err("conflict");
        assert_eq!(
            err.problems,
            vec![
                "wireless.radio0.disabled: declared both present (uci) and absent \
                 (uci_absent.options)"
            ]
        );
    }

    #[test]
    fn identifiers_and_values_that_cannot_be_enforced_are_refused() {
        let body = StateBlock {
            packages: vec!["-leading-dash".into(), "has space".into()],
            uci: vec![
                UciSection {
                    config: "wireless".into(),
                    section: "@wifi-iface[0]".into(),
                    section_type: Some("wifi-iface".into()),
                    options: vec![],
                },
                UciSection {
                    config: "wireless".into(),
                    section: "bad section".into(),
                    section_type: None,
                    options: vec![],
                },
                UciSection {
                    config: "wireless".into(),
                    section: "radio0".into(),
                    section_type: Some("wifi device".into()),
                    options: vec![
                        ("bad-option".into(), scalar("1")),
                        ("ssid".into(), scalar("two\nlines")),
                        ("key".into(), scalar("secret://nope/x")),
                        ("maclist".into(), ProfileValue::List(Vec::new())),
                        ("ports".into(), ProfileValue::List(vec!["lan1 lan2".into()])),
                        ("mode".into(), scalar("ap")),
                        ("mode".into(), scalar("ap")),
                    ],
                },
            ],
            uci_absent: UciAbsent {
                sections: vec!["wireless".into()],
                options: vec!["wireless.radio0".into(), "wireless.radio0.key".into()],
            },
            services: vec![ServiceState {
                name: "../x".into(),
                enabled: None,
                running: None,
            }],
            hooks: Hooks {
                services: vec!["dnsmasq".into(), "dnsmasq".into()],
                wifi: false,
            },
        };
        let mut bad_header = header();
        bad_header.schema_version = "profile.v2".into();
        bad_header.id = "-nope".into();
        bad_header.model = Some("two words".into());
        bad_header.min_openwrt = Some("twentyfive".into());

        let err = DesiredProfile::resolve(bad_header, body, Vec::new()).expect_err("refused");
        let text = err.to_string();
        for needle in [
            "schema_version \"profile.v2\"",
            "id \"-nope\"",
            "model \"two words\"",
            "min_openwrt \"twentyfive\"",
            "packages entry \"-leading-dash\"",
            "packages entry \"has space\"",
            "wireless.@wifi-iface[0]: an anonymous section",
            "wireless.bad section: a section is a name",
            "section type is [A-Za-z0-9_-]+",
            "wireless.radio0.bad-option: an option name is",
            "wireless.radio0.ssid: a value may not contain control characters",
            "wireless.radio0.key: a string starting with secret:// is a reference",
            "wireless.radio0.maclist: an empty list cannot be enforced",
            "wireless.radio0.ports: list items must be non-empty strings",
            "wireless.radio0.mode: declared twice",
            "uci_absent.sections entry \"wireless\"",
            "uci_absent.options entry \"wireless.radio0\"",
            "service \"../x\": a service is an init script name",
            "declares neither `enabled` nor `running`",
            "hooks.services entry \"dnsmasq\": declared twice",
        ] {
            assert!(text.contains(needle), "missing {needle:?} in:\n{text}");
        }
    }

    #[test]
    fn anonymous_references_are_accepted_in_exactly_the_uci_spelling() {
        fn body(section: &str) -> StateBlock {
            StateBlock {
                uci: vec![UciSection {
                    config: "x".into(),
                    section: section.into(),
                    section_type: None,
                    options: vec![("k".into(), ProfileValue::Scalar("v".into()))],
                }],
                ..StateBlock::default()
            }
        }
        // the spellings uci itself answers to
        for section in ["@dnsmasq[0]", "@wifi-iface[12]", "@a-b_c[1]"] {
            let profile =
                DesiredProfile::resolve(header(), body(section), Vec::new()).expect(section);
            assert_eq!(profile.state.uci[0].section, section);
        }
        // everything else is refused, and only that — the whole problem
        // list, not a substring of it
        for section in [
            "@dnsmasq[0",
            "@dnsmasq0]",
            "@[0]",
            "@dnsmasq[]",
            "@dnsmasq[a]",
            "@dnsmasq[00]",
            "@dnsmasq[01]",
            "@dnsmasq[-1]",
            "@dnsmasq [0]",
            "@dnsmasq[0]x",
            "@dnsmasq[0][1]",
            "@",
        ] {
            let err =
                DesiredProfile::resolve(header(), body(section), Vec::new()).expect_err(section);
            assert_eq!(
                err.problems,
                vec![format!(
                    "the profile body: uci x.{section}: a section is a name [A-Za-z0-9_-]+ or an \
                     anonymous reference @type[index]"
                )],
                "{section}"
            );
        }
    }

    #[test]
    fn reference_helpers_split_on_the_config_boundary() {
        assert_eq!(
            parse_section_ref("dhcp.@dnsmasq[0]"),
            Some(("dhcp", "@dnsmasq[0]"))
        );
        assert_eq!(
            parse_section_ref("wireless.radio0"),
            Some(("wireless", "radio0"))
        );
        assert_eq!(parse_section_ref("nodot"), None);
        assert_eq!(parse_section_ref("a.b.c"), None);
        assert_eq!(
            parse_option_ref("dhcp.@dnsmasq[0].domainneeded"),
            Some(("dhcp", "@dnsmasq[0]", "domainneeded"))
        );
        assert_eq!(parse_option_ref("wireless.radio0"), None);
        assert_eq!(parse_option_ref("wireless.radio0."), None);
    }

    #[test]
    fn secret_keys_are_listed_in_declared_order() {
        let body = StateBlock {
            uci: vec![section(
                "wireless",
                "ap",
                &[
                    ("key", ProfileValue::Secret(SecretRef::Env("PSK".into()))),
                    ("ssid", scalar("home")),
                    (
                        "password",
                        ProfileValue::Secret(SecretRef::File("/tmp/x".into())),
                    ),
                ],
            )],
            ..StateBlock::default()
        };
        let profile = DesiredProfile::resolve(header(), body, Vec::new()).expect("resolves");
        assert_eq!(
            profile.secret_keys(),
            vec![
                ("wireless.ap.key".to_string(), SecretRef::Env("PSK".into())),
                (
                    "wireless.ap.password".to_string(),
                    SecretRef::File("/tmp/x".into())
                ),
            ]
        );
    }
}
