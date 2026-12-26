//! Compile `(profile, live state)` into a delta plan and a drift report.
//!
//! With a live state the compiler emits ONLY what differs: an in-sync
//! device yields a plan with no ops and no verification checks, and every
//! op it does emit is paired with the check that proves it. Without one
//! (offline render) it emits the full idempotent plan and marks every
//! declared item unverified.
//!
//! The plan a [`Compiled`] holds is redacted: a secret-valued option
//! appears as its `secret://…` reference and its check carries a digest
//! placeholder. [`Compiled::instantiate`] fills both in, and only that
//! plan goes to the executor.
//!
//! Order of the ops: packages, uci changes (every mutation of a positional
//! `@type[index]` reference BEFORE any section deletion, because deleting
//! a section shifts the position of the sections after it), one commit per
//! touched config, service state, then the reload hooks.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use conwrt_core::plan::{
    Plan, PlanOp, ServiceAction, UciValue, Unsupported, VerificationCheck, unsupported_model_label,
    unsupported_openwrt, unsupported_openwrt_warning,
};
use conwrt_core::{DeviceState, parse_openwrt_version};
use conwrt_types::DeviceModel;

use crate::desired::{
    DesiredProfile, ProfileValue, StateBlock, UciSection, parse_option_ref, parse_section_ref,
};
use crate::live::{LiveSection, LiveState, LiveValue};
use crate::secrets::{SECRET_SCHEME, Secret, SecretRef, SecretStore};

/// Prefix of the digest placeholder in a redacted plan's verification
/// commands; the secret reference it stands for follows.
pub const DIGEST_PLACEHOLDER: &str = "secret-digest:";

/// Option names whose live value is never shown in a drift report.
const SECRET_LIKE: [&str; 8] = [
    "key",
    "psk",
    "password",
    "secret",
    "passphrase",
    "token",
    "private",
    "credential",
];

/// Hook targets whose reload can move the management channel.
const CHANNEL_HOOKS: [&str; 3] = ["network", "dropbear", "firewall"];

/// Why a profile does not compile for this device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    /// The device or model fails a profile gate (state, capability,
    /// version floor).
    Unsupported(Unsupported),
    /// The profile contradicts the device: a section that does not exist
    /// and cannot be created, a section of another type, a service with
    /// no init script.
    Conflict(String),
    /// The live state is incomplete and must not be planned against.
    LiveState(String),
}

impl From<Unsupported> for CompileError {
    fn from(why: Unsupported) -> Self {
        Self::Unsupported(why)
    }
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(why) => write!(f, "{why}"),
            Self::Conflict(why) => write!(f, "the profile contradicts the device: {why}"),
            Self::LiveState(why) => write!(f, "refusing to plan: {why}"),
        }
    }
}

/// How a declared item differs from the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriftKind {
    /// Declared, absent on the device.
    Missing,
    /// Present with another value or state.
    Different,
    /// Declared absent, present on the device.
    Unexpected,
    /// No live state was given: the item is planned, not compared.
    Unverified,
}

impl fmt::Display for DriftKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "missing",
            Self::Different => "different",
            Self::Unexpected => "unexpected",
            Self::Unverified => "unverified",
        })
    }
}

/// One declared item that is not in its declared state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftItem {
    /// What differs: `config.section.option`, `config.section`,
    /// `package <name>`, `service <name> enabled|running`.
    pub target: String,
    /// How it differs.
    pub kind: DriftKind,
    /// One line for humans; live values of secret-like options are hidden.
    pub detail: String,
    /// What the profile declares for this option. `None` for an item that
    /// is not an option (a package, a service, a section); carried under
    /// the rule of [`Shown`] — the one `detail` is written by (#1405).
    pub declared: Option<Shown>,
    /// What the device has for the same option, on the same terms.
    pub live: Option<Shown>,
}

impl fmt::Display for DriftItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}: {}", self.kind, self.target, self.detail)
    }
}

/// The result of a compilation.
#[derive(Debug)]
pub struct Compiled {
    /// `profile.v1:<id>`.
    pub profile_id: String,
    /// The redacted delta plan.
    pub plan: Plan,
    /// Every declared item that is not in its declared state.
    pub drift: Vec<DriftItem>,
    /// How many items the profile declares.
    pub declared: usize,
    /// Secret references that could not be resolved — their options are
    /// neither compared nor changed.
    pub unresolved: Vec<String>,
    /// Resolved secrets by reference URI, for [`Compiled::instantiate`].
    resolved: BTreeMap<String, Secret>,
}

impl Compiled {
    /// True when nothing needs doing.
    #[must_use]
    pub fn in_sync(&self) -> bool {
        self.plan.ops.is_empty()
    }

    /// Every resolved secret value. For redacting a transcript that might
    /// echo a command line; nothing else needs the values outside this
    /// module.
    pub fn secret_values(&self) -> impl Iterator<Item = &str> {
        self.resolved.values().map(Secret::expose)
    }

    /// The plan the executor may run: the redacted plan with every secret
    /// reference replaced by its value and every digest placeholder by its
    /// digest. References that did not resolve stay as placeholders —
    /// check the result with [`carries_placeholders`] before applying.
    #[must_use]
    pub fn instantiate(&self) -> Plan {
        let mut plan = self.plan.clone();
        for op in &mut plan.ops {
            let options = match op {
                PlanOp::SetUciSection { options, .. } | PlanOp::SetUciOptions { options, .. } => {
                    options
                }
                _ => continue,
            };
            for (_, value) in options.iter_mut() {
                if let UciValue::Literal(text) = value {
                    if let Some(secret) = self.resolved.get(text.as_str()) {
                        *value = UciValue::Literal(secret.expose().to_string());
                    }
                }
            }
        }
        for check in &mut plan.verification {
            for (uri, secret) in &self.resolved {
                // `secret_check` renders the placeholder through `sq()`:
                // look for (and replace) the same escaped form, or a
                // reference containing an apostrophe never matches and
                // the plan is refused as if the secret were unresolved.
                // The digest goes back in quoted, so commands for
                // apostrophe-free references render byte-identically.
                let placeholder = sq(&format!("{DIGEST_PLACEHOLDER}{uri}"));
                if check.command.contains(&placeholder) {
                    let digest = secret.sha256_hex();
                    check.command = check.command.replace(&placeholder, &sq(&digest));
                }
            }
        }
        plan
    }
}

/// Secret references or digest placeholders still in a plan. Empty means
/// the plan may be applied.
#[must_use]
pub fn carries_placeholders(plan: &Plan) -> Vec<String> {
    let mut found = Vec::new();
    for op in &plan.ops {
        let options = match op {
            PlanOp::SetUciSection { options, .. } | PlanOp::SetUciOptions { options, .. } => {
                options
            }
            _ => continue,
        };
        for (_, value) in options {
            if let UciValue::Literal(text) = value
                && text.starts_with(SECRET_SCHEME)
            {
                found.push(text.clone());
            }
        }
    }
    for check in &plan.verification {
        if let Some(start) = check.command.find(DIGEST_PLACEHOLDER) {
            found.push(check.command[start..].to_string());
        }
    }
    found
}

fn gate(
    profile: &DesiredProfile,
    device: &DeviceState,
    model: &DeviceModel,
    live: Option<&LiveState>,
    allow_unsupported: bool,
) -> Result<Option<String>, CompileError> {
    if *device != DeviceState::OpenWrt {
        return Err(Unsupported::UnconfirmedDeviceState(*device).into());
    }
    let tags = model.capability_tags();
    for tag in &profile.requires {
        if !tags.iter().any(|have| have == tag) {
            return Err(Unsupported::MissingCapability {
                model: model.id.clone(),
                capability: tag.clone(),
            }
            .into());
        }
    }
    gate_version_floor(profile, model, live)?;
    gate_minimum(model, live, allow_unsupported)
}

/// The minimum supported release (owner ruling 2026-12-25;
/// `conwrt_core::plan::MIN_SUPPORTED_OPENWRT`): the repo-wide floor, where
/// `gate_version_floor` is the profile's own. Judged against the release the
/// device reports when it reported one — as any release — else against the
/// model's own line, as the species' record (`ModelLabelRefusal`: the line,
/// the image, the doors; `profile` has no `--version`, so the override is
/// the door it names). `Ok(Some(warning))` when the override is set and the
/// version is unsupported: the sentence the refusal would have carried.
fn gate_minimum(
    model: &DeviceModel,
    live: Option<&LiveState>,
    allow_unsupported: bool,
) -> Result<Option<String>, CompileError> {
    let reported = live
        .and_then(|live| live.release.as_deref())
        .map(str::trim)
        .filter(|reported| !reported.is_empty());
    if let Some(reported) = reported {
        return match (unsupported_openwrt(reported), allow_unsupported) {
            (None, _) => Ok(None),
            (Some(_), true) => Ok(Some(
                unsupported_openwrt_warning(reported).unwrap_or_default(),
            )),
            (Some(refusal), false) => Err(refusal.into()),
        };
    }
    match (unsupported_model_label(model, false), allow_unsupported) {
        (None, _) => Ok(None),
        (Some(refusal), true) => Ok(Some(refusal.warning())),
        (Some(refusal), false) => Err(Unsupported::ModelLabelUnsupported {
            text: refusal.to_string(),
        }
        .into()),
    }
}

/// The profile's `min_openwrt` floor. Against a live device the judge is
/// the release the device REPORTS — the model's claim can be stale (a
/// sysupgraded unit); only an offline render falls back to the claim.
fn gate_version_floor(
    profile: &DesiredProfile,
    model: &DeviceModel,
    live: Option<&LiveState>,
) -> Result<(), CompileError> {
    let Some(floor) = profile.min_openwrt.as_deref() else {
        return Ok(());
    };
    let need = parse_openwrt_version(floor);
    let Some(live) = live else {
        if let Some(have) = parse_openwrt_version(&model.openwrt.version) {
            if let Some(need) = need {
                if have < need {
                    return Err(Unsupported::OpenWrtTooOld {
                        have: model.openwrt.version.clone(),
                        need: floor.to_string(),
                    }
                    .into());
                }
            }
        }
        return Ok(());
    };
    let Some(reported) = live.release.as_deref() else {
        return Err(CompileError::LiveState(format!(
            "the device did not report its OpenWrt release, so the profile's floor \
             (min_openwrt = {floor:?}) cannot be checked"
        )));
    };
    match parse_openwrt_version(reported) {
        Some(have) if Some(have) >= need => Ok(()),
        Some(_) => Err(Unsupported::OpenWrtTooOld {
            have: reported.to_string(),
            need: floor.to_string(),
        }
        .into()),
        None => Err(CompileError::Conflict(format!(
            "the profile requires OpenWrt {floor} or newer and the device reports release \
             `{reported}`, which cannot be ordered against it — remove min_openwrt for this device"
        ))),
    }
}

/// Staged uci changes an apply would commit for good: every pending
/// change in a config the plan commits (`uci commit <config>` writes the
/// WHOLE staging delta of that config, not only the plan's own edits).
/// Non-empty means do not apply: have the operator commit or revert them
/// first. Only the option PATH is reported: the staged value is device
/// data and may be a credential staged out-of-band.
#[must_use]
pub fn staged_the_apply_would_commit(live: &LiveState, plan: &Plan) -> Vec<String> {
    let committed: Vec<&str> = plan
        .ops
        .iter()
        .filter_map(|op| match op {
            PlanOp::CommitUci { config } => Some(config.as_str()),
            _ => None,
        })
        .collect();
    live.staged_changes
        .iter()
        .filter(|line| {
            let config = line
                .trim_start_matches(['-', '+'])
                .split('.')
                .next()
                .unwrap_or_default();
            committed.contains(&config)
        })
        .map(|line| line.split('=').next().unwrap_or(line).to_string())
        .collect()
}

fn sq(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

fn check(description: String, command: String) -> VerificationCheck {
    VerificationCheck {
        description,
        command,
        expect_contains: "ok".into(),
    }
}

fn uci_check(key: &str, expected: &str) -> VerificationCheck {
    check(
        format!("{key} is set"),
        format!(
            "test \"$(uci -q get {})\" = {} && echo ok",
            sq(key),
            sq(expected)
        ),
    )
}

fn absent_check(key: &str) -> VerificationCheck {
    check(
        format!("{key} does not exist"),
        format!("! uci -q get {} >/dev/null 2>&1 && echo ok", sq(key)),
    )
}

fn secret_check(key: &str, reference: &SecretRef) -> VerificationCheck {
    check(
        format!("{key} carries secret {reference}"),
        format!(
            "test \"$(uci -q get {} | tr -d '\\n' | sha256sum | cut -d' ' -f1)\" = {} && echo ok",
            sq(key),
            sq(&format!("{DIGEST_PLACEHOLDER}{}", reference.as_uri()))
        ),
    )
}

fn package_check(name: &str) -> VerificationCheck {
    check(
        format!("package {name} is installed"),
        format!(
            "if command -v apk >/dev/null 2>&1; then apk info -e {} >/dev/null 2>&1; \
             else [ -n \"$(opkg list-installed {} 2>/dev/null)\" ]; fi && echo ok",
            sq(name),
            sq(name)
        ),
    )
}

fn service_check(name: &str, state: &str, wanted: bool) -> VerificationCheck {
    check(
        format!("service {name} is {}", if wanted { "on" } else { "off" }),
        format!(
            "{}'/etc/init.d/{name}' {state} >/dev/null 2>&1 && echo ok",
            if wanted { "" } else { "! " }
        ),
    )
}

fn hidden(option: &str) -> bool {
    let option = option.to_ascii_lowercase();
    SECRET_LIKE.iter().any(|word| option.contains(word))
}

/// A declared or live value as it may be carried out of the compiler.
///
/// This is the redaction rule `detail` has always applied, made into
/// something a caller can read (#1405): a value is carried only when its
/// option is not secret-like, a secret reference is never a value, and
/// "not there" and "not read" are states of their own — never strings a
/// caller could mistake for a value. The option items of [`DriftItem`]
/// render their `detail` FROM these, so the line a human reads and the two
/// a caller reads cannot disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown {
    /// The option is not there.
    Absent,
    /// There, and not shown: the option's name is secret-like. Never the
    /// value — and never a digest of it either, since a digest of a
    /// passphrase can be checked offline.
    Hidden,
    /// Declared as a reference to a secret: never a value, by construction.
    Secret,
    /// There, and not read: nothing compared it.
    Unknown,
    /// There, as this scalar.
    Value(String),
    /// There, as this list.
    List(Vec<String>),
}

impl fmt::Display for Shown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => f.write_str("absent"),
            Self::Hidden => f.write_str("<hidden>"),
            Self::Secret => f.write_str("a secret"),
            Self::Unknown => f.write_str("not compared"),
            Self::Value(text) => write!(f, "`{text}`"),
            Self::List(items) => write!(f, "list [`{}`]", items.join(" ")),
        }
    }
}

impl Shown {
    /// What the device has for an option, on the rule above.
    fn of_live(value: Option<&LiveValue>, secret_like: bool) -> Self {
        match (value, secret_like) {
            (None, _) => Self::Absent,
            (Some(_), true) => Self::Hidden,
            (Some(LiveValue::Scalar(text)), false) => Self::Value(text.clone()),
            (Some(LiveValue::List(items)), false) => Self::List(items.clone()),
        }
    }

    /// What the profile declares for an option, on the rule above.
    fn of_declared(value: &ProfileValue, secret_like: bool) -> Self {
        match value {
            ProfileValue::Secret(_) => Self::Secret,
            _ if secret_like => Self::Hidden,
            ProfileValue::Scalar(text) => Self::Value(text.clone()),
            ProfileValue::List(items) => Self::List(items.clone()),
        }
    }
}

fn offline_kind(live: Option<&LiveState>, unexpected: bool) -> DriftKind {
    match live {
        None => DriftKind::Unverified,
        Some(_) if unexpected => DriftKind::Unexpected,
        Some(_) => DriftKind::Missing,
    }
}

fn literal_options(section: &UciSection) -> Vec<(String, UciValue)> {
    section
        .options
        .iter()
        .filter_map(|(option, value)| match value {
            ProfileValue::Scalar(text) => Some((option.clone(), UciValue::Literal(text.clone()))),
            ProfileValue::Secret(reference) => {
                Some((option.clone(), UciValue::Literal(reference.as_uri())))
            }
            ProfileValue::List(_) => None,
        })
        .collect()
}

fn list_ops(section: &UciSection, option: &str, items: &[String]) -> Vec<PlanOp> {
    items
        .iter()
        .map(|item| PlanOp::UciAddList {
            config: section.config.clone(),
            section: section.section.clone(),
            option: option.to_string(),
            value: item.clone(),
        })
        .collect()
}

/// The whole declared content of one section, as ops that converge on it
/// from any state, each paired with its check.
/// A whole declared section, set from any starting state: the type and
/// its scalar and secret options in one op, the lists delete-then-append.
/// Secret options are resolved when a store is given; without one (an
/// offline render) their placeholders stay in the plan.
fn full_section(
    section: &UciSection,
    secrets: Option<&dyn SecretStore>,
    offline: bool,
    out: &mut Builder,
) -> (Vec<PlanOp>, Vec<VerificationCheck>) {
    let mut ops = Vec::new();
    let mut checks = Vec::new();
    let scalars = literal_options(section);
    if let Some(section_type) = &section.section_type {
        ops.push(PlanOp::SetUciSection {
            config: section.config.clone(),
            section: section.section.clone(),
            section_type: section_type.clone(),
            options: scalars,
        });
        checks.push(uci_check(
            &format!("{}.{}", section.config, section.section),
            section_type,
        ));
    } else if !scalars.is_empty() {
        ops.push(PlanOp::SetUciOptions {
            config: section.config.clone(),
            section: section.section.clone(),
            options: scalars,
        });
    }
    for (option, value) in &section.options {
        let key = format!("{}.{}.{}", section.config, section.section, option);
        match value {
            ProfileValue::Scalar(text) => checks.push(uci_check(&key, text)),
            // the section is new: the option is absent, so there is no
            // digest to compare — only the secret to resolve
            ProfileValue::Secret(reference) => {
                resolve_secret(&key, reference, secrets, offline, out);
                checks.push(secret_check(&key, reference));
            }
            ProfileValue::List(items) => {
                // delete first, so re-appending never duplicates items
                ops.push(PlanOp::UciDeleteOption {
                    config: section.config.clone(),
                    section: section.section.clone(),
                    option: option.clone(),
                });
                ops.extend(list_ops(section, option, items));
                checks.push(uci_check(&key, &items.join(" ")));
            }
        }
    }
    (ops, checks)
}

/// Resolve one declared secret for the plan. Returns whether it resolved;
/// a failure is reported in `unresolved` and nothing is guessed. Without a
/// store, an offline render keeps its placeholders silently (that is what
/// an offline render is) and a live comparison reports the gap.
fn resolve_secret(
    key: &str,
    reference: &SecretRef,
    secrets: Option<&dyn SecretStore>,
    offline: bool,
    out: &mut Builder,
) -> bool {
    let Some(store) = secrets else {
        if !offline {
            out.unresolved
                .push(format!("{key}: {reference} (no secret store was given)"));
        }
        return false;
    };
    match store.resolve(reference) {
        Ok(secret) => {
            out.resolved.insert(reference.as_uri(), secret);
            true
        }
        Err(why) => {
            out.unresolved.push(format!("{key}: {reference} ({why})"));
            false
        }
    }
}

#[derive(Default)]
struct Builder {
    ops: Vec<PlanOp>,
    checks: Vec<VerificationCheck>,
    drift: Vec<DriftItem>,
    declared: usize,
    unresolved: Vec<String>,
    resolved: BTreeMap<String, Secret>,
    touched: Vec<String>,
}

impl Builder {
    /// A drift item with no op of its own: the ops are emitted elsewhere,
    /// in the order the device needs.
    fn report(&mut self, target: String, kind: DriftKind, detail: &str) {
        self.drift.push(DriftItem {
            target,
            kind,
            detail: detail.into(),
            declared: None,
            live: None,
        });
    }

    fn change(
        &mut self,
        target: String,
        kind: DriftKind,
        detail: String,
        ops: Vec<PlanOp>,
        checks: Vec<VerificationCheck>,
    ) {
        self.drift.push(DriftItem {
            target,
            kind,
            detail,
            declared: None,
            live: None,
        });
        self.ops.extend(ops);
        self.checks.extend(checks);
    }

    /// A declared option that is not what the device has. `detail` is
    /// rendered FROM the two values, so the line a human reads and the two
    /// a caller reads cannot disagree. Absent on the device is `missing`;
    /// anything else is `different`.
    fn option(
        &mut self,
        target: String,
        live: Shown,
        declared: Shown,
        ops: Vec<PlanOp>,
        checks: Vec<VerificationCheck>,
    ) {
        let kind = if live == Shown::Absent {
            DriftKind::Missing
        } else {
            DriftKind::Different
        };
        self.change(
            target,
            kind,
            format!("live {live}; declared {declared}"),
            ops,
            checks,
        );
        if let Some(item) = self.drift.last_mut() {
            item.declared = Some(declared);
            item.live = Some(live);
        }
    }

    /// An option declared as a secret reference: compared by digest, and
    /// nothing of either value is carried — `declared` is [`Shown::Secret`],
    /// and what the device has is only said to be there or not.
    fn option_secret(
        &mut self,
        target: String,
        kind: DriftKind,
        live: Shown,
        detail: &str,
        ops: Vec<PlanOp>,
        checks: Vec<VerificationCheck>,
    ) {
        self.change(target, kind, detail.into(), ops, checks);
        if let Some(item) = self.drift.last_mut() {
            item.declared = Some(Shown::Secret);
            item.live = Some(live);
        }
    }

    fn touch(&mut self, config: &str) {
        if !self.touched.iter().any(|seen| seen == config) {
            self.touched.push(config.to_string());
        }
    }
}

fn compile_packages(state: &StateBlock, live: Option<&LiveState>, out: &mut Builder) {
    for name in &state.packages {
        out.declared += 1;
        if live.is_some_and(|live| live.packages.contains(name)) {
            continue;
        }
        out.change(
            format!("package {name}"),
            offline_kind(live, false),
            match live {
                Some(_) => "not installed".into(),
                None => "installed state unknown".into(),
            },
            vec![PlanOp::EnsurePackage { name: name.clone() }],
            vec![package_check(name)],
        );
    }
}

fn set_option(section: &UciSection, option: &str, literal: UciValue) -> PlanOp {
    PlanOp::SetUciOptions {
        config: section.config.clone(),
        section: section.section.clone(),
        options: vec![(option.to_string(), literal)],
    }
}

fn delete_option(section: &UciSection, option: &str) -> PlanOp {
    PlanOp::UciDeleteOption {
        config: section.config.clone(),
        section: section.section.clone(),
        option: option.to_string(),
    }
}

/// Compare one declared option of an EXISTING section against the device.
fn compile_option(
    section: &UciSection,
    option: &str,
    value: &ProfileValue,
    current: &LiveSection,
    live: &LiveState,
    secrets: Option<&dyn SecretStore>,
    out: &mut Builder,
) {
    let key = format!("{}.{}.{}", section.config, section.section, option);
    let live_value = current
        .options
        .iter()
        .find(|(name, _)| name == option)
        .map(|(_, value)| value);
    let secret_like = hidden(option);
    match value {
        ProfileValue::Scalar(text) => {
            if matches!(live_value, Some(LiveValue::Scalar(have)) if have == text) {
                return;
            }
            // a scalar can replace a scalar in place; over a list it has
            // to delete first or the list survives `uci set`
            let mut ops = Vec::new();
            if matches!(live_value, Some(LiveValue::List(_))) {
                ops.push(delete_option(section, option));
            }
            ops.push(set_option(section, option, UciValue::Literal(text.clone())));
            out.option(
                key.clone(),
                Shown::of_live(live_value, secret_like),
                Shown::of_declared(value, secret_like),
                ops,
                vec![uci_check(&key, text)],
            );
        }
        ProfileValue::List(items) => {
            if matches!(live_value, Some(LiveValue::List(have)) if have == items) {
                return;
            }
            let mut ops = Vec::new();
            if live_value.is_some() {
                ops.push(delete_option(section, option));
            }
            ops.extend(list_ops(section, option, items));
            out.option(
                key.clone(),
                Shown::of_live(live_value, secret_like),
                Shown::of_declared(value, secret_like),
                ops,
                vec![uci_check(&key, &items.join(" "))],
            );
        }
        ProfileValue::Secret(reference) => {
            let Some(store) = secrets else {
                // no store to ask: plan the set, report it unresolved
                out.unresolved
                    .push(format!("{key}: {reference} (no secret store was given)"));
                out.option_secret(
                    key.clone(),
                    DriftKind::Unverified,
                    Shown::Unknown,
                    "not compared (no secret store)",
                    vec![set_option(
                        section,
                        option,
                        UciValue::Literal(reference.as_uri()),
                    )],
                    vec![secret_check(&key, reference)],
                );
                return;
            };
            let secret = match store.resolve(reference) {
                Ok(secret) => secret,
                Err(why) => {
                    out.unresolved.push(format!("{key}: {reference} ({why})"));
                    return;
                }
            };
            let digest = secret.sha256_hex();
            out.resolved.insert(reference.as_uri(), secret);
            let have = live.digests.get(&key).cloned().flatten();
            if have.as_deref() == Some(digest.as_str()) {
                return;
            }
            let (kind, live, detail) = match &have {
                None => (
                    DriftKind::Missing,
                    Shown::Absent,
                    "option absent; declared a secret",
                ),
                Some(_) => (
                    DriftKind::Different,
                    Shown::Hidden,
                    "digest differs from the secret's",
                ),
            };
            let proof = secret_check(&key, reference);
            out.option_secret(
                key,
                kind,
                live,
                detail,
                vec![set_option(
                    section,
                    option,
                    UciValue::Literal(reference.as_uri()),
                )],
                vec![proof],
            );
        }
    }
}

fn compile_uci(
    state: &StateBlock,
    live: Option<&LiveState>,
    secrets: Option<&dyn SecretStore>,
    out: &mut Builder,
) -> Result<(), CompileError> {
    for section in &state.uci {
        let target = format!("{}.{}", section.config, section.section);
        let current = live.and_then(|live| live.section(&section.config, &section.section));
        match (live, current) {
            // offline: the whole declared section, from any starting state
            (None, _) => {
                out.declared += usize::from(section.section_type.is_some()) + section.options.len();
                // a store (the envelope builder) resolves the secrets;
                // the offline render passes none, so its placeholders stay
                let (ops, checks) = full_section(section, secrets, true, out);
                let declares_something = !ops.is_empty();
                out.change(
                    target,
                    DriftKind::Unverified,
                    format!("{} declared option(s), not compared", section.options.len()),
                    ops,
                    checks,
                );
                // a section that declares no type and no option only
                // asserts that it exists: nothing to write, so nothing
                // to commit (an empty commit would be an op without a proof)
                if declares_something {
                    out.touch(&section.config);
                }
            }
            (Some(_), None) => {
                let Some(section_type) = &section.section_type else {
                    return Err(CompileError::Conflict(format!(
                        "{target} does not exist on the device and declares no section_type to \
                         create it — add section_type, or name a section the device has"
                    )));
                };
                out.declared += 1 + section.options.len();
                let (ops, checks) = full_section(section, secrets, false, out);
                out.change(
                    target,
                    DriftKind::Missing,
                    format!(
                        "section absent; create as `{section_type}` with {} option(s)",
                        section.options.len()
                    ),
                    ops,
                    checks,
                );
                out.touch(&section.config);
            }
            (Some(live), Some(current)) => {
                if let Some(section_type) = &section.section_type {
                    out.declared += 1;
                    if section_type != &current.section_type {
                        return Err(CompileError::Conflict(format!(
                            "{target} exists on the device as `{}` but the profile declares it \
                             `{section_type}` — remove it first (uci_absent) or use another \
                             section name",
                            current.section_type
                        )));
                    }
                }
                let mut touched = false;
                for (option, value) in &section.options {
                    out.declared += 1;
                    let before = out.ops.len();
                    compile_option(section, option, value, current, live, secrets, out);
                    touched |= out.ops.len() != before;
                }
                if touched {
                    out.touch(&section.config);
                }
            }
        }
    }
    Ok(())
}

fn compile_absent(state: &StateBlock, live: Option<&LiveState>, out: &mut Builder) {
    // A deletion is only reported against a live state's word that the
    // target is there; an offline render plans every declared deletion.
    let section_deletions: Vec<(String, String)> = state
        .uci_absent
        .sections
        .iter()
        .filter_map(|reference| parse_section_ref(reference))
        .filter(|(config, section)| live.is_none_or(|live| live.section(config, section).is_some()))
        .map(|(config, section)| (config.to_string(), section.to_string()))
        .collect();
    let option_deletions: Vec<(String, String, String)> = state
        .uci_absent
        .options
        .iter()
        .filter_map(|reference| parse_option_ref(reference))
        .filter(|(config, section, option)| {
            live.is_none_or(|live| {
                live.section(config, section)
                    .is_some_and(|current| current.options.iter().any(|(name, _)| name == option))
            })
        })
        .map(|(config, section, option)| {
            (config.to_string(), section.to_string(), option.to_string())
        })
        .collect();

    // the report follows the profile: sections, then options
    out.declared += state.uci_absent.sections.len() + state.uci_absent.options.len();
    for (config, section) in &section_deletions {
        out.report(
            format!("{config}.{section}"),
            offline_kind(live, true),
            "section exists; declared absent",
        );
    }
    for (config, section, option) in &option_deletions {
        out.report(
            format!("{config}.{section}.{option}"),
            offline_kind(live, true),
            "option exists; declared absent",
        );
    }
    // the ops do not: every option deletion runs before any section
    // deletion, because deleting a section moves every `@type[index]`
    // after it — and an option reference may be positional
    for (config, section, option) in &option_deletions {
        out.ops.push(PlanOp::UciDeleteOption {
            config: config.clone(),
            section: section.clone(),
            option: option.clone(),
        });
        out.checks
            .push(absent_check(&format!("{config}.{section}.{option}")));
        out.touch(config);
    }
    for (config, section) in &section_deletions {
        out.ops.push(PlanOp::DeleteUciSection {
            config: config.clone(),
            section: section.clone(),
        });
        out.checks
            .push(absent_check(&format!("{config}.{section}")));
        out.touch(config);
    }
}
fn service_change(
    name: &str,
    state_word: &str,
    wanted: bool,
    have: Option<bool>,
    on: ServiceAction,
    off: ServiceAction,
    out: &mut Builder,
) {
    if have == Some(wanted) {
        return;
    }
    let (kind, detail) = match have {
        None => (DriftKind::Unverified, format!("{state_word} state unknown")),
        Some(true) => (
            DriftKind::Unexpected,
            format!("{state_word} on the device; declared off"),
        ),
        Some(false) => (
            DriftKind::Missing,
            format!("{state_word} off on the device; declared on"),
        ),
    };
    out.change(
        format!("service {name} {state_word}"),
        kind,
        detail,
        vec![PlanOp::Service {
            name: name.to_string(),
            action: if wanted { on } else { off },
        }],
        vec![service_check(name, state_word, wanted)],
    );
}

fn compile_services(
    state: &StateBlock,
    live: Option<&LiveState>,
    out: &mut Builder,
) -> Result<(), CompileError> {
    for service in &state.services {
        let name = service.name.as_str();
        let current = match live {
            Some(live) if !live.init_scripts.contains(name) => {
                // the init script is absent pre-install: bootstrap-able
                // only when this profile installs the same-named package
                // first (packages compile before services, and the
                // service op itself fails under `set -e` if the script
                // is still missing after installation)
                if !state.packages.iter().any(|package| package == name) {
                    return Err(CompileError::Conflict(format!(
                        "service {name} is declared but the device has no /etc/init.d/{name}"
                    )));
                }
                None
            }
            Some(live) => live.services.get(name),
            None => None,
        };
        if let Some(wanted) = service.enabled {
            out.declared += 1;
            service_change(
                name,
                "enabled",
                wanted,
                current.map(|current| current.enabled),
                ServiceAction::Enable,
                ServiceAction::Disable,
                out,
            );
        }
        if let Some(wanted) = service.running {
            out.declared += 1;
            service_change(
                name,
                "running",
                wanted,
                current.map(|current| current.running),
                ServiceAction::Start,
                ServiceAction::Stop,
                out,
            );
        }
    }
    Ok(())
}

fn compile_hooks(
    profile: &DesiredProfile,
    live: Option<&LiveState>,
    touched: &[String],
    warnings: &mut Vec<String>,
    out: &mut Builder,
) -> Result<(), CompileError> {
    if touched.is_empty() {
        return Ok(());
    }
    for name in &profile.state.hooks.services {
        if live.is_some_and(|live| !live.init_scripts.contains(name))
            && !profile.state.packages.iter().any(|package| package == name)
        {
            return Err(CompileError::Conflict(format!(
                "hooks name service {name} but the device has no /etc/init.d/{name}"
            )));
        }
        if CHANNEL_HOOKS.contains(&name.as_str()) {
            // `network` reloads arm the network deadman (the snapshot +
            // revert timer); dropbear/firewall reloads do not
            warnings.push(if name == "network" {
                "reloading `network` can move or sever the management channel; the plan arms \
                 the network deadman for it — cancel the timer once the new state is verified"
                    .to_string()
            } else {
                format!(
                    "reloading `{name}` can move or sever the management channel; this plan \
                     arms no deadman — check its rollback limits before applying"
                )
            });
        }
        out.ops.push(PlanOp::Service {
            name: name.clone(),
            action: ServiceAction::Reload,
        });
    }
    if profile.state.hooks.wifi {
        out.ops.push(PlanOp::Shell {
            command: "wifi reload".into(),
        });
    }
    Ok(())
}

/// Compile a profile against a device.
///
/// With `live`, the result is the delta between the device and the
/// profile; without it, the full plan. `secrets` resolves secret
/// references for the comparison (and for
/// [`Compiled::instantiate`]); pass `None` for an offline render.
///
/// A version below the minimum supported release (25.12.7), or one that
/// names no stable release, fails the gate like a missing capability — as
/// the species' record when it is the model's own line
/// (`conwrt_core::plan::unsupported_model_label`: `profile` has no
/// `--version`, so the override is the door it names), as any release when
/// it is what the device reports — unless `CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1`
/// is set, and then the warning is the plan's. [`compile_with`] takes the
/// override as a value; this wrapper's is the only environment read.
///
/// # Errors
///
/// [`CompileError::Unsupported`] when the device or model fails a profile
/// gate or the minimum supported release, [`CompileError::Conflict`] when
/// the profile contradicts the device, [`CompileError::LiveState`] when the
/// live state is incomplete.
pub fn compile(
    profile: &DesiredProfile,
    live: Option<&LiveState>,
    device: &DeviceState,
    model: &DeviceModel,
    secrets: Option<&dyn SecretStore>,
) -> Result<Compiled, CompileError> {
    compile_with(
        profile,
        live,
        device,
        model,
        secrets,
        conwrt_core::plan::unsupported_openwrt_allowed(),
    )
}

/// [`compile`] with the override supplied by the caller: `true` stands for
/// `CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1` set.
pub fn compile_with(
    profile: &DesiredProfile,
    live: Option<&LiveState>,
    device: &DeviceState,
    model: &DeviceModel,
    secrets: Option<&dyn SecretStore>,
    allow_unsupported: bool,
) -> Result<Compiled, CompileError> {
    let unsupported_warning = gate(profile, device, model, live, allow_unsupported)?;
    if let Some(live) = live {
        if !live.parse_errors.is_empty() {
            return Err(CompileError::LiveState(format!(
                "the device state could not be read completely: {}",
                live.parse_errors.join("; ")
            )));
        }
    }

    let state = &profile.state;
    let mut out = Builder::default();
    let mut warnings = Vec::new();

    compile_packages(state, live, &mut out);
    compile_uci(state, live, secrets, &mut out)?;
    compile_absent(state, live, &mut out);
    let touched = out.touched.clone();
    for config in &touched {
        out.ops.push(PlanOp::CommitUci {
            config: config.clone(),
        });
    }
    compile_services(state, live, &mut out)?;
    compile_hooks(profile, live, &touched, &mut warnings, &mut out)?;
    warnings.extend(unsupported_warning);

    if live.is_none() {
        for section in &state.uci {
            if section.section.starts_with('@') {
                warnings.push(format!(
                    "{}.{} is matched by position: this plan does not create it, and applies \
                     wherever that position is on the device — compare against a live state \
                     (check) before applying",
                    section.config, section.section
                ));
            }
        }
    }
    if let Some(live) = live {
        if !live.staged_changes.is_empty() {
            warnings.push(format!(
                "{} staged uci change(s) are pending on the device; the live view is the merged one, \
                 and committing their config would keep them for good — commit or revert them first",
                live.staged_changes.len()
            ));
        }
    }

    // the pairing is the contract: every op is provable, every proof has
    // an op
    debug_assert_eq!(out.ops.is_empty(), out.checks.is_empty());

    Ok(Compiled {
        profile_id: format!("{}:{}", crate::desired::SCHEMA_VERSION, profile.id),
        plan: Plan {
            profile_id: format!("{}:{}", crate::desired::SCHEMA_VERSION, profile.id),
            model_id: model.id.clone(),
            ops: out.ops,
            verification: out.checks,
            warnings,
        },
        drift: out.drift,
        declared: out.declared,
        unresolved: out.unresolved,
        resolved: out.resolved,
    })
}
