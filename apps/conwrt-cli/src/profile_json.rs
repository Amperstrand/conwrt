//! `conwrt profile check --json`: the verdict in stable keys (#1357).
//!
//! One object on stdout. The text output is unchanged without the flag
//! and the exit codes are the same with it; the object repeats the code
//! in `exit` for a caller that can only capture output.
//!
//! Every key is always present. A value is `null` when the run could not
//! know it — a refusal before the device was read leaves `drift` null,
//! not empty, because "not compared" and "compared, nothing differs" are
//! different answers. A harness that must refuse to stage anything on a
//! unit that is not in its declared state can read `verdict` and name
//! the reason from `refusal.kind`, where today it could only parse prose
//! or trust one exit bit (`Staged`, `BoardMismatch`, `NotOpenWrt` and a
//! plain difference are all 1).
//!
//! Nothing here can carry a secret value: a drift entry carries the
//! compiler's redacted `detail` line and — for an option — the declared and
//! the live value under the compiler's own rule ([`Shown`]: a value only
//! for an option that is not secret-like; never a digest), a staged change
//! is named by config with a line count (a staged value is device data and
//! may be a credential), and the plan is the redacted one.
//!
//! `layers` is the state verdict of ADR-0018 on both layers, in its four
//! names — `declared`, `differs`, `refused`, `unknown` — where `verdict`
//! keeps the v1 five (`error` is v1's word for a run that could not read,
//! which the ADR calls `unknown`). The config layer is the profile this run
//! compared. The boot layer asks whether the unit is `fresh` — OpenWrt from
//! the model's pinned image — and names `initramfs` when the root runs from
//! RAM; nothing of it is guessed, a fact the run did not read is `unknown`
//! with the missing read named (`conwrt_core::boot`).
//!
//! A test pins the keys ([`KEYS`] and the nested ones): a removed key
//! fails it by name, and an added one has to be added there on purpose.

use std::collections::BTreeMap;

use conwrt_core::boot::{self, BootEvidence, BootState, DeclaredBoot, LayerVerdict};
use conwrt_core::fingerprint::OpenwrtRelease;
use conwrt_core::plan::{Plan, PlanOp};
use conwrt_local_std::profile::{ProfileInspection, ProfileRunError};
use conwrt_profiles::{DriftItem, LiveState, Shown, bssid::BssidCheck};
use serde_json::{Value, json};

/// The name of this shape, in every object, so a reader can tell what it
/// is looking at. Additive changes keep the name; a removed key or a
/// changed meaning takes a new one.
pub(crate) const SCHEMA: &str = "conwrt.profile-check.v1";

/// The top-level keys. A test pins them. `layers` was added on purpose
/// (ADR-0018, roadmap S2): additive, so the schema name stays.
#[cfg(test)]
pub(crate) const KEYS: [&str; 10] = [
    "schema",
    "verdict",
    "layers",
    "refusal",
    "drift",
    "host_key",
    "staged",
    "would_arm_deadman",
    "bssid",
    "exit",
];

/// What the device presented, and on what basis it was trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostKey {
    /// The fingerprint, as `conwrt fingerprint` prints it.
    pub fingerprint: String,
    /// `pinned` (a `--trust-host-key` the device had to present),
    /// `learned` (accepted on first use by `--learn-host-key`), or
    /// `stored` (matched a key already in the store).
    pub trust: &'static str,
}

/// One declared item that is not in its declared state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DriftEntry {
    /// `config.section.option`, `config.section`, `package <name>`…
    pub target: String,
    /// `missing`, `different`, `unexpected` or `unverified`.
    pub kind: String,
    /// The compiler's one line for humans. The live value of a
    /// secret-like option is not in it.
    pub detail: String,
    /// For an option: what the profile declares, and what the device has —
    /// each under the compiler's rule, the one `detail` is written by.
    /// `None` for an item that is not an option (a package, a service, a
    /// section); `null` in the object (#1405).
    pub declared: Option<Shown>,
    /// See [`Self::declared`].
    pub live: Option<Shown>,
}

impl From<&DriftItem> for DriftEntry {
    fn from(item: &DriftItem) -> Self {
        Self {
            target: item.target.clone(),
            kind: item.kind.to_string(),
            detail: item.detail.clone(),
            declared: item.declared.clone(),
            live: item.live.clone(),
        }
    }
}

/// One declared or live value as a caller reads it (#1405). `state` says
/// whether there is anything to read: only `value` and `list` carry one;
/// `hidden`, `secret`, `absent` and `unknown` never do — so a caller that
/// switches on `state` can never be handed a credential.
pub(crate) fn shown(value: &Shown) -> Value {
    match value {
        Shown::Absent => json!({ "state": "absent" }),
        Shown::Hidden => json!({ "state": "hidden" }),
        Shown::Secret => json!({ "state": "secret" }),
        Shown::Unknown => json!({ "state": "unknown" }),
        Shown::Value(text) => json!({ "state": "value", "value": text }),
        Shown::List(items) => json!({ "state": "list", "value": items }),
    }
}

/// One config `uci changes` holds staged changes for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StagedConfig {
    /// The config name (`network`, `wireless`…). Never the value.
    pub config: String,
    /// How many staged lines.
    pub lines: usize,
    /// Whether an apply of this plan would commit them: `uci commit
    /// <config>` writes the WHOLE staging delta of that config.
    pub would_commit: bool,
}

/// The BSSID report (#1278) in one word and its reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BssidSummary {
    /// `ok` (every comparison made, nothing found), `finding`, or
    /// `not_checked` (a comparison could not be made — the reasons list
    /// them).
    pub status: &'static str,
    /// What was found, one line each.
    pub findings: Vec<String>,
    /// Why the check is incomplete, one line each.
    pub not_checked: Vec<String>,
}

/// The state verdict on both layers (ADR-0018): the config layer is the
/// profile this run compared; the boot layer is what the unit boots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Layers {
    /// The profile against the device.
    pub config: LayerVerdict,
    /// `fresh` for the model, or another of the six names.
    pub boot: LayerVerdict,
}

/// The report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Report {
    /// `declared`, `differs`, `refused` or `error`.
    pub verdict: &'static str,
    /// Both layers in the ADR's four names.
    pub layers: Layers,
    /// Which refusal or failure, and its message; `None` when the device
    /// was compared.
    pub refusal: Option<(&'static str, String)>,
    pub drift: Option<Vec<DriftEntry>>,
    pub host_key: Option<HostKey>,
    pub staged: Option<Vec<StagedConfig>>,
    pub would_arm_deadman: Option<bool>,
    /// `None` when the profile declares no AP interface (#1278: nothing
    /// to report).
    pub bssid: Option<BssidSummary>,
    /// The code the command exits with — the same one with or without
    /// `--json`.
    pub exit: u8,
}

/// One layer's verdict as the caller reads it: the verdict, the state that
/// was read (the config layer names none — its drift list does), the reason.
fn layer(verdict: &LayerVerdict) -> Value {
    json!({
        "verdict": verdict.verdict,
        "observed": verdict.observed.map(|state| state.as_str()),
        "reason": verdict.reason,
    })
}

impl Report {
    /// The object, with every key present.
    #[must_use]
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "schema": SCHEMA,
            "verdict": self.verdict,
            "layers": {
                "config": layer(&self.layers.config),
                "boot": layer(&self.layers.boot),
            },
            "refusal": self.refusal.as_ref().map(|(kind, message)| {
                json!({ "kind": kind, "message": message })
            }),
            "drift": self.drift.as_ref().map(|items| {
                items
                    .iter()
                    .map(|item| {
                        json!({
                            "target": item.target,
                            "kind": item.kind,
                            "detail": item.detail,
                            "declared": item.declared.as_ref().map(shown),
                            "live": item.live.as_ref().map(shown),
                        })
                    })
                    .collect::<Vec<_>>()
            }),
            "host_key": self.host_key.as_ref().map(|key| {
                json!({ "fingerprint": key.fingerprint, "trust": key.trust })
            }),
            "staged": self.staged.as_ref().map(|items| {
                items
                    .iter()
                    .map(|item| {
                        json!({
                            "config": item.config,
                            "lines": item.lines,
                            "would_commit": item.would_commit,
                        })
                    })
                    .collect::<Vec<_>>()
            }),
            "would_arm_deadman": self.would_arm_deadman,
            "bssid": self.bssid.as_ref().map(|summary| {
                json!({
                    "status": summary.status,
                    "findings": summary.findings,
                    "not_checked": summary.not_checked,
                })
            }),
            "exit": self.exit,
        })
    }
}

/// Which refusal or failure, by the `ProfileRunError` variant.
#[must_use]
pub(crate) fn kind_of(error: &ProfileRunError) -> &'static str {
    match error {
        // could not run
        ProfileRunError::Transport(_) => "transport",
        ProfileRunError::Collector(_) => "collector",
        ProfileRunError::ReleaseDisagreement { .. } => "release_disagreement",
        // refused
        ProfileRunError::NotOpenWrt { .. } => "not_openwrt",
        ProfileRunError::BoardMismatch { .. } => "board_mismatch",
        ProfileRunError::ModelMismatch { .. } => "model_mismatch",
        ProfileRunError::Compile(_) => "compile",
        ProfileRunError::Unresolved { .. } => "unresolved",
        ProfileRunError::Staged { .. } => "staged",
        ProfileRunError::Placeholders(_) => "placeholders",
        ProfileRunError::Apply(_) => "apply",
    }
}

/// A run that did not get to compare the device: the refusal or the
/// failure on its own. `exit` is 2 for a failure to run and 1 for a
/// refusal — the same code the command exits with.
///
/// On the layers: a failure to run is `unknown` on both (nothing was
/// read); a refusal is `refused` on the config layer, and on the boot
/// layer only for a board mismatch — the one refusal that read the unit
/// and could have named its state. Every other refusal leaves the boot
/// layer `unknown`: the unit was not read enough to name it.
#[must_use]
pub(crate) fn not_compared(
    host_key: Option<HostKey>,
    kind: &'static str,
    message: String,
    exit: u8,
) -> Report {
    let verdict = if exit == 2 { "error" } else { "refused" };
    let reason = Some(format!("{kind}: {message}"));
    let config_layer = LayerVerdict {
        verdict: if exit == 2 {
            boot::UNKNOWN
        } else {
            boot::REFUSED
        },
        observed: None,
        reason: reason.clone(),
    };
    let boot_layer_verdict = LayerVerdict {
        verdict: if kind == "board_mismatch" {
            boot::REFUSED
        } else {
            boot::UNKNOWN
        },
        observed: None,
        reason,
    };
    Report {
        verdict,
        layers: Layers {
            config: config_layer,
            boot: boot_layer_verdict,
        },
        refusal: Some((kind, message)),
        drift: None,
        host_key,
        staged: None,
        would_arm_deadman: None,
        bssid: None,
        exit,
    }
}

/// The report for a run that stopped on `error` before the device was
/// compared.
#[must_use]
pub(crate) fn for_error(error: &ProfileRunError, host_key: Option<HostKey>, exit: u8) -> Report {
    not_compared(host_key, kind_of(error), error.to_string(), exit)
}

/// The report for a device that was read and compared, with no pinned
/// release on the boot layer. The tests pin this form; the command itself
/// always has the model and passes its pin ([`for_inspection_with_boot`]).
#[cfg(test)]
#[must_use]
pub(crate) fn for_inspection(
    look: &ProfileInspection,
    host_key: HostKey,
    bssid: Option<BssidSummary>,
    exit: u8,
) -> Report {
    for_inspection_with_boot(look, host_key, bssid, exit, None)
}

/// The report for a device that was read and compared.
///
/// `exit` is the code the text path exits with: 0 when nothing differs
/// and nothing is unresolved, 1 otherwise. The verdict follows that rule
/// exactly — an unresolved secret reference is a refusal (an apply would
/// send nothing), and it outranks the drift listed beside it.
///
/// `pinned_release` is the model's pinned release as the declared value of
/// the boot layer (`model.openwrt.release`, when the model has one): a unit
/// in `fresh` on another release then `differs`.
#[must_use]
pub(crate) fn for_inspection_with_boot(
    look: &ProfileInspection,
    host_key: HostKey,
    bssid: Option<BssidSummary>,
    exit: u8,
    pinned_release: Option<&str>,
) -> Report {
    let compiled = &look.compiled;
    let refusal = (!compiled.unresolved.is_empty()).then(|| {
        (
            "unresolved",
            format!(
                "{} secret reference(s) did not resolve, so nothing would be sent to the device: {}",
                compiled.unresolved.len(),
                compiled.unresolved.join(", ")
            ),
        )
    });
    let verdict = match (refusal.is_some(), exit) {
        (true, _) => "refused",
        (false, 0) => "declared",
        (false, _) => "differs",
    };
    // the config layer is this comparison, in the ADR's names
    let config_layer = LayerVerdict {
        verdict: match verdict {
            "declared" => boot::DECLARED,
            "differs" => boot::DIFFERS,
            _ => boot::REFUSED,
        },
        observed: None,
        reason: refusal.as_ref().map(|(_, message)| message.clone()),
    };
    Report {
        verdict,
        layers: Layers {
            config: config_layer,
            boot: boot_layer(look, pinned_release),
        },
        refusal,
        drift: Some(compiled.drift.iter().map(DriftEntry::from).collect()),
        host_key: Some(host_key),
        staged: Some(staged_configs(&look.live, &compiled.plan)),
        would_arm_deadman: Some(compiled.plan.rollback_limits().deadman_armed),
        bssid,
        exit,
    }
}

/// Whether the root runs from RAM, from what the collector read of
/// `/proc/mounts`: `rootfs`, `tmpfs` and `ramfs` are RAM; any other
/// filesystem is backed by a device, so the unit is installed. An overlay
/// mounted says installed whatever the root is called. Nothing read is
/// `None` — never a guess.
fn root_on_ram(live: &LiveState) -> Option<bool> {
    match live.root_fstype.as_deref() {
        Some("rootfs" | "tmpfs" | "ramfs") => Some(true),
        Some(fs) if !fs.is_empty() => Some(false),
        _ if live.overlay_mounted == Some(true) => Some(false),
        _ => None,
    }
}

/// The firmware and boot layer as this run read it. The identity gate has
/// confirmed OpenWrt over an authenticated session, so the evidence says
/// so; what the run may not have read is where the root is, and then the
/// answer is `unknown` naming that read. Declared: `fresh`, on the pinned
/// release when there is one.
#[must_use]
fn boot_layer(look: &ProfileInspection, pinned_release: Option<&str>) -> LayerVerdict {
    let evidence = BootEvidence {
        authenticated: Some(true),
        release: Some(OpenwrtRelease {
            id: Some("OpenWrt".into()),
            release: look
                .live
                .release
                .clone()
                .or_else(|| look.identity.release.clone()),
            ..OpenwrtRelease::default()
        }),
        release_file_read: Some(true),
        root_on_ram: root_on_ram(&look.live),
        ..BootEvidence::default()
    };
    let declared = DeclaredBoot {
        state: BootState::Fresh,
        release: pinned_release.map(str::to_string),
    };
    boot::boot_verdict(&declared, &evidence)
}

/// Every config `uci changes` holds, by name and line count, and whether
/// an apply of `plan` would commit it. Only names are read off the lines:
/// the staged value is device data and may be a credential.
#[must_use]
pub(crate) fn staged_configs(live: &LiveState, plan: &Plan) -> Vec<StagedConfig> {
    let committed: Vec<&str> = plan
        .ops
        .iter()
        .filter_map(|op| match op {
            PlanOp::CommitUci { config } => Some(config.as_str()),
            _ => None,
        })
        .collect();
    // config name → (lines, would an apply commit it)
    let mut by_config: BTreeMap<String, (usize, bool)> = BTreeMap::new();
    for line in &live.staged_changes {
        // a line is `-config.section.option='old'` (the removed value) or
        // `config.section.option='new'`; a new section has no dot before
        // the `=`
        let name = line
            .trim_start_matches(['-', '+'])
            .split(['.', '='])
            .next()
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let entry = by_config.entry(name.to_string()).or_insert((0, false));
        entry.0 += 1;
        entry.1 |= committed.contains(&name);
    }
    by_config
        .into_iter()
        .map(|(config, (lines, would_commit))| StagedConfig {
            config,
            lines,
            would_commit,
        })
        .collect()
}

/// The BSSID report in the shape of the object. `None` when the profile
/// declares no AP interface: there is nothing to report, and `null` says
/// so where `ok` would claim a comparison was made.
#[must_use]
pub(crate) fn bssid_summary(check: &BssidCheck) -> Option<BssidSummary> {
    if !check.shown() {
        return None;
    }
    let status = if !check.findings.is_empty() {
        "finding"
    } else if !check.not_checked.is_empty() {
        "not_checked"
    } else {
        "ok"
    };
    Some(BssidSummary {
        status,
        findings: check.findings.iter().map(ToString::to_string).collect(),
        not_checked: check.not_checked.clone(),
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use conwrt_profiles::bssid;
    use conwrt_profiles::compile::compile;

    fn sorted(keys: &[&str]) -> Vec<String> {
        let mut keys = keys.to_vec();
        keys.sort_unstable();
        keys.iter().map(|key| (*key).to_string()).collect()
    }

    fn keys_of(value: &Value) -> Vec<String> {
        let mut keys: Vec<String> = value
            .as_object()
            .expect("an object")
            .keys()
            .cloned()
            .collect();
        keys.sort_unstable();
        keys
    }

    fn host() -> HostKey {
        HostKey {
            fingerprint: "SHA256:abc".into(),
            trust: "stored",
        }
    }

    // ---- fixtures -------------------------------------------------------

    const MODEL_ID: &str = "dlink-covr-x1860-a1";

    fn profile() -> conwrt_profiles::DesiredProfile {
        conwrt_profiles::parse_profile(&format!(
            r#"
schema_version = "profile.v1"
id = "json-report"
description = "the report's fixture"
model = "{MODEL_ID}"
packages = ["ip-bridge"]

[uci."wireless.ap"]
section_type = "wifi-iface"
ssid = "home"

[hooks]
wifi = true
"#
        ))
        .expect("a profile")
    }

    /// A model out of the repository's own corpus.
    fn model() -> conwrt_types::DeviceModel {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../models");
        let (registry, invalid) = conwrt_types::registry::ModelRegistry::load_dir(Path::new(dir))
            .expect("the repository's models load");
        assert!(invalid.is_empty(), "{invalid:?}");
        registry
            .models()
            .iter()
            .find(|model| model.id == MODEL_ID)
            .expect("the fixture model is in the corpus")
            .clone()
    }

    /// A look at a device whose state was not read: every declared item is
    /// planned, so the device differs.
    fn inspection_with(live: LiveState) -> ProfileInspection {
        ProfileInspection {
            identity: identity(),
            live,
            compiled: compile(
                &profile(),
                None,
                &conwrt_core::DeviceState::OpenWrt,
                &model(),
                None,
            )
            .expect("compiles"),
        }
    }

    /// A look at a device whose state WAS read: the delta is the comparison.
    fn inspection_of(
        profile: &conwrt_profiles::DesiredProfile,
        live: LiveState,
        secrets: Option<&dyn conwrt_profiles::SecretStore>,
    ) -> ProfileInspection {
        let compiled = compile(
            profile,
            Some(&live),
            &conwrt_core::DeviceState::OpenWrt,
            &model(),
            secrets,
        )
        .expect("compiles");
        ProfileInspection {
            identity: identity(),
            live,
            compiled,
        }
    }

    fn identity() -> conwrt_local_std::profile::DeviceIdentity {
        conwrt_local_std::profile::DeviceIdentity {
            release: Some("25.12.7".into()),
            board_name: Some("dlink,covr-x1860-a1".into()),
            hostname: Some("ap".into()),
        }
    }

    /// The fixture profile with a secret-like option beside the plain one.
    /// `key` is in the compiler's secret-like list, so its value is never
    /// carried whichever way it is declared.
    fn profile_with_a_secret_like_option(declared_as: &str) -> conwrt_profiles::DesiredProfile {
        conwrt_profiles::parse_profile(&format!(
            r#"
schema_version = "profile.v1"
id = "json-report"
description = "the report's fixture"
model = "{MODEL_ID}"
packages = ["ip-bridge"]

[uci."wireless.ap"]
section_type = "wifi-iface"
ssid = "home"
key = "{declared_as}"

[hooks]
wifi = true
"#
        ))
        .expect("a profile")
    }

    /// What the collector reads off a unit with another SSID and another key.
    const DEVICE_WITH_ANOTHER_SSID_AND_KEY: &str = "@conwrt begin\n@uci\n@config wireless\npackage wireless\n\nconfig wifi-iface 'ap'\n\x20option ssid 'elsewhere'\n\x20option key 'device-psk'\n\n@changes\n@conwrt end\n";

    /// The drift entry for one target, out of the object.
    fn entry<'a>(object: &'a Value, target: &str) -> &'a Value {
        object["drift"]
            .as_array()
            .expect("drift is a list")
            .iter()
            .find(|item| item["target"] == target)
            .unwrap_or_else(|| panic!("no drift entry for {target} in {object}"))
    }

    /// A store holding exactly one secret.
    struct OneSecret(&'static str);

    impl conwrt_profiles::SecretStore for OneSecret {
        fn resolve(
            &self,
            _reference: &conwrt_profiles::SecretRef,
        ) -> Result<conwrt_profiles::Secret, conwrt_profiles::SecretError> {
            conwrt_profiles::Secret::new(self.0.into())
        }
    }

    fn plan_committing(configs: &[&str]) -> Plan {
        Plan {
            profile_id: "profile.v1:json-report".into(),
            model_id: MODEL_ID.into(),
            ops: configs
                .iter()
                .map(|config| PlanOp::CommitUci {
                    config: (*config).to_string(),
                })
                .collect(),
            verification: Vec::new(),
            warnings: Vec::new(),
        }
    }

    // ---- the shape ------------------------------------------------------

    #[test]
    fn every_key_is_present_whatever_the_run_got_to() {
        // the least a run can know: stopped before the device was read
        let least = not_compared(None, "usage", "--ip is required".into(), 2).to_json();
        // the most: read, compared, staged changes, an AP profile
        let mut live = LiveState::parse("");
        live.staged_changes = vec!["network.lan.ipaddr='10.9.8.7'".into()];
        let most = for_inspection(
            &inspection_with(live),
            HostKey {
                fingerprint: "SHA256:abc".into(),
                trust: "pinned",
            },
            Some(BssidSummary {
                status: "not_checked",
                findings: Vec::new(),
                not_checked: vec!["no scan was given".into()],
            }),
            1,
        )
        .to_json();
        for object in [&least, &most] {
            assert_eq!(keys_of(object), sorted(&KEYS), "{object}");
            assert_eq!(object["schema"], SCHEMA);
        }
        // a run that stopped names why, and knows nothing about the device:
        // those are null, never absent and never empty
        assert_eq!(
            least["refusal"],
            json!({ "kind": "usage", "message": "--ip is required" })
        );
        for key in ["drift", "host_key", "staged", "would_arm_deadman", "bssid"] {
            assert!(least[key].is_null(), "{key} in {least}");
        }
        assert_eq!(least["verdict"], "error");
        assert_eq!(least["exit"], 2);

        // the nested keys, pinned the same way; a compared device with
        // nothing refused has no refusal at all
        assert!(most["refusal"].is_null(), "{most}");
        assert_eq!(keys_of(&least["refusal"]), sorted(&["kind", "message"]));
        assert_eq!(
            keys_of(&most["drift"][0]),
            // `declared` and `live` were added on purpose (#1405): an option
            // carries its two values, and anything else carries null for both
            sorted(&["target", "kind", "detail", "declared", "live"])
        );
        // that entry is a section, not an option: there is no value to carry
        for key in ["declared", "live"] {
            assert!(
                most["drift"][0][key].is_null(),
                "{key} in {}",
                most["drift"][0]
            );
        }
        assert_eq!(
            keys_of(&most["host_key"]),
            sorted(&["fingerprint", "trust"])
        );
        assert_eq!(
            keys_of(&most["staged"][0]),
            sorted(&["config", "lines", "would_commit"])
        );
        assert_eq!(
            keys_of(&most["bssid"]),
            sorted(&["status", "findings", "not_checked"])
        );
        // both layers, in the four names of ADR-0018, with their keys pinned
        assert_eq!(keys_of(&least["layers"]), sorted(&["config", "boot"]));
        for name in ["config", "boot"] {
            assert_eq!(
                keys_of(&least["layers"][name]),
                sorted(&["verdict", "observed", "reason"]),
                "{name} in {least}"
            );
            assert_eq!(
                keys_of(&most["layers"][name]),
                sorted(&["verdict", "observed", "reason"]),
                "{name} in {most}"
            );
        }
        // a run that stopped read nothing: unknown on both layers, the reason named
        assert_eq!(
            least["layers"]["config"],
            json!({ "verdict": "unknown", "observed": null, "reason": "usage: --ip is required" })
        );
        assert_eq!(
            least["layers"]["boot"],
            json!({ "verdict": "unknown", "observed": null, "reason": "usage: --ip is required" })
        );
        // the compared device: the config layer differs (the fixture plans
        // everything), and nothing said where its root is, so the boot
        // layer is unknown and names the read that is missing
        assert_eq!(most["layers"]["config"]["verdict"], "differs");
        assert_eq!(most["layers"]["config"]["observed"], Value::Null);
        assert_eq!(most["layers"]["boot"]["verdict"], "unknown");
        let reason = most["layers"]["boot"]["reason"].as_str().expect("a reason");
        assert!(reason.contains("root filesystem was not read"), "{reason}");
    }

    // ---- the two values of an option (#1405) ----------------------------

    #[test]
    fn a_value_is_only_ever_carried_for_a_plain_option() {
        // the four states a caller must never find a value in
        for (value, state) in [
            (Shown::Absent, "absent"),
            (Shown::Hidden, "hidden"),
            (Shown::Secret, "secret"),
            (Shown::Unknown, "unknown"),
        ] {
            assert_eq!(shown(&value), json!({ "state": state }), "{value:?}");
        }
        // the two that carry one, each saying which shape it has
        assert_eq!(
            shown(&Shown::Value("home".into())),
            json!({ "state": "value", "value": "home" })
        );
        assert_eq!(
            shown(&Shown::List(vec!["a".to_string(), "b".to_string()])),
            json!({ "state": "list", "value": ["a", "b"] })
        );
    }

    #[test]
    fn an_option_carries_its_two_values_and_a_secret_like_one_carries_neither() {
        let object = for_inspection(
            &inspection_of(
                &profile_with_a_secret_like_option("profile-psk"),
                LiveState::parse(DEVICE_WITH_ANOTHER_SSID_AND_KEY),
                None,
            ),
            host(),
            None,
            1,
        )
        .to_json();

        // a plain option: both values — and the human line says the same
        assert_eq!(
            *entry(&object, "wireless.ap.ssid"),
            json!({
                "target": "wireless.ap.ssid",
                "kind": "different",
                "detail": "live `elsewhere`; declared `home`",
                "declared": { "state": "value", "value": "home" },
                "live": { "state": "value", "value": "elsewhere" },
            })
        );
        // an option whose NAME is secret-like: said to be there, never shown
        assert_eq!(
            *entry(&object, "wireless.ap.key"),
            json!({
                "target": "wireless.ap.key",
                "kind": "different",
                "detail": "live <hidden>; declared <hidden>",
                "declared": { "state": "hidden" },
                "live": { "state": "hidden" },
            })
        );
        let text = object.to_string();
        for value in ["device-psk", "profile-psk"] {
            assert!(!text.contains(value), "{value} is in the object: {text}");
        }
    }

    #[test]
    fn a_secret_reference_is_never_a_value_not_even_as_a_digest() {
        // compared by digest: this is what the collector reports for a
        // secret-like option — so a digest of each side exists in the run
        let mut live = LiveState::parse(DEVICE_WITH_ANOTHER_SSID_AND_KEY);
        live.digests.insert(
            "wireless.ap.key".into(),
            Some(conwrt_profiles::sha256_hex(b"device-psk")),
        );
        let store = OneSecret("the-profile-secret");
        let object = for_inspection(
            &inspection_of(
                &profile_with_a_secret_like_option("secret://env/PSK"),
                live,
                Some(&store),
            ),
            host(),
            None,
            1,
        )
        .to_json();

        let key = entry(&object, "wireless.ap.key");
        assert_eq!(key["detail"], "digest differs from the secret's");
        assert_eq!(key["declared"], json!({ "state": "secret" }));
        assert_eq!(key["live"], json!({ "state": "hidden" }));
        // neither value — and neither digest: a digest of a passphrase can
        // be checked offline, so `detail` only alludes to it
        let text = object.to_string();
        for value in [
            "device-psk".to_string(),
            "the-profile-secret".to_string(),
            conwrt_profiles::sha256_hex(b"device-psk"),
            conwrt_profiles::sha256_hex(b"the-profile-secret"),
        ] {
            assert!(!text.contains(&value), "{value} is in the object: {text}");
        }
    }

    #[test]
    fn a_secret_reference_nobody_could_resolve_is_said_to_be_not_compared() {
        // no secret store: the declared side is still a secret, and the
        // device's value was not read — `unknown`, never a guess
        let object = for_inspection(
            &inspection_of(
                &profile_with_a_secret_like_option("secret://env/PSK"),
                LiveState::parse(DEVICE_WITH_ANOTHER_SSID_AND_KEY),
                None,
            ),
            host(),
            None,
            1,
        )
        .to_json();

        let key = entry(&object, "wireless.ap.key");
        assert_eq!(key["kind"], "unverified");
        assert_eq!(key["detail"], "not compared (no secret store)");
        assert_eq!(key["declared"], json!({ "state": "secret" }));
        assert_eq!(key["live"], json!({ "state": "unknown" }));
        let text = object.to_string();
        assert!(
            !text.contains("device-psk"),
            "device-psk is in the object: {text}"
        );
    }

    #[test]
    fn every_refusal_and_failure_is_named_by_its_variant() {
        let cases: Vec<(ProfileRunError, &str, u8)> = vec![
            (
                ProfileRunError::Staged {
                    count: 1,
                    lines: "network.lan.ipaddr".into(),
                },
                "staged",
                1,
            ),
            (
                ProfileRunError::BoardMismatch {
                    board: "x".into(),
                    expected: "y".into(),
                    model: "m".into(),
                },
                "board_mismatch",
                1,
            ),
            (
                ProfileRunError::NotOpenWrt {
                    release: None,
                    notes: String::new(),
                },
                "not_openwrt",
                1,
            ),
            (
                ProfileRunError::ModelMismatch {
                    profile_model: "a".into(),
                    device_model: "b".into(),
                },
                "model_mismatch",
                1,
            ),
            (
                ProfileRunError::Unresolved {
                    count: 1,
                    references: "secret://env/X".into(),
                },
                "unresolved",
                1,
            ),
            (ProfileRunError::Placeholders("x".into()), "placeholders", 1),
            (
                ProfileRunError::ReleaseDisagreement {
                    collector: None,
                    fingerprint: Some("25.12.7".into()),
                },
                "release_disagreement",
                2,
            ),
            (
                ProfileRunError::Collector("exit 127".into()),
                "collector",
                2,
            ),
            (
                ProfileRunError::Transport(conwrt_local_std::ssh::SshError::Connect("x".into())),
                "transport",
                2,
            ),
        ];
        for (error, kind, exit) in cases {
            assert_eq!(kind_of(&error), kind, "{error:?}");
            let object = for_error(&error, None, exit).to_json();
            assert_eq!(object["refusal"]["kind"], kind, "{error:?}");
            assert_eq!(
                object["verdict"],
                if exit == 2 { "error" } else { "refused" },
                "{error:?}"
            );
            assert_eq!(object["exit"], exit);
            // the message is the one the text path prints
            assert_eq!(object["refusal"]["message"], error.to_string());
        }
    }

    // ---- the boot layer (ADR-0018): the four answers on fixtures ---------

    #[test]
    fn the_config_layer_is_each_of_the_four_from_uci_text() {
        // a profile with no secret and no hook: what it declares is two
        // things, a package and one option
        let plain = conwrt_profiles::parse_profile(&format!(
            "schema_version = \"profile.v1\"\nid = \"plain\"\ndescription = \"d\"\n\
             model = \"{MODEL_ID}\"\npackages = [\"ip-bridge\"]\n\n\
             [uci.\"wireless.ap\"]\nsection_type = \"wifi-iface\"\nssid = \"home\"\n"
        ))
        .expect("a profile");
        let device = |ssid: &str| {
            LiveState::parse(&format!(
                "@conwrt begin\n@packages\nip-bridge\n@uci\n@config wireless\n\
                 package wireless\n\nconfig wifi-iface 'ap'\n\x20option ssid '{ssid}'\n\n\
                 @changes\n@conwrt end\n"
            ))
        };

        // declared: the device holds exactly what the profile declares. The
        // exit code is the command's rule (`desired::in_sync`: nothing
        // differs and nothing is unresolved) — one rule for both.
        let in_sync = |look: &ProfileInspection| {
            look.compiled.drift.is_empty() && look.compiled.unresolved.is_empty()
        };
        let look = inspection_of(&plain, device("home"), None);
        let code = u8::from(!in_sync(&look));
        let report = for_inspection_with_boot(&look, host(), None, code, None);
        assert_eq!(
            code, 0,
            "the fixture should be in sync; drift: {:?}",
            report.drift
        );
        assert_eq!(
            report.layers.config,
            LayerVerdict {
                verdict: boot::DECLARED,
                observed: None,
                reason: None,
            }
        );
        assert_eq!(report.verdict, "declared");

        // differs: one value is another; the drift names it
        let look = inspection_of(&plain, device("elsewhere"), None);
        assert_eq!(look.compiled.drift.len(), 1, "{:?}", look.compiled.drift);
        let report = for_inspection_with_boot(&look, host(), None, u8::from(!in_sync(&look)), None);
        assert_eq!(report.layers.config.verdict, boot::DIFFERS);
        assert_eq!(report.layers.config.observed, None);
        assert_eq!(report.drift.as_ref().map(Vec::len), Some(1));

        // refused: an unresolved secret reference — nothing would be sent.
        // Compiled with no live state, as the command's own refused case
        // is: an empty collector output is a refusal of its own.
        let mut refused_look = ProfileInspection {
            identity: identity(),
            live: LiveState::parse(""),
            compiled: compile(
                &plain,
                None,
                &conwrt_core::DeviceState::OpenWrt,
                &model(),
                None,
            )
            .expect("compiles"),
        };
        refused_look
            .compiled
            .unresolved
            .push("secret://env/MISSING".into());
        let report = for_inspection_with_boot(&refused_look, host(), None, 1, None);
        assert_eq!(report.layers.config.verdict, boot::REFUSED);
        assert!(
            report
                .layers
                .config
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("secret://env/MISSING"))
        );

        // unknown: the run could not read the device
        let failure = ProfileRunError::Collector("exit 127".into());
        let unread = for_error(&failure, None, 2);
        assert_eq!(unread.layers.config.verdict, boot::UNKNOWN);
        assert_eq!(
            unread.layers.config.reason.as_deref(),
            Some(format!("collector: {failure}").as_str())
        );
    }

    /// The layers for a device whose collector output is `output`, read
    /// over a session the identity gate passed (`identity` says OpenWrt
    /// unless a test clears it).
    fn layers_of(output: &str, pinned: Option<&str>) -> Value {
        let look = inspection_of(&profile(), LiveState::parse(output), None);
        for_inspection_with_boot(&look, host(), None, 0, pinned).to_json()["layers"].clone()
    }

    #[test]
    fn the_boot_layer_is_declared_for_an_installed_unit_and_honours_a_pin() {
        let installed =
            "@conwrt begin\n@release 25.12.7\n@rootfs squashfs\n@overlay yes\n@conwrt end\n";
        // no pin: the question is the state alone
        assert_eq!(
            layers_of(installed, None)["boot"],
            json!({ "verdict": "declared", "observed": "fresh", "reason": null })
        );
        // the pinned release, matching
        assert_eq!(
            layers_of(installed, Some("25.12.7"))["boot"]["verdict"],
            "declared"
        );
        // another release: differs, and says both
        assert_eq!(
            layers_of(installed, Some("24.10.2"))["boot"],
            json!({
                "verdict": "differs",
                "observed": "fresh",
                "reason": "declared fresh from release 24.10.2; the unit runs 25.12.7",
            })
        );
        // a block-backed root under another name is installed too
        let ext4 = "@conwrt begin\n@rootfs ext4\n@overlay no\n@conwrt end\n";
        assert_eq!(layers_of(ext4, None)["boot"]["verdict"], "declared");
    }

    #[test]
    fn the_boot_layer_differs_naming_initramfs_when_the_root_is_in_ram() {
        let ram = "@conwrt begin\n@release 25.12.7\n@rootfs rootfs\n@overlay no\n@conwrt end\n";
        assert_eq!(
            layers_of(ram, None)["boot"],
            json!({
                "verdict": "differs",
                "observed": "initramfs",
                "reason": "declared fresh; the unit reads initramfs",
            })
        );
        // and under either name of a RAM filesystem
        let tmpfs = "@conwrt begin\n@rootfs tmpfs\n@conwrt end\n";
        assert_eq!(layers_of(tmpfs, None)["boot"]["observed"], "initramfs");
    }

    #[test]
    fn the_boot_layer_is_unknown_rather_than_guessing_what_was_not_read() {
        // the collector said nothing of the root: the answer names the read
        let silent = "@conwrt begin\n@release 25.12.7\n@conwrt end\n";
        let boot = layers_of(silent, None)["boot"].clone();
        assert_eq!(boot["verdict"], "unknown");
        assert_eq!(boot["observed"], Value::Null);
        assert_eq!(
            boot["reason"],
            "not read: whether OpenWrt runs from RAM (an initramfs) or from flash: the root \
             filesystem was not read"
        );
        // any other filesystem name is backed by a device: installed
        let odd = "@conwrt begin\n@rootfs zfs\n@overlay no\n@conwrt end\n";
        assert_eq!(
            layers_of(odd, None)["boot"]["verdict"],
            "declared",
            "only rootfs, tmpfs and ramfs run from RAM"
        );
        // a pin, and no release read: unknown, with the state it did read
        let no_release = "@conwrt begin\n@rootfs squashfs\n@overlay yes\n@conwrt end\n";
        let mut look = inspection_of(&profile(), LiveState::parse(no_release), None);
        look.identity.release = None;
        let boot = for_inspection_with_boot(&look, host(), None, 0, Some("25.12.7")).to_json()["layers"]["boot"].clone();
        assert_eq!(boot["verdict"], "unknown");
        assert_eq!(boot["observed"], "fresh");
        assert_eq!(
            boot["reason"],
            "declared fresh from release 25.12.7; the running release was not read"
        );
    }

    #[test]
    fn the_layers_follow_a_refusal_and_a_failure() {
        // a board mismatch read the unit: refused on both layers
        let mismatch = for_error(
            &ProfileRunError::BoardMismatch {
                board: "x".into(),
                expected: "y".into(),
                model: "m".into(),
            },
            None,
            1,
        )
        .to_json();
        assert_eq!(mismatch["layers"]["config"]["verdict"], "refused");
        assert_eq!(mismatch["layers"]["boot"]["verdict"], "refused");
        assert!(
            mismatch["layers"]["boot"]["reason"]
                .as_str()
                .unwrap()
                .starts_with("board_mismatch: ")
        );
        // any other refusal: the config layer is refused, the boot layer
        // was not read enough to name
        let not_openwrt = not_compared(None, "not_openwrt", "no release file".into(), 1).to_json();
        assert_eq!(not_openwrt["layers"]["config"]["verdict"], "refused");
        assert_eq!(not_openwrt["layers"]["boot"]["verdict"], "unknown");
        // a failure to run: unknown on both
        let transport = for_error(
            &ProfileRunError::Transport(conwrt_local_std::ssh::SshError::Connect("x".into())),
            None,
            2,
        )
        .to_json();
        for name in ["config", "boot"] {
            assert_eq!(transport["layers"][name]["verdict"], "unknown", "{name}");
        }
        // an unresolved reference is a refusal of the config layer only
        let mut refused_look = inspection_with(LiveState::parse(""));
        refused_look
            .compiled
            .unresolved
            .push("secret://env/MISSING".into());
        let refused = for_inspection(&refused_look, host(), None, 1);
        assert_eq!(refused.layers.config.verdict, "refused");
        assert_eq!(refused.layers.boot.verdict, "unknown");
    }

    #[test]
    fn without_a_pin_the_boot_layer_is_the_same_call() {
        let look = inspection_with(LiveState::parse(""));
        assert_eq!(
            for_inspection(&look, host(), None, 1),
            for_inspection_with_boot(&look, host(), None, 1, None)
        );
    }

    // ---- what the values say --------------------------------------------

    #[test]
    fn staged_changes_are_counted_by_config_and_never_carry_a_value() {
        let mut live = LiveState::parse("");
        live.staged_changes = vec![
            "-network.lan.ipaddr='192.168.1.1'".into(),
            "network.lan.ipaddr='10.9.8.7'".into(),
            "dhcp.guest=dhcp".into(),
            "wireless.ap.ssid='a-secret-ssid'".into(),
        ];
        let plan = plan_committing(&["network"]);
        assert_eq!(
            staged_configs(&live, &plan),
            vec![
                StagedConfig {
                    config: "dhcp".into(),
                    lines: 1,
                    would_commit: false
                },
                StagedConfig {
                    config: "network".into(),
                    lines: 2,
                    would_commit: true
                },
                StagedConfig {
                    config: "wireless".into(),
                    lines: 1,
                    would_commit: false
                },
            ]
        );
        assert!(staged_configs(&LiveState::parse(""), &plan).is_empty());

        // and in the object there is a name and a count, never a staged value
        let shown = for_inspection(&inspection_with(live), host(), None, 1).to_json();
        let text = shown["staged"].to_string();
        for value in ["192.168.1.1", "10.9.8.7", "a-secret-ssid"] {
            assert!(!text.contains(value), "{value} is in {text}");
        }
        assert!(text.contains(r#""config":"network""#), "{text}");
    }

    #[test]
    fn the_verdict_is_the_exit_code_in_a_word() {
        let differs = for_inspection(&inspection_with(LiveState::parse("")), host(), None, 1);
        assert_eq!(differs.verdict, "differs");
        assert!(differs.refusal.is_none());
        assert!(!differs.drift.expect("compared").is_empty());
        // the plan commits wireless and reloads wifi: it would arm (#1356)
        assert_eq!(differs.would_arm_deadman, Some(true));
        assert_eq!(differs.staged, Some(Vec::new()));

        // an unresolved reference outranks the drift
        let mut refused_look = inspection_with(LiveState::parse(""));
        refused_look
            .compiled
            .unresolved
            .push("secret://env/MISSING".into());
        let refused = for_inspection(&refused_look, host(), None, 1);
        assert_eq!(refused.verdict, "refused");
        let (kind, message) = refused.refusal.expect("the refusal");
        assert_eq!(kind, "unresolved");
        assert!(message.contains("secret://env/MISSING"), "{message}");
        // the drift is still listed beside it
        assert!(!refused.drift.expect("compared").is_empty());
    }

    #[test]
    fn the_bssid_report_says_not_checked_rather_than_ok() {
        // #1278: a comparison that could not be made is never an "ok"
        let check = BssidCheck {
            declared: 1,
            findings: Vec::new(),
            not_checked: vec!["no scan was given".into()],
            own: None,
            scanned: None,
        };
        let summary = bssid_summary(&check).expect("an AP profile reports");
        assert_eq!(summary.status, "not_checked");
        assert_eq!(summary.not_checked, vec!["no scan was given".to_string()]);

        // a finding outranks a comparison that could not be made
        let both = BssidCheck {
            declared: 1,
            findings: vec![conwrt_profiles::BssidFinding::UnreadableDeclared {
                target: "wireless.ap".into(),
                text: "not-an-address".into(),
            }],
            not_checked: vec!["no scan was given".into()],
            own: None,
            scanned: None,
        };
        let summary = bssid_summary(&both).expect("an AP profile reports");
        assert_eq!(summary.status, "finding");
        assert_eq!(summary.findings.len(), 1);
        assert!(
            summary.findings[0].contains("not-an-address"),
            "{summary:?}"
        );

        // offline nothing was compared: for the fixture profile that is
        // `not_checked`, and it is never `ok`
        let offline = bssid::check(&profile(), None, conwrt_profiles::Neighbours::NotGiven);
        let summary = bssid_summary(&offline).expect("the fixture declares an AP interface");
        assert!(summary.findings.is_empty(), "{summary:?}");
        assert_eq!(summary.status, "not_checked");
        assert!(!summary.not_checked.is_empty(), "{summary:?}");

        // no AP interface declared: nothing to report, and null says so
        let none = BssidCheck {
            declared: 0,
            findings: Vec::new(),
            not_checked: Vec::new(),
            own: None,
            scanned: None,
        };
        assert_eq!(bssid_summary(&none), None);
    }
}
