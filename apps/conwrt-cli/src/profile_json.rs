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
//! compiler's redacted `detail` line, a staged change is named by config
//! with a line count (a staged value is device data and may be a
//! credential), and the plan is the redacted one.
//!
//! A test pins the keys ([`KEYS`] and the nested ones): a removed key
//! fails it by name, and an added one has to be added there on purpose.

use std::collections::BTreeMap;

use conwrt_core::plan::{Plan, PlanOp};
use conwrt_local_std::profile::{ProfileInspection, ProfileRunError};
use conwrt_profiles::{DriftItem, LiveState, bssid::BssidCheck};
use serde_json::{Value, json};

/// The name of this shape, in every object, so a reader can tell what it
/// is looking at. Additive changes keep the name; a removed key or a
/// changed meaning takes a new one.
pub(crate) const SCHEMA: &str = "conwrt.profile-check.v1";

/// The top-level keys. A test pins them.
#[cfg(test)]
pub(crate) const KEYS: [&str; 9] = [
    "schema",
    "verdict",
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
}

impl From<&DriftItem> for DriftEntry {
    fn from(item: &DriftItem) -> Self {
        Self {
            target: item.target.clone(),
            kind: item.kind.to_string(),
            detail: item.detail.clone(),
        }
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

/// The report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Report {
    /// `declared`, `differs`, `refused` or `error`.
    pub verdict: &'static str,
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

impl Report {
    /// The object, with every key present.
    #[must_use]
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "schema": SCHEMA,
            "verdict": self.verdict,
            "refusal": self.refusal.as_ref().map(|(kind, message)| {
                json!({ "kind": kind, "message": message })
            }),
            "drift": self.drift.as_ref().map(|items| {
                items
                    .iter()
                    .map(|item| {
                        json!({ "target": item.target, "kind": item.kind, "detail": item.detail })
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
#[must_use]
pub(crate) fn not_compared(
    host_key: Option<HostKey>,
    kind: &'static str,
    message: String,
    exit: u8,
) -> Report {
    let verdict = if exit == 2 { "error" } else { "refused" };
    Report {
        verdict,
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

/// The report for a device that was read and compared.
///
/// `exit` is the code the text path exits with: 0 when nothing differs
/// and nothing is unresolved, 1 otherwise. The verdict follows that rule
/// exactly — an unresolved secret reference is a refusal (an apply would
/// send nothing), and it outranks the drift listed beside it.
#[must_use]
pub(crate) fn for_inspection(
    look: &ProfileInspection,
    host_key: HostKey,
    bssid: Option<BssidSummary>,
    exit: u8,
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
    Report {
        verdict,
        refusal,
        drift: Some(compiled.drift.iter().map(DriftEntry::from).collect()),
        host_key: Some(host_key),
        staged: Some(staged_configs(&look.live, &compiled.plan)),
        would_arm_deadman: Some(compiled.plan.rollback_limits().deadman_armed),
        bssid,
        exit,
    }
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
            identity: conwrt_local_std::profile::DeviceIdentity {
                release: Some("25.12.6".into()),
                board_name: Some("dlink,covr-x1860-a1".into()),
                hostname: Some("ap".into()),
            },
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
            sorted(&["target", "kind", "detail"])
        );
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
                    fingerprint: Some("25.12.6".into()),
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
