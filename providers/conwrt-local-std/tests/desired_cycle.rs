//! The declared-state cycle over the SSH fixture (ADR-0006): identity
//! gates → collect → compile → apply → collect again, and every refusal
//! that must come BEFORE anything is sent to the device.
//!
//! The fixture journals every request, so each test can say what the
//! device was asked, in order — a refusal is only proven by the absence
//! of the apply script, not by the error it returned.

#[path = "common/mod.rs"]
mod common;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use common::{FIXTURE_PASSWORD, Fixture, ScriptedReply};
use conwrt_core::plan::deadman_cancel_cmd;
use conwrt_core::ssh::{MemoryTrustStore, TrustMode};
use conwrt_core::{DeviceState, plan::Plan};
use conwrt_local_std::execute::render_apply_script;
use conwrt_local_std::profile::{ProfileApply, ProfileInspection, ProfileRunError, apply, inspect};
use conwrt_local_std::ssh::{SshAuth, SshError, SshOptions, SshSession, SshTarget, connect};
use conwrt_profiles::{
    DesiredProfile, DriftKind, InterfaceRead, LiveState, Secret, SecretError, SecretRef,
    SecretStore, compile, parse_profile, sha256_hex,
};
use conwrt_types::DeviceModel;

const PSK: &str = "correct-horse-battery";
const PSK_REF: &str = "secret://env/DESIRED_CYCLE_PSK";
const OLD_KEY: &str = "the-old-secret";
const COLLECTOR_HEAD: &str = "# conwrt profile collector";

const PROFILE: &str = r#"
schema_version = "profile.v1"
id = "dumb-ap"
description = "a bridged AP"
model = "test-model"

[uci."wireless.ap"]
section_type = "wifi-iface"
ssid = "home"
key = "secret://env/DESIRED_CYCLE_PSK"
network = "lan"

[uci."wireless.radio0"]
channel = 11

[hooks]
wifi = true
"#;

/// A secret store with fixed contents: deterministic, parallel-safe.
struct MapStore(BTreeMap<String, String>);

impl SecretStore for MapStore {
    fn resolve(&self, reference: &SecretRef) -> Result<Secret, SecretError> {
        self.0
            .get(&reference.as_uri())
            .ok_or_else(|| SecretError::NotFound(reference.as_uri()))
            .and_then(|value| Secret::new(value.clone()))
    }
}

fn profile() -> DesiredProfile {
    parse_profile(PROFILE).expect("the profile must parse")
}

fn model() -> DeviceModel {
    serde_json::from_str(
        "{\"id\":\"test-model\",\"vendor\":\"Test\",\"description\":\"d\",\
          \"openwrt\":{\"target\":\"x/y\",\"device\":\"t,d\",\"profile\":\"t_d\",\
          \"version\":\"25.12.7\"},\"mac_oui\":[],\"capabilities\":[]}",
    )
    .expect("fixture model parses")
}

/// What the collector prints for this profile, with the live values
/// given: `(ssid, key, channel)`.
fn collector(ssid: &str, key: &str, channel: &str, staged: &[&str]) -> String {
    let mut text = format!(
        "@conwrt begin\n\
         @release 25.12.6\n\
         @packages\n\
         base-files\n\
         @init\n\
         @services\n\
         @uci\n\
         @config wireless\n\
         package wireless\n\
         \n\
         config wifi-device 'radio0'\n\
         \x20option type 'mac80211'\n\
         \x20option channel '{channel}'\n\
         \n\
         config wifi-iface 'ap'\n\
         \x20option device 'radio0'\n\
         \x20option network 'lan'\n\
         \x20option ssid '{ssid}'\n\
         \x20option key '{key}'\n\
         \n\
         @digests\n\
         wireless.ap.key {}\n\
         @changes\n",
        sha256_hex(key.as_bytes())
    );
    for line in staged {
        text.push_str(line);
        text.push('\n');
    }
    text.push_str("@conwrt end\n");
    text
}

fn before() -> String {
    collector("old", OLD_KEY, "1", &[])
}

fn after() -> String {
    collector("home", PSK, "11", &[])
}

async fn connect_to(addr: &str) -> Result<SshSession, SshError> {
    let target = SshTarget {
        addr: addr.to_string(),
        user: "root".to_string(),
        auth: SshAuth::Password(FIXTURE_PASSWORD.to_string()),
    };
    let mut store = MemoryTrustStore::new();
    connect(
        &target,
        &mut store,
        &SshOptions {
            mode: TrustMode::TrustOnFirstUse,
            ..Default::default()
        },
    )
    .await
}

type Fresh = Pin<Box<dyn Future<Output = Result<SshSession, SshError>>>>;

async fn connect_owned(addr: String) -> Result<SshSession, SshError> {
    connect_to(&addr).await
}

/// A reconnect closure as the runner requires it: `Clone`, and every
/// call builds a fresh session.
fn reconnect_to(fixture: &Fixture) -> impl FnMut() -> Fresh + Clone {
    let addr = fixture.addr.clone();
    move || {
        let addr = addr.clone();
        Box::pin(connect_owned(addr)) as Fresh
    }
}

/// An armed apply leaves `armed` on the device, and a unit confirms the
/// cancel with exit 0. This profile commits `wireless` and reloads wifi, so
/// its plans arm the deadman — the wireless class (#1356): a node managed
/// over one of its own radios loses its channel to `wifi` no less than to a
/// network restart. Without this reply the fixture answers the cancel with
/// its fall-through, the cancel stays unconfirmed, and a verified apply is
/// (rightly) not a success.
fn unit_confirms_the_cancel(fixture: &Fixture) {
    fixture.set_exec_response(&deadman_cancel_cmd(), 0, "deadman-cancelled\n");
}

/// An OpenWrt unit of the modeled board.
fn openwrt_unit(fixture: &Fixture) {
    fixture.put_file(
        "/etc/openwrt_release",
        "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='25.12.6'\nDISTRIB_TARGET='x/y'\n",
    );
    fixture.put_file("/tmp/sysinfo/board_name", "t,d\n");
    fixture.put_file("/proc/sys/kernel/hostname", "OpenWrt\n");
}

fn collector_script() -> String {
    conwrt_profiles::render_collect_script(&profile())
}

/// The plan the runner will instantiate from the `before` state.
fn plan_for(state: &str, store: &dyn SecretStore) -> Plan {
    let live = LiveState::parse(state);
    assert!(live.parse_errors.is_empty(), "{:?}", live.parse_errors);
    compile(
        &profile(),
        Some(&live),
        &DeviceState::OpenWrt,
        &model(),
        Some(store),
    )
    .expect("compiles")
    .instantiate()
}

fn count_starting(journal: &[String], prefix: &str) -> usize {
    journal
        .iter()
        .filter(|entry| entry.starts_with(prefix))
        .count()
}

#[tokio::test]
async fn apply_converges_and_reads_the_device_again() {
    let fixture = Fixture::start().await;
    openwrt_unit(&fixture);
    let store = MapStore(BTreeMap::from([(PSK_REF.to_string(), PSK.to_string())]));
    let plan = plan_for(&before(), &store);
    let script = render_apply_script(&plan);
    assert!(
        script.contains(PSK),
        "the instantiated script carries the value"
    );
    // #1356: a wireless commit and a `wifi reload` arm the deadman, with the
    // pre-apply wireless config snapshotted in the script
    assert!(plan.restarts_wireless() && !plan.restarts_network());
    assert!(plan.arms_deadman());
    assert!(script.contains("# --- deadman"), "{script}");
    assert!(script.contains("/snapshots/wireless.uci"), "{script}");
    unit_confirms_the_cancel(&fixture);

    let mut ordered = vec![
        (collector_script(), 0, before()),
        (script.clone(), 0, String::new()),
    ];
    for check in &plan.verification {
        ordered.push((check.command.clone(), 0, "ok".to_string()));
    }
    // one for the runner's second read, one for this test's own
    ordered.push((collector_script(), 0, after()));
    ordered.push((collector_script(), 0, after()));
    let replies: Vec<(&str, u32, &str)> = ordered
        .iter()
        .map(|(key, code, out)| (key.as_str(), *code, out.as_str()))
        .collect();
    fixture.set_exec_responses_in_order(&replies);

    let session = connect_to(&fixture.addr).await.expect("connect");
    let result = apply(
        &session,
        &profile(),
        &model(),
        &store,
        reconnect_to(&fixture),
    )
    .await
    .expect("the apply converges");

    assert_eq!(
        result
            .before
            .iter()
            .map(|item| item.target.as_str())
            .collect::<Vec<_>>(),
        vec![
            "wireless.ap.key",
            "wireless.ap.ssid",
            "wireless.radio0.channel"
        ],
        "{:?}",
        result.before
    );
    let applied = result.applied.as_ref().expect("something was applied");
    assert!(applied.applied && applied.fully_verified());
    // armed for the wireless class, and cancelled once the checks passed:
    // the path returned, so arming cost one request
    assert!(applied.deadman_armed && applied.deadman_cancelled);
    assert!(result.rechecked_on_fresh_session);
    // nothing the runner returns can carry the value
    assert!(!format!("{result:?}").contains(PSK));
    assert!(!format!("{result:?}").contains(OLD_KEY));

    // what the device was asked, in order
    let journal = fixture.journal();
    let gates_then_collect = [
        "cat /etc/openwrt_release".to_string(),
        "cat /tmp/sysinfo/board_name".to_string(),
        "cat /proc/sys/kernel/hostname".to_string(),
        collector_script(),
    ];
    assert_eq!(journal[..4], gates_then_collect);
    let apply_at = journal
        .iter()
        .position(|entry| entry == &script)
        .expect("the apply script ran");
    let first_check = journal
        .iter()
        .position(|entry| plan.verification.iter().any(|c| &c.command == entry))
        .expect("checks ran");
    let last_check = journal
        .iter()
        .rposition(|entry| plan.verification.iter().any(|c| &c.command == entry))
        .expect("checks ran");
    let cancel_at = journal
        .iter()
        .position(|entry| entry == &deadman_cancel_cmd())
        .expect("the deadman was cancelled");
    let second_collector = journal
        .iter()
        .rposition(|entry| entry.starts_with(COLLECTOR_HEAD))
        .expect("read again");
    // fingerprint, collect, apply, each check in plan order, the deadman
    // cancel, fingerprint, collect
    let checks = plan.verification.len();
    assert_eq!(
        (
            apply_at,
            first_check,
            last_check,
            cancel_at,
            second_collector
        ),
        (4, 5, 4 + checks, 5 + checks, 9 + checks),
        "{journal:?}"
    );
    assert_eq!(count_starting(&journal, COLLECTOR_HEAD), 2);
    // every reply the apply needed was consumed (one is left, for the
    // look below): nothing was served by the fixture's fall-through
    assert_eq!(fixture.pending_sequence(), 1);

    // and a fresh look now reports nothing to do
    let look = inspect(&session, &profile(), &model(), &store)
        .await
        .expect("inspect");
    assert!(look.compiled.in_sync(), "{:?}", look.compiled.drift);
    assert!(look.compiled.drift.is_empty(), "{:?}", look.compiled.drift);
    assert_eq!(fixture.pending_sequence(), 0);
    assert_eq!(count_starting(&fixture.journal(), COLLECTOR_HEAD), 3);
}

#[tokio::test]
async fn an_in_sync_device_is_left_alone() {
    let fixture = Fixture::start().await;
    openwrt_unit(&fixture);
    let store = MapStore(BTreeMap::from([(PSK_REF.to_string(), PSK.to_string())]));
    fixture.set_exec_responses_in_order(&[(collector_script().as_str(), 0, after().as_str())]);

    let session = connect_to(&fixture.addr).await.expect("connect");
    let result: ProfileApply = apply(
        &session,
        &profile(),
        &model(),
        &store,
        reconnect_to(&fixture),
    )
    .await
    .expect("nothing to do is not an error");

    assert!(result.before.is_empty(), "{:?}", result.before);
    assert!(result.applied.is_none());
    assert!(!result.rechecked_on_fresh_session);
    let journal = fixture.journal();
    assert_eq!(count_starting(&journal, COLLECTOR_HEAD), 1, "{journal:?}");
    assert!(
        !journal.iter().any(|entry| entry.contains("uci set")),
        "{journal:?}"
    );
    assert_eq!(fixture.pending_sequence(), 0);
}

#[tokio::test]
async fn the_interface_read_reaches_the_report_and_never_stops_a_plan() {
    // #1278: the collector's interface block is advisory. Read whole, it
    // is the device's own BSSIDs; incomplete, the reason is kept and the
    // plan is judged exactly as before — nothing lands in parse_errors.
    let fixture = Fixture::start().await;
    openwrt_unit(&fixture);
    let store = MapStore(BTreeMap::from([(PSK_REF.to_string(), PSK.to_string())]));
    let block = "@if\n\
                 @if-name phy0-ap0\n\
                 @if-type AP\n\
                 @if-addr 02:00:00:00:00:02\n\
                 @if-ssid home\n\
                 @if-4addr off\n\
                 @if-failed phy1-ap0\n\
                 @if-end read\n";
    let with_block = after().replace("@conwrt end\n", &format!("{block}@conwrt end\n"));
    assert!(with_block.contains("@if-name"), "the marker survived");
    fixture.set_exec_responses_in_order(&[(collector_script().as_str(), 0, with_block.as_str())]);

    let session = connect_to(&fixture.addr).await.expect("connect");
    let look: ProfileInspection = inspect(&session, &profile(), &model(), &store)
        .await
        .expect("inspects");
    assert!(
        look.live.parse_errors.is_empty(),
        "{:?}",
        look.live.parse_errors
    );
    assert_eq!(
        look.live.interfaces_read,
        InterfaceRead::Unreadable("iw dev phy1-ap0 info failed".into())
    );
    let shown: Vec<(&str, &str, &str)> = look
        .live
        .interfaces
        .iter()
        .map(|iface| {
            (
                iface.ifname.as_str(),
                iface.kind.as_str(),
                iface.addr.as_str(),
            )
        })
        .collect();
    assert_eq!(shown, vec![("phy0-ap0", "AP", "02:00:00:00:00:02")]);
    // and the device is in sync all the same: nothing to do
    assert!(look.compiled.drift.is_empty(), "{:?}", look.compiled.drift);
    assert!(
        look.compiled.plan.ops.is_empty(),
        "{:?}",
        look.compiled.plan.ops
    );
    assert_eq!(fixture.pending_sequence(), 0);
}

#[tokio::test]
async fn an_unresolved_secret_stops_before_anything_is_sent() {
    let fixture = Fixture::start().await;
    openwrt_unit(&fixture);
    let store = MapStore(BTreeMap::new());
    fixture.set_exec_responses_in_order(&[(collector_script().as_str(), 0, before().as_str())]);

    let session = connect_to(&fixture.addr).await.expect("connect");
    let error = apply(
        &session,
        &profile(),
        &model(),
        &store,
        reconnect_to(&fixture),
    )
    .await
    .expect_err("no secret, no apply");
    match &error {
        ProfileRunError::Unresolved { count, references } => {
            assert_eq!(*count, 1);
            assert!(references.contains("wireless.ap.key"), "{references}");
            assert!(references.contains(PSK_REF), "{references}");
            assert!(references.contains("not found"), "{references}");
        }
        other => panic!("{other:?}"),
    }
    assert!(!error.to_string().contains(OLD_KEY));
    let journal = fixture.journal();
    assert_eq!(count_starting(&journal, COLLECTOR_HEAD), 1, "{journal:?}");
    assert!(
        !journal.iter().any(|entry| entry.contains("uci set")),
        "{journal:?}"
    );
}

#[tokio::test]
async fn staged_changes_the_plan_would_commit_stop_the_apply() {
    let fixture = Fixture::start().await;
    openwrt_unit(&fixture);
    let store = MapStore(BTreeMap::from([(PSK_REF.to_string(), PSK.to_string())]));
    let staged = collector("old", OLD_KEY, "1", &["wireless.radio0.txpower='20'"]);
    fixture.set_exec_responses_in_order(&[(collector_script().as_str(), 0, staged.as_str())]);

    let session = connect_to(&fixture.addr).await.expect("connect");
    let error = apply(
        &session,
        &profile(),
        &model(),
        &store,
        reconnect_to(&fixture),
    )
    .await
    .expect_err("staged debris is not committed for good");
    match &error {
        ProfileRunError::Staged { count, lines } => {
            assert_eq!(*count, 1);
            // only the option PATH — the staged value is device data
            // and never reaches a log
            assert_eq!(lines, "wireless.radio0.txpower");
        }
        other => panic!("{other:?}"),
    }
    let journal = fixture.journal();
    assert!(
        !journal.iter().any(|entry| entry.contains("uci set")),
        "{journal:?}"
    );
    assert!(
        !journal.iter().any(|entry| entry.contains("uci commit")),
        "{journal:?}"
    );
}

#[tokio::test]
async fn a_device_that_is_not_openwrt_is_refused_before_the_collector_runs() {
    let fixture = Fixture::start().await;
    // a stock unit: no release file at all
    fixture.put_file("/tmp/sysinfo/board_name", "t,d\n");
    let store = MapStore(BTreeMap::from([(PSK_REF.to_string(), PSK.to_string())]));

    let session = connect_to(&fixture.addr).await.expect("connect");
    let error = inspect(&session, &profile(), &model(), &store)
        .await
        .expect_err("unconfirmed");
    assert!(
        matches!(error, ProfileRunError::NotOpenWrt { ref release, .. } if release.is_none()),
        "{error:?}"
    );
    let journal = fixture.journal();
    assert_eq!(count_starting(&journal, COLLECTOR_HEAD), 0, "{journal:?}");
    assert_eq!(
        journal
            .iter()
            .filter(|entry| entry.starts_with("cat "))
            .count(),
        3
    );
}

#[tokio::test]
async fn another_board_is_refused() {
    let fixture = Fixture::start().await;
    openwrt_unit(&fixture);
    fixture.put_file("/tmp/sysinfo/board_name", "other,board\n");
    let store = MapStore(BTreeMap::from([(PSK_REF.to_string(), PSK.to_string())]));

    let session = connect_to(&fixture.addr).await.expect("connect");
    let error = inspect(&session, &profile(), &model(), &store)
        .await
        .expect_err("wrong unit");
    assert!(
        matches!(
            error,
            ProfileRunError::BoardMismatch { ref board, ref expected, .. }
                if board == "other,board" && expected == "t,d"
        ),
        "{error:?}"
    );
    assert_eq!(count_starting(&fixture.journal(), COLLECTOR_HEAD), 0);
}

#[tokio::test]
async fn a_write_that_did_not_land_is_not_a_success() {
    let fixture = Fixture::start().await;
    openwrt_unit(&fixture);
    let store = MapStore(BTreeMap::from([(PSK_REF.to_string(), PSK.to_string())]));
    let plan = plan_for(&before(), &store);
    unit_confirms_the_cancel(&fixture);
    let script = render_apply_script(&plan);
    let mut replies = vec![
        (collector_script(), 0, before()),
        (script, 0, String::new()),
    ];
    for check in &plan.verification {
        replies.push((check.command.clone(), 0, "ok".to_string()));
    }
    // the device still looks unchanged when it is read again
    replies.push((collector_script(), 0, before()));
    let scripted: Vec<(&str, u32, &str)> = replies
        .iter()
        .map(|(key, code, out)| (key.as_str(), *code, out.as_str()))
        .collect();
    fixture.set_exec_responses_in_order(&scripted);

    let session = connect_to(&fixture.addr).await.expect("connect");
    let error = apply(
        &session,
        &profile(),
        &model(),
        &store,
        reconnect_to(&fixture),
    )
    .await
    .expect_err("claims are not state");
    match &error {
        ProfileRunError::Apply(failure) => {
            // the script SAID it ran and every check passed
            assert!(failure.summary.applied);
            assert!(failure.summary.fully_verified());
            // and the second read says otherwise
            assert_eq!(
                failure
                    .after
                    .iter()
                    .map(|item| item.target.as_str())
                    .collect::<Vec<_>>(),
                vec![
                    "wireless.ap.key",
                    "wireless.ap.ssid",
                    "wireless.radio0.channel"
                ]
            );
            assert!(!format!("{failure:?}").contains(PSK));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(count_starting(&fixture.journal(), COLLECTOR_HEAD), 2);
    assert_eq!(fixture.pending_sequence(), 0);
}

#[tokio::test]
async fn a_failing_check_is_not_converged_even_on_a_synced_read() {
    let fixture = Fixture::start().await;
    openwrt_unit(&fixture);
    let store = MapStore(BTreeMap::from([(PSK_REF.to_string(), PSK.to_string())]));
    let plan = plan_for(&before(), &store);
    let script = render_apply_script(&plan);
    let mut replies = vec![
        (collector_script(), 0, before()),
        (script, 0, String::new()),
    ];
    for (index, check) in plan.verification.iter().enumerate() {
        replies.push((
            check.command.clone(),
            0,
            if index == 0 { "nope" } else { "ok" }.to_string(),
        ));
    }
    replies.push((collector_script(), 0, after()));
    let scripted: Vec<(&str, u32, &str)> = replies
        .iter()
        .map(|(key, code, out)| (key.as_str(), *code, out.as_str()))
        .collect();
    fixture.set_exec_responses_in_order(&scripted);

    let session = connect_to(&fixture.addr).await.expect("connect");
    let error = apply(
        &session,
        &profile(),
        &model(),
        &store,
        reconnect_to(&fixture),
    )
    .await
    .expect_err("a failed check is a failed apply");
    match &error {
        ProfileRunError::Apply(failure) => {
            assert!(!failure.summary.fully_verified());
            assert_eq!(
                failure
                    .summary
                    .verification
                    .iter()
                    .filter(|check| !check.passed)
                    .count(),
                1
            );
            assert!(failure.after.is_empty(), "{:?}", failure.after);
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_transcript_that_echoes_the_secret_comes_back_redacted() {
    let fixture = Fixture::start().await;
    openwrt_unit(&fixture);
    let store = MapStore(BTreeMap::from([(PSK_REF.to_string(), PSK.to_string())]));
    let plan = plan_for(&before(), &store);
    let script = render_apply_script(&plan);
    fixture.set_exec_responses_in_order(&[(collector_script().as_str(), 0, before().as_str())]);
    // the script dies and the shell echoes the failing line
    fixture.set_exec_reply_in_order(
        &script,
        ScriptedReply {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("sh: can't open {OLD_KEY}: uci set wireless.ap.key='{PSK}'\n"),
        },
    );
    // read again: unchanged
    fixture.set_exec_responses_in_order(&[(collector_script().as_str(), 0, before().as_str())]);

    let session = connect_to(&fixture.addr).await.expect("connect");
    let error = apply(
        &session,
        &profile(),
        &model(),
        &store,
        reconnect_to(&fixture),
    )
    .await
    .expect_err("the script failed");
    let shown = error.to_string();
    let debug = format!("{error:?}");
    for text in [&shown, &debug] {
        assert!(!text.contains(PSK), "{text}");
        assert!(text.contains("<redacted>"), "{text}");
    }
    assert!(
        shown.contains(OLD_KEY),
        "a live value is not the operator's secret and stays visible: {shown}"
    );
    // the failed script is read again before anything is called a failure
    assert_eq!(count_starting(&fixture.journal(), COLLECTOR_HEAD), 2);
}

#[tokio::test]
async fn inspect_reports_drift_without_sending_any_write() {
    let fixture = Fixture::start().await;
    openwrt_unit(&fixture);
    let store = MapStore(BTreeMap::from([(PSK_REF.to_string(), PSK.to_string())]));
    fixture.set_exec_responses_in_order(&[(collector_script().as_str(), 0, before().as_str())]);

    let session = connect_to(&fixture.addr).await.expect("connect");
    let look: ProfileInspection = inspect(&session, &profile(), &model(), &store)
        .await
        .expect("inspect");
    assert_eq!(look.identity.release.as_deref(), Some("25.12.6"));
    assert_eq!(look.identity.board_name.as_deref(), Some("t,d"));
    assert!(look.compiled.unresolved.is_empty());
    // the secret compares as a digest, and the drift says so without values
    let key = look
        .compiled
        .drift
        .iter()
        .find(|item| item.target == "wireless.ap.key")
        .expect("the key differs");
    assert_eq!(key.kind, DriftKind::Different);
    let everything = format!("{look:?}");
    assert!(!everything.contains(PSK));
    assert!(!everything.contains(OLD_KEY));
    assert!(!format!("{:?}", look.compiled.plan).contains(PSK));

    let journal = fixture.journal();
    assert!(
        !journal.iter().any(|entry| entry.contains("uci set")),
        "{journal:?}"
    );
    assert!(
        !journal.iter().any(|entry| entry.contains("wifi reload")),
        "{journal:?}"
    );
    assert_eq!(count_starting(&journal, COLLECTOR_HEAD), 1);
}
