//! `conwrt profile check --json` against a device (#1357's "not tested"
//! row, and the defect that row hid: #1410 — with `--learn-host-key` the
//! first-use line went to stdout ahead of the object, and a caller parsing
//! stdout as JSON found nothing to parse). The real binary, the executor
//! crate's SSH fixture as the unit, and every assertion about stdout made
//! on the WHOLE of it: the contract is "stdout is the object alone".

#[path = "../../../providers/conwrt-local-std/tests/common/mod.rs"]
mod common;

use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::Value;

const PASSWORD: &str = common::FIXTURE_PASSWORD;

const MODEL_JSON: &str = r#"{
  "id": "test-model",
  "vendor": "Test",
  "description": "the fixture unit",
  "openwrt": {"target": "x/y", "device": "t,d", "profile": "t_d", "version": "25.12.6"},
  "mac_oui": [],
  "flash_methods": {
    "sysupgrade": {
      "description": "SSH sysupgrade from existing OpenWrt (never run here: the fixture only answers reads)",
      "command": "sysupgrade -n /tmp/firmware.bin",
      "exit_code": 246,
      "resources_required": ["ssh-service"],
      "envelope": ["board-name-match"]
    }
  },
  "capabilities": []
}"#;

const PROFILE: &str = r#"
schema_version = "profile.v1"
id = "json-on-a-device"
description = "the profile check --json end-to-end fixture"
model = "test-model"

[uci."wireless.ap"]
section_type = "wifi-iface"
network = "lan"
ssid = "home"

[hooks]
wifi = true
"#;

/// A stand-in for the run's files: the profile, a model registry of one
/// model, and a known-hosts store of the run's own (never the operator's).
struct Bench {
    root: PathBuf,
}

impl Bench {
    fn new(tag: &str) -> Self {
        Self::with_profile(tag, PROFILE)
    }

    /// The run's files, for a profile of the case's own.
    fn with_profile(tag: &str, profile: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("conwrt-check-json-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("models")).expect("scratch dir");
        std::fs::write(root.join("profile.toml"), profile).expect("profile");
        std::fs::write(root.join("models").join("test-model.json"), MODEL_JSON).expect("model");
        Self { root }
    }

    fn profile(&self) -> PathBuf {
        self.root.join("profile.toml")
    }

    fn known_hosts(&self) -> PathBuf {
        self.root.join("known_hosts")
    }

    /// `conwrt profile check` against the fixture, with the trust flags
    /// the case names.
    ///
    /// The binary runs on the blocking pool. This test's runtime has one
    /// thread, and it is the thread the fixture's SSH server runs on: a
    /// blocking wait here would stop the server from ever answering the
    /// client that is waiting for it (the first draft of this test hung
    /// that way, with nothing failing and nothing ending).
    async fn check(&self, addr: &str, trust: &[&str]) -> Output {
        let (ip, port) = addr.rsplit_once(':').expect("host:port");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_conwrt"));
        cmd.args([
            "profile",
            "check",
            "--json",
            "--model-id",
            "test-model",
            "--dir",
        ])
        .arg(self.root.join("models"))
        .arg("--profile")
        .arg(self.profile())
        .args(["--ip", ip, "--port", port, "--password", PASSWORD])
        .args(trust)
        .env("CONWRT_KNOWN_HOSTS", self.known_hosts());
        let run = tokio::task::spawn_blocking(move || {
            cmd.output().expect("run conwrt profile check --json")
        });
        // bounded: a hang here is the fixture not being polled, and it
        // should fail with that said, not sit
        tokio::time::timeout(std::time::Duration::from_secs(120), run)
            .await
            .expect(
                "the binary did not answer in 120 s: is the fixture's server still being polled?",
            )
            .expect("the blocking task finished")
    }
}

/// The unit: what it is, and what its collector says, for the fixture's
/// profile with nothing held beyond what it declares.
fn unit(fixture: &common::Fixture, board: &str, ssid: &str) -> String {
    unit_answering(fixture, board, ssid, PROFILE, "")
}

/// [`unit`] for any profile, with `extra` appended to the `ap` section's
/// export: the lines a case wants the device to hold beyond the SSID.
fn unit_answering(
    fixture: &common::Fixture,
    board: &str,
    ssid: &str,
    profile: &str,
    extra: &str,
) -> String {
    fixture.put_file(
        "/etc/openwrt_release",
        "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='25.12.6'\nDISTRIB_TARGET='x/y'\n",
    );
    fixture.put_file("/tmp/sysinfo/board_name", &format!("{board}\n"));
    fixture.put_file("/proc/sys/kernel/hostname", "OpenWrt\n");
    let profile = conwrt_profiles::parse_profile(profile).expect("the profile parses");
    let collector = conwrt_profiles::render_collect_script(&profile);
    fixture.set_exec_response(
        &collector,
        0,
        &format!(
            "@conwrt begin\n\
             @release 25.12.6\n\
             @packages\n\
             @init\n\
             @services\n\
             @uci\n\
             @config wireless\n\
             package wireless\n\
             \n\
             config wifi-device 'radio0'\n\
             \x20option type 'mac80211'\n\
             \n\
             config wifi-iface 'ap'\n\
             \x20option device 'radio0'\n\
             \x20option network 'lan'\n\
             \x20option ssid '{ssid}'\n\
             {extra}\
             \n\
             @changes\n\
             @conwrt end\n"
        ),
    );
    collector
}

/// The drift entry for one target, out of the object.
fn entry<'a>(object: &'a Value, target: &str) -> &'a Value {
    object["drift"]
        .as_array()
        .expect("drift is a list")
        .iter()
        .find(|item| item["target"] == target)
        .unwrap_or_else(|| panic!("no drift entry for {target} in {object}"))
}

/// The whole of stdout is one object — the contract.
fn the_object(output: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not one JSON object ({e}); stderr was:\n{}\nstdout:\n{stdout}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[tokio::test]
async fn first_use_prints_the_object_alone_and_the_first_use_line_on_stderr() {
    // #1410: the first-use line used to be printed on stdout, ahead of the
    // object. This is the row that was missing from the CLI tests.
    let fixture = common::Fixture::start().await;
    unit(&fixture, "t,d", "home");
    let bench = Bench::new("first-use");

    let first = bench.check(&fixture.addr, &["--learn-host-key"]).await;
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let object = the_object(&first);
    assert_eq!(object["schema"], "conwrt.profile-check.v1");
    assert_eq!(object["verdict"], "declared");
    assert_eq!(object["exit"], 0);
    assert_eq!(object["drift"], serde_json::json!([]));
    assert_eq!(object["staged"], serde_json::json!([]));
    assert_eq!(object["refusal"], Value::Null);
    assert_eq!(object["would_arm_deadman"], false);
    // the door: trusted on first use, and said to be
    assert_eq!(object["host_key"]["trust"], "learned");
    let stderr = String::from_utf8_lossy(&first.stderr);
    assert!(
        stderr.contains("host key:") && stderr.contains("first use; recorded in"),
        "{stderr}"
    );
    // and it was recorded: a line for this address in the run's own store
    let recorded = std::fs::read_to_string(bench.known_hosts()).expect("the key was recorded");
    assert_eq!(recorded.lines().count(), 1, "{recorded}");

    // again, strict: nothing to learn, the stored key is what is trusted
    let again = bench.check(&fixture.addr, &[]).await;
    assert!(again.status.success());
    let object = the_object(&again);
    assert_eq!(object["verdict"], "declared");
    assert_eq!(object["host_key"]["trust"], "stored");
    let first_fp = the_object(&first)["host_key"]["fingerprint"].clone();
    assert_eq!(object["host_key"]["fingerprint"], first_fp);
    // nothing new to say about a key that was already stored
    assert!(!String::from_utf8_lossy(&again.stderr).contains("first use"));
}

#[tokio::test]
async fn a_unit_that_differs_is_differs_with_the_item_and_the_class() {
    let fixture = common::Fixture::start().await;
    unit(&fixture, "t,d", "somewhere-else");
    let bench = Bench::new("differs");

    let out = bench.check(&fixture.addr, &["--learn-host-key"]).await;
    // the exit codes do not change with the flag
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let object = the_object(&out);
    assert_eq!(object["verdict"], "differs");
    assert_eq!(object["exit"], 1);
    assert_eq!(object["refusal"], Value::Null);
    let drift = object["drift"].as_array().expect("drift is a list");
    assert!(
        drift
            .iter()
            .any(|item| item["target"] == "wireless.ap.ssid" && item["kind"] == "different"),
        "{drift:?}"
    );
    // the two values a caller can act on (#1405) — and the human line,
    // which is written from them, says the same
    let item = entry(&object, "wireless.ap.ssid");
    assert_eq!(
        item["declared"],
        serde_json::json!({"state": "value", "value": "home"})
    );
    assert_eq!(
        item["live"],
        serde_json::json!({"state": "value", "value": "somewhere-else"})
    );
    assert_eq!(item["detail"], "live `somewhere-else`; declared `home`");
    // the plan would commit wireless and reload wifi: it would arm (#1356)
    assert_eq!(object["would_arm_deadman"], true);
    // #1278: no scan was given, so the BSSID report is never "ok"
    assert_ne!(object["bssid"]["status"], "ok", "{}", object["bssid"]);
}

#[tokio::test]
async fn a_unit_of_another_board_is_refused_by_name() {
    let fixture = common::Fixture::start().await;
    unit(&fixture, "other,board", "home");
    let bench = Bench::new("board");

    let out = bench.check(&fixture.addr, &["--learn-host-key"]).await;
    assert_eq!(out.status.code(), Some(1));
    let object = the_object(&out);
    assert_eq!(object["verdict"], "refused");
    assert_eq!(object["refusal"]["kind"], "board_mismatch");
    assert!(
        object["refusal"]["message"]
            .as_str()
            .unwrap()
            .contains("other,board")
    );
    // refused before the device was compared: known, not empty
    assert_eq!(object["drift"], Value::Null);
    assert_eq!(object["staged"], Value::Null);
    assert_eq!(object["would_arm_deadman"], Value::Null);
}

#[tokio::test]
async fn a_staged_change_is_counted_by_config_and_its_live_value_shown_as_any_other() {
    // #1357's second limit, said rather than discovered: `check` never
    // refused on staged changes, so the object knows more than the prose.
    // The fixture answers as the device does (read on an OpenWrt 25.12.5
    // unit, 2026-12-24): `uci export` carries the STAGED value — "the live
    // view is the merged one", as the compiler's own warning puts it — and
    // `uci changes` lists the change by its option path.
    let fixture = common::Fixture::start().await;
    let collector = unit(&fixture, "t,d", "home");
    let ssid = "staged-value";
    fixture.set_exec_response(
        &collector,
        0,
        &format!(
            "@conwrt begin\n\
             @release 25.12.6\n\
             @packages\n\
             @init\n\
             @services\n\
             @uci\n\
             @config wireless\n\
             package wireless\n\
             \n\
             config wifi-device 'radio0'\n\
             \x20option type 'mac80211'\n\
             \n\
             config wifi-iface 'ap'\n\
             \x20option device 'radio0'\n\
             \x20option network 'lan'\n\
             \x20option ssid '{ssid}'\n\
             \n\
             @changes\n\
             wireless.ap.ssid='{ssid}'\n\
             @conwrt end\n"
        ),
    );
    let bench = Bench::new("staged");

    let out = bench.check(&fixture.addr, &["--learn-host-key"]).await;
    assert_eq!(out.status.code(), Some(1));
    let object = the_object(&out);

    // the unit is in another state than declared, through the staged change
    assert_eq!(object["verdict"], "differs");
    let drift = object["drift"].as_array().expect("drift is a list");
    assert!(
        drift
            .iter()
            .any(|item| item["target"] == "wireless.ap.ssid" && item["kind"] == "different"),
        "{drift:?}"
    );

    // the staged entry is a name, a count and whether an apply would commit
    // it — never the value (a staged value is device data and may be a
    // credential; for a secret-like option the compiler hides the live
    // value in `detail` too). The live value of a NON-secret option is shown
    // in `detail`, as it is in the text output: the compiler's rule, not a
    // leak of this object.
    // what the comparison saw as live IS the staged value (uci export
    // carries it): a declared, non-secret option's value is carried, and
    // that makes it device data
    let item = entry(&object, "wireless.ap.ssid");
    assert_eq!(
        item["live"],
        serde_json::json!({"state": "value", "value": "staged-value"})
    );
    assert_eq!(
        item["declared"],
        serde_json::json!({"state": "value", "value": "home"})
    );
    assert_eq!(
        object["staged"],
        serde_json::json!([{"config": "wireless", "lines": 1, "would_commit": true}])
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("staged uci change(s) are pending"),
        "{stderr}"
    );
}

#[tokio::test]
async fn a_secret_like_option_is_said_to_differ_and_neither_value_leaves_the_binary() {
    // #1405's rule, end to end through the real binary: `key` is in the
    // compiler's secret-like list, so neither the declared nor the live
    // value is carried — not in the two values, not in the detail line,
    // not anywhere on either stream.
    const WITH_A_KEY: &str = "
schema_version = \"profile.v1\"
id = \"json-on-a-device\"
description = \"the profile check --json end-to-end fixture\"
model = \"test-model\"

[uci.\"wireless.ap\"]
section_type = \"wifi-iface\"
network = \"lan\"
ssid = \"home\"
key = \"profile-psk\"

[hooks]
wifi = true
";
    let fixture = common::Fixture::start().await;
    unit_answering(
        &fixture,
        "t,d",
        "home",
        WITH_A_KEY,
        "\x20option key 'device-psk'\n",
    );
    let bench = Bench::with_profile("secret-like", WITH_A_KEY);

    let out = bench.check(&fixture.addr, &["--learn-host-key"]).await;
    assert_eq!(out.status.code(), Some(1));
    let object = the_object(&out);
    // the SSID is as declared: the key is the one thing that differs
    let drift = object["drift"].as_array().expect("drift is a list");
    assert_eq!(drift.len(), 1, "{drift:?}");
    let item = entry(&object, "wireless.ap.key");
    assert_eq!(item["kind"], "different");
    assert_eq!(item["declared"], serde_json::json!({"state": "hidden"}));
    assert_eq!(item["live"], serde_json::json!({"state": "hidden"}));
    assert_eq!(item["detail"], "live <hidden>; declared <hidden>");
    // and neither value is anywhere the binary printed
    for stream in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(stream);
        for value in ["device-psk", "profile-psk"] {
            assert!(!text.contains(value), "{value} on a stream: {text}");
        }
    }
}
