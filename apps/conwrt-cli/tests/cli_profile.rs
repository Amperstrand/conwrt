//! Binary integration tests for `conwrt profile` (ADR-0006) — the
//! offline half and the argument gates. What the runner does ON a device
//! is pinned against the in-process SSH fixture in
//! `providers/conwrt-local-std/tests/desired_cycle.rs`; here the device is
//! only ever a closed port.
//!
//! Every test runs with `CONWRT_KNOWN_HOSTS` pointed at a temporary file:
//! a test must never read, or add to, the operator's own known-hosts
//! store.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

const MODEL: &str = "dlink-covr-x1860-a1";
const PSK: &str = "correct-horse-battery";

fn conwrt() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_conwrt"));
    command.env("CONWRT_KNOWN_HOSTS", known_hosts());
    command
}

fn repo_models() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../models")
        .to_str()
        .expect("utf-8 path")
        .to_string()
}

/// One directory per test process, one sub-directory per use.
fn scratch_root() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!(
            "conwrt-cli-profile-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    })
}

fn scratch() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = scratch_root().join(format!("case-{}", NEXT.fetch_add(1, Ordering::Relaxed)));
    std::fs::create_dir_all(&dir).expect("case dir");
    dir
}

/// The ONE known-hosts file every test in this process points the binary
/// at, so "nothing was written" is a statement about the same file.
fn known_hosts() -> PathBuf {
    scratch_root().join("known_hosts")
}

struct Case {
    stdout: String,
    stderr: String,
    code: i32,
}

/// `conwrt profile <args…>` against the repository's model corpus.
fn run(args: &[&str]) -> Case {
    let mut full: Vec<&str> = args.to_vec();
    let models = repo_models();
    full.extend(["--dir", models.as_str()]);
    let Output {
        status,
        stdout,
        stderr,
    } = conwrt()
        .args(["profile"])
        .args(full)
        .output()
        .expect("run conwrt profile");
    Case {
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        code: status.code().unwrap_or(-1),
    }
}

fn profile(text: &str) -> String {
    let file = scratch().join("profile.toml");
    std::fs::write(&file, text).expect("write the profile");
    file.to_str().expect("utf-8 path").to_string()
}

const PROFILE: &str = r#"
schema_version = "profile.v1"
id = "dumb-ap"
description = "a bridged AP"
model = "dlink-covr-x1860-a1"
packages = ["ip-bridge"]

[uci."wireless.ap"]
section_type = "wifi-iface"
ssid = "home"
key = "secret://env/CONWRT_PROFILE_TEST_PSK"
network = "lan"

[uci_absent]
sections = ["wireless.default_radio0"]

[hooks]
wifi = true
"#;

fn with_env_secret(mut command: Command) -> Command {
    command.env("CONWRT_PROFILE_TEST_PSK", PSK);
    command
}

#[test]
fn render_prints_the_plan_with_references_never_values() {
    let file = profile(PROFILE);
    let models = repo_models();
    let Output {
        status,
        stdout,
        stderr,
    } = with_env_secret(conwrt())
        .args(["profile", "render"])
        .arg("--profile")
        .arg(&file)
        .args(["--model-id", MODEL])
        .arg("--dir")
        .arg(&models)
        .output()
        .expect("run conwrt profile render");
    let stdout = String::from_utf8_lossy(&stdout);
    let stderr = String::from_utf8_lossy(&stderr);
    assert!(status.success(), "stdout: {stdout}\nstderr: {stderr}");
    // the secret is a reference, although the value IS in the environment
    assert!(
        stdout.contains("secret://env/CONWRT_PROFILE_TEST_PSK"),
        "{stdout}"
    );
    assert!(
        !stdout.contains(PSK),
        "render must not resolve secrets:\n{stdout}"
    );
    assert!(!stderr.contains(PSK));
    // the shape of what would run
    for needle in [
        "profile.v1:dumb-ap",
        "install package ip-bridge",
        "wireless.ap=wifi-iface",
        "[ -e \"/etc/config/wireless\" ] || touch \"/etc/config/wireless\"",
        "wireless.default_radio0",
        "wifi reload",
        "uci commit wireless",
    ] {
        assert!(stdout.contains(needle), "missing {needle:?} in:\n{stdout}");
    }
    // and it is honest about having looked at nothing
    assert!(stdout.contains("offline render"), "{stdout}");
    assert!(
        stdout.contains("assumes a confirmed OpenWrt unit"),
        "{stdout}"
    );
}

#[test]
fn render_says_nothing_was_contacted_even_with_an_ip() {
    let file = profile(PROFILE);
    let case = run(&[
        "render",
        "--profile",
        &file,
        "--model-id",
        MODEL,
        "--ip",
        "127.0.0.1",
    ]);
    assert_eq!(case.code, 0, "{}{}", case.stdout, case.stderr);
    assert!(
        case.stderr.contains("--ip is not read by `render`"),
        "{}",
        case.stderr
    );
    assert!(!case.stdout.contains("host key:"), "{}", case.stdout);
}

#[test]
fn render_reports_the_declared_bssids_and_never_says_ok() {
    // #1278: the declared half works offline — and the line says what was
    // NOT compared. Without a scan, on a device or off it, never "ok".
    let file = profile(PROFILE);
    let case = run(&["render", "--profile", &file, "--model-id", MODEL]);
    assert_eq!(case.code, 0, "{}{}", case.stdout, case.stderr);
    let line = case
        .stdout
        .lines()
        .find(|line| line.starts_with("bssid:"))
        .expect("a bssid line");
    assert_eq!(
        line,
        "bssid:      not checked — offline render: nothing was read"
    );
    assert!(!case.stdout.contains("bssid:      ok"), "{}", case.stdout);
    assert!(!case.stderr.contains("WARNING: bssid:"), "{}", case.stderr);
}

#[test]
fn render_prints_each_plan_warning_once() {
    // #1373: `print_plan` printed the plan's warnings and so did its
    // caller — every WARNING came out twice, and a warning seen twice
    // reads as two problems. The exact lines, in order: one per warning.
    let positional = PROFILE.replace(
        "[uci_absent]",
        "[uci.\"dhcp.@dnsmasq[0]\"]\ninterface = [\"lan\"]\n\n\
         [uci.\"system.@system[0]\"]\nhostname = \"ap\"\n\n[uci_absent]",
    );
    let file = profile(&positional);
    let case = run(&["render", "--profile", &file, "--model-id", MODEL]);
    assert_eq!(case.code, 0, "{}{}", case.stdout, case.stderr);
    let why = "is matched by position: this plan does not create it, and applies wherever that \
               position is on the device — compare against a live state (check) before applying";
    let warnings: Vec<&str> = case
        .stderr
        .lines()
        .filter(|line| line.starts_with("WARNING: "))
        .collect();
    assert_eq!(
        warnings,
        vec![
            format!("WARNING: dhcp.@dnsmasq[0] {why}"),
            format!("WARNING: system.@system[0] {why}"),
        ],
        "stderr: {}",
        case.stderr
    );
    // and the plan itself still prints
    assert!(case.stdout.contains("plan:       "), "{}", case.stdout);
}

#[test]
fn two_ap_interfaces_on_one_address_are_a_finding_even_offline() {
    // the exit code does not move: the radios are not drift
    let twice = PROFILE.replace(
        "network = \"lan\"",
        "network = \"lan\"\nmacaddr = \"02:00:00:00:00:02\"",
    ) + r#"
[uci."wireless.other"]
section_type = "wifi-iface"
ssid = "guest"
key = "secret://env/CONWRT_PROFILE_TEST_PSK"
network = "lan"
macaddr = "02:00:00:00:00:02"
"#;
    let file = profile(&twice);
    let case = run(&["render", "--profile", &file, "--model-id", MODEL]);
    assert_eq!(case.code, 0, "{}{}", case.stdout, case.stderr);
    let finding = "wireless.ap and wireless.other declare the same macaddr 02:00:00:00:00:02 — \
                   two AP interfaces on one address";
    assert!(
        case.stdout.contains(&format!(
            "bssid:      1 finding(s)\n  {finding}\n  not checked: offline render: nothing \
             was read\n"
        )),
        "{}",
        case.stdout
    );
    assert!(
        case.stderr.contains(&format!("WARNING: bssid: {finding}")),
        "{}",
        case.stderr
    );
}

#[test]
fn a_scan_file_is_for_check_not_for_render() {
    let file = profile(PROFILE);
    let scan = scratch().join("scan.txt");
    std::fs::write(&scan, "BSS 02:00:00:00:00:05\n\tfreq: 2437\n\tSSID: home\n")
        .expect("write the scan");
    let shown = scan.to_str().expect("utf-8 path");
    let case = run(&[
        "render",
        "--profile",
        &file,
        "--model-id",
        MODEL,
        "--neighbors",
        shown,
    ]);
    assert_eq!(case.code, 0, "{}{}", case.stdout, case.stderr);
    assert!(
        case.stderr
            .contains("--neighbors is not read by `render`: nothing is compared offline"),
        "{}",
        case.stderr
    );
    // render contacted nothing, so the scan was not compared either
    assert!(
        case.stdout
            .contains("bssid:      not checked — offline render: nothing was read"),
        "{}",
        case.stdout
    );
}

#[test]
fn a_floor_the_model_does_not_meet_refuses_the_render() {
    let file = profile(&PROFILE.replace("packages = [", "min_openwrt = \"99.1\"\npackages = ["));
    let case = run(&["render", "--profile", &file, "--model-id", MODEL]);
    assert_eq!(case.code, 1, "{}{}", case.stdout, case.stderr);
    assert!(
        case.stderr.contains("planning refused")
            && case.stderr.contains("below this profile's floor 99.1"),
        "{}",
        case.stderr
    );
    assert!(case.stdout.is_empty(), "{}", case.stdout);
}

#[test]
fn a_profile_for_another_model_is_refused_before_anything_runs() {
    let file = profile(&PROFILE.replace("dlink-covr-x1860-a1", "dlink,covr-x1860-a1"));
    let case = run(&["render", "--profile", &file, "--model-id", MODEL]);
    assert_eq!(case.code, 2, "{}{}", case.stdout, case.stderr);
    assert!(
        case.stderr
            .contains("the profile is written for model \"dlink,covr-x1860-a1\""),
        "{}",
        case.stderr
    );

    let file = profile(PROFILE);
    let case = run(&["render", "--profile", &file, "--model-id", "no-such-model"]);
    assert_eq!(case.code, 2, "{}{}", case.stdout, case.stderr);
    assert!(
        case.stderr.contains("unknown model \"no-such-model\""),
        "{}",
        case.stderr
    );
}

#[test]
fn a_file_that_is_not_a_profile_is_refused_with_its_name() {
    let dir = scratch();
    let file = dir.join("broken.toml");
    std::fs::write(&file, "schema_version = \"profile.v2\"\nid = \"x\"\n").expect("write");
    let file = file.to_str().expect("utf-8").to_string();
    let case = run(&["render", "--profile", &file, "--model-id", MODEL]);
    assert_eq!(case.code, 2, "{}{}", case.stdout, case.stderr);
    assert!(
        case.stderr.contains("broken.toml") && case.stderr.contains("invalid profile"),
        "{}",
        case.stderr
    );

    // a section that declares nothing only asserts it exists: an empty
    // plan, not a commit with nothing behind it (this panicked once)
    let file = dir.join("empty-section.toml");
    std::fs::write(
        &file,
        "schema_version = \"profile.v1\"\nid = \"x\"\ndescription = \"d\"\n[uci.\"wireless.radio1\"]\n",
    )
    .expect("write");
    let file = file.to_str().expect("utf-8").to_string();
    let case = run(&["render", "--profile", &file, "--model-id", MODEL]);
    assert_eq!(case.code, 0, "{}{}", case.stdout, case.stderr);
    assert!(
        case.stdout
            .contains("plan:       0 line(s) to run, 0 verification check(s)"),
        "{}",
        case.stdout
    );
    assert!(!case.stdout.contains("uci commit"), "{}", case.stdout);

    let case = run(&[
        "render",
        "--profile",
        "/nonexistent/profile.toml",
        "--model-id",
        MODEL,
    ]);
    assert_eq!(case.code, 2);
    assert!(case.stderr.contains("cannot read"), "{}", case.stderr);
}

#[test]
fn check_and_apply_need_an_ip() {
    let file = profile(PROFILE);
    for action in ["check", "apply"] {
        let case = run(&[action, "--profile", &file, "--model-id", MODEL]);
        assert_eq!(case.code, 2, "{action}: {}{}", case.stdout, case.stderr);
        assert!(
            case.stderr
                .contains("--ip is required for `check` and `apply`"),
            "{action}: {}",
            case.stderr
        );
    }
}

#[test]
fn trust_flags_are_alternatives() {
    let file = profile(PROFILE);
    let case = run(&[
        "check",
        "--profile",
        &file,
        "--model-id",
        MODEL,
        "--ip",
        "127.0.0.1",
        "--trust-host-key",
        "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "--learn-host-key",
    ]);
    assert_eq!(case.code, 2, "{}{}", case.stdout, case.stderr);
    assert!(case.stderr.contains("are alternatives"), "{}", case.stderr);
    // nothing was connected to: no host key line
    assert!(!case.stdout.contains("host key:"), "{}", case.stdout);
}

#[test]
fn a_device_that_cannot_be_reached_exits_two_and_writes_no_known_hosts() {
    // a port that was open a moment ago and is closed now
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("addr").port().to_string()
    };
    let file = profile(PROFILE);
    let case = run(&[
        "apply",
        "--profile",
        &file,
        "--model-id",
        MODEL,
        "--ip",
        "127.0.0.1",
        "--port",
        &port,
        // credentials come first: without any, nothing is even dialled
        "--password",
        "not-used-the-port-is-closed",
        "--execute",
    ]);
    assert_eq!(case.code, 2, "{}{}", case.stdout, case.stderr);
    assert!(case.stderr.contains("connect failed"), "{}", case.stderr);
    assert!(case.stdout.is_empty(), "{}", case.stdout);
    assert!(!case.stderr.contains("fate is unknown"), "{}", case.stderr);
    assert!(
        !known_hosts().exists(),
        "a failed connection must not create a known-hosts file"
    );
}

// ---- #1357: `check --json` --------------------------------------------

/// A port that was open a moment ago and is closed now.
fn closed_port() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("addr").port().to_string()
}

fn one_object(case: &Case) -> serde_json::Value {
    serde_json::from_str(&case.stdout).expect("stdout is one JSON object")
}

#[test]
fn check_json_without_an_ip_is_one_object_that_names_the_usage_error() {
    // the exit code and the stderr text are as without the flag; stdout,
    // which held nothing, now holds the verdict in stable keys
    let file = profile(PROFILE);
    let case = run(&["check", "--profile", &file, "--model-id", MODEL, "--json"]);
    assert_eq!(case.code, 2, "{}{}", case.stdout, case.stderr);
    assert!(
        case.stderr
            .contains("--ip is required for `check` and `apply`"),
        "{}",
        case.stderr
    );
    let object = one_object(&case);
    assert_eq!(object["schema"], "conwrt.profile-check.v1");
    assert_eq!(object["verdict"], "error");
    assert_eq!(object["exit"], 2);
    assert_eq!(object["refusal"]["kind"], "usage");
    assert!(
        object["refusal"]["message"]
            .as_str()
            .unwrap()
            .contains("--ip is required"),
        "{object}"
    );
    // nothing about the device is known, and each is said to be unknown
    for key in ["drift", "host_key", "staged", "would_arm_deadman", "bssid"] {
        assert!(object[key].is_null(), "{key}: {object}");
    }
}

#[test]
fn check_json_on_an_unreachable_device_names_the_transport_failure() {
    let file = profile(PROFILE);
    let case = run(&[
        "check",
        "--profile",
        &file,
        "--model-id",
        MODEL,
        "--ip",
        "127.0.0.1",
        "--port",
        &closed_port(),
        // credentials come first: without any, nothing is even dialled
        "--password",
        "not-used-the-port-is-closed",
        "--json",
    ]);
    assert_eq!(case.code, 2, "{}{}", case.stdout, case.stderr);
    assert!(case.stderr.contains("connect failed"), "{}", case.stderr);
    let object = one_object(&case);
    assert_eq!(object["verdict"], "error");
    assert_eq!(object["exit"], 2);
    assert_eq!(object["refusal"]["kind"], "transport");
    assert!(
        object["refusal"]["message"]
            .as_str()
            .unwrap()
            .starts_with("connect failed"),
        "{object}"
    );
    // nothing was presented that was trusted
    assert!(object["host_key"].is_null(), "{object}");
    assert!(!known_hosts().exists(), "no known-hosts file");
}

#[test]
fn apply_with_execute_refuses_json_and_says_why() {
    let file = profile(PROFILE);
    let case = run(&[
        "apply",
        "--profile",
        &file,
        "--model-id",
        MODEL,
        "--ip",
        "127.0.0.1",
        "--password",
        "not-dialled",
        "--execute",
        "--json",
    ]);
    assert_eq!(case.code, 2, "{}{}", case.stdout, case.stderr);
    assert!(
        case.stderr.contains("--json is for `check`"),
        "{}",
        case.stderr
    );
    assert_eq!(one_object(&case)["refusal"]["kind"], "usage");
    // refused before anything was dialled
    assert!(!case.stderr.contains("connect failed"), "{}", case.stderr);
}

#[test]
fn without_the_flag_stdout_holds_no_object() {
    // the text is what it was: a usage error prints nothing on stdout
    let file = profile(PROFILE);
    let case = run(&["check", "--profile", &file, "--model-id", MODEL]);
    assert_eq!(case.code, 2);
    assert!(case.stdout.is_empty(), "{}", case.stdout);
}

#[test]
fn help_names_the_flag() {
    let case = run(&["check", "--help"]);
    assert!(case.code == 0, "{}", case.stderr);
    assert!(case.stdout.contains("--json"), "{}", case.stdout);
}

#[test]
fn help_names_the_three_actions_and_the_gates() {
    let Output { stdout, .. } = conwrt()
        .args(["profile", "--help"])
        .output()
        .expect("run conwrt profile --help");
    let stdout = String::from_utf8_lossy(&stdout);
    assert!(
        stdout.contains("Usage: conwrt profile <COMMAND>"),
        "{stdout}"
    );
    for needle in ["render", "check", "apply"] {
        assert!(stdout.contains(needle), "missing {needle:?} in:\n{stdout}");
    }
    // the flags belong to each verb, so they can follow it
    let Output { stdout, .. } = conwrt()
        .args(["profile", "apply", "--help"])
        .output()
        .expect("run conwrt profile apply --help");
    let stdout = String::from_utf8_lossy(&stdout);
    assert!(
        stdout.contains(
            "Usage: conwrt profile apply [OPTIONS] --profile <PROFILE> --model-id <MODEL_ID>"
        ),
        "{stdout}"
    );
    for needle in [
        "--profile",
        "--model-id",
        "--ip",
        "--trust-host-key",
        "--learn-host-key",
        "--relearn-host-key",
        "--neighbors",
        "--execute",
    ] {
        assert!(stdout.contains(needle), "missing {needle:?} in:\n{stdout}");
    }
    // `check` has no --execute: it cannot change anything
    let Output { stdout, .. } = conwrt()
        .args(["profile", "check", "--help"])
        .output()
        .expect("run conwrt profile check --help");
    let stdout = String::from_utf8_lossy(&stdout);
    assert!(!stdout.contains("--execute"), "{stdout}");
    assert!(
        stdout.contains(
            "Usage: conwrt profile check [OPTIONS] --profile <PROFILE> --model-id <MODEL_ID>"
        ),
        "{stdout}"
    );
}
