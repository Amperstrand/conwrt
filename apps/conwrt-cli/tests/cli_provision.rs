//! Binary integration tests for `conwrt provision` (docs/PROVISION-V1.md):
//! the envelope builder (the only place where the fleet keys and a
//! profile's secrets meet), the serving store as a real child process,
//! the ack ledger reader, and the fleet keygen.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use conwrt_provision::envelope::{Envelope, Payload};
use conwrt_provision::keys::{device_key, hex, parse_key32};
use conwrt_provision::server::Store;

const MODEL: &str = "dlink-covr-x1860-a1";
const MAC: &str = "dc:b8:08:6c:00:01";
const MAC12: &str = "dcb8086c0001";
const FLEET_SALT: &str = "cli-test-fleet-salt";
const PSK: &str = "correct-horse-battery";
/// A TEST-ONLY fleet seed (never a real key).
const FLEET_SEED: [u8; 32] = [3u8; 32];

fn conwrt() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_conwrt"));
    command.env("CONWRT_PROFILE_TEST_PSK", PSK);
    command
}

fn repo_models() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../models")
        .to_str()
        .expect("utf-8 path")
        .to_string()
}

fn scratch(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("conwrt-cli-provision-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn profile(dir: &Path) -> String {
    let file = dir.join("profile.toml");
    std::fs::write(
        &file,
        r#"
schema_version = "profile.v1"
id = "prov-ap"
description = "a provisioned AP"
model = "dlink-covr-x1860-a1"
packages = ["ip-bridge"]

[uci."wireless.ap"]
section_type = "wifi-iface"
ssid = "provisioned"
key = "secret://env/CONWRT_PROFILE_TEST_PSK"
network = "lan"

[uci_absent]
sections = ["wireless.default_radio0"]

[hooks]
wifi = true
"#,
    )
    .expect("write the profile");
    file.to_str().expect("utf-8 path").to_string()
}

fn fleet_files(dir: &Path) -> (String, String) {
    let salt = dir.join("fleet-salt");
    std::fs::write(&salt, format!("{FLEET_SALT}\n")).expect("salt file");
    let seed = dir.join("fleet-seed");
    std::fs::write(&seed, hex(&FLEET_SEED)).expect("seed file");
    (
        salt.to_str().expect("utf-8").to_string(),
        seed.to_str().expect("utf-8").to_string(),
    )
}

/// Build one envelope; returns the store dir.
fn build_envelope(dir: &Path, epoch: &str) -> (String, String) {
    let (salt, seed) = fleet_files(dir);
    let out = dir.join("store");
    let output = conwrt()
        .args(["provision", "envelope"])
        .arg("--profile")
        .arg(profile(dir))
        .args(["--model-id", MODEL])
        .args(["--mac", MAC])
        .args(["--epoch", epoch])
        .arg("--fleet-salt-file")
        .arg(&salt)
        .arg("--signing-key-file")
        .arg(&seed)
        .arg("--out")
        .arg(&out)
        .args(["--dir", &repo_models()])
        .output()
        .expect("run conwrt provision envelope");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    (stdout.into_owned(), stderr.into_owned())
}

fn open_envelope(dir: &Path) -> Payload {
    let bytes = std::fs::read(dir.join("store/envelopes").join(format!("{MAC12}.json")))
        .expect("the envelope file");
    let envelope: Envelope = serde_json::from_slice(&bytes).expect("parses");
    let key = device_key(MAC12, FLEET_SALT).expect("device key");
    let pub_bytes =
        parse_key32(&conwrt_provision::keys::fleet_public_hex(&FLEET_SEED)).expect("pub");
    envelope
        .open(MAC12, &key, &pub_bytes)
        .expect("the CLI-built envelope opens with the derived key")
}

#[test]
fn envelope_seals_the_instantiated_plan_and_hides_the_secret() {
    let dir = scratch("envelope");
    let (stdout, stderr) = build_envelope(&dir, "1");

    // the sealed bytes carry no plaintext and no secret
    let sealed = std::fs::read(dir.join("store/envelopes").join(format!("{MAC12}.json"))).unwrap();
    let sealed_text = String::from_utf8_lossy(&sealed);
    assert!(!sealed_text.contains(PSK), "{sealed_text}");
    assert!(!sealed_text.contains("ip-bridge"), "{sealed_text}");
    assert!(!stdout.contains(PSK), "{stdout}");
    assert!(!stderr.contains(PSK), "{stderr}");

    // opening it with the derived key yields the instantiated plan
    let payload = open_envelope(&dir);
    assert_eq!(payload.epoch, 1);
    assert_eq!(payload.profile_id, "profile.v1:prov-ap");
    assert!(payload.script.contains("install package ip-bridge"));
    assert!(payload.script.contains("wifi reload"));
    assert!(
        payload.script.contains(PSK),
        "the payload is the instantiated plan — the secret is inside the seal"
    );
    assert!(
        payload
            .checks
            .iter()
            .any(|check| check.description.contains("wireless.ap.key"))
    );

    // auto-epoch: the second build is one past the first
    build_envelope(&dir, "auto");
    assert_eq!(open_envelope(&dir).epoch, 2);
}

#[test]
fn a_network_restarting_profile_seals_the_deadman_lifecycle() {
    let dir = scratch("deadman");
    // hooks.services = ["network"]: the plan reloads networking, so the
    // sealed script must be the GUARDED lifecycle — the deadman arm
    // (snapshot + detached revert + cancel window), not a bare plan
    let file = dir.join("network-profile.toml");
    std::fs::write(
        &file,
        r#"
schema_version = "profile.v1"
id = "net-ap"
description = "a network-reloading AP"
model = "dlink-covr-x1860-a1"

[uci."wireless.ap"]
section_type = "wifi-iface"
ssid = "provisioned"
key = "secret://env/CONWRT_PROFILE_TEST_PSK"
network = "lan"

[hooks]
services = ["network"]
"#,
    )
    .expect("write the profile");
    let (salt, seed) = fleet_files(&dir);
    let out = dir.join("store");
    let output = conwrt()
        .args(["provision", "envelope"])
        .arg("--profile")
        .arg(&file)
        .args(["--model-id", MODEL])
        .args(["--mac", MAC])
        .args(["--epoch", "1"])
        .arg("--fleet-salt-file")
        .arg(&salt)
        .arg("--signing-key-file")
        .arg(&seed)
        .arg("--out")
        .arg(&out)
        .args(["--deadman-window", "120"])
        .args(["--dir", &repo_models()])
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stdout.contains("deadman armed"), "{stdout}");

    let payload = open_envelope(&dir);
    assert!(payload.deadman, "the payload declares the arm");
    assert!(
        payload.script.contains("/tmp/conwrt-deadman"),
        "the sealed script arms the deadman:\n{}",
        payload.script
    );
    assert!(
        payload.script.contains("revert.sh"),
        "the detached revert script is staged"
    );
    assert!(
        payload.script.contains("revert staged uci baselines"),
        "the staged-uci revert preamble is present"
    );
    // 120s window, 5s poll → 24 polls baked into the revert loop
    assert!(
        payload.script.contains("-lt 24"),
        "the window is the argument: {}",
        "120s"
    );
}

#[test]
fn a_stale_epoch_is_refused_at_build_time() {
    let dir = scratch("stale");
    build_envelope(&dir, "7");
    let (salt, seed) = fleet_files(&dir);
    let out = dir.join("store"); // the SAME store: epoch 7 is already there
    let output = conwrt()
        .args(["provision", "envelope"])
        .arg("--profile")
        .arg(profile(&dir))
        .args(["--model-id", MODEL])
        .args(["--mac", MAC])
        .args(["--epoch", "7"])
        .arg("--fleet-salt-file")
        .arg(&salt)
        .arg("--signing-key-file")
        .arg(&seed)
        .arg("--out")
        .arg(&out)
        .args(["--dir", &repo_models()])
        .output()
        .expect("run");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        stderr.contains("not newer"),
        "expected the staleness refusal, got: {stderr}"
    );
}

#[test]
fn an_unresolvable_secret_refuses_before_anything_is_sealed() {
    let dir = scratch("unresolved");
    let (salt, seed) = fleet_files(&dir);
    let out = dir.join("store");
    // no CONWRT_PROFILE_TEST_PSK in this child's environment
    let output = Command::new(env!("CARGO_BIN_EXE_conwrt"))
        .env_remove("CONWRT_PROFILE_TEST_PSK")
        .args(["provision", "envelope"])
        .arg("--profile")
        .arg(profile(&dir))
        .args(["--model-id", MODEL])
        .args(["--mac", MAC])
        .args(["--epoch", "1"])
        .arg("--fleet-salt-file")
        .arg(&salt)
        .arg("--signing-key-file")
        .arg(&seed)
        .arg("--out")
        .arg(&out)
        .args(["--dir", &repo_models()])
        .output()
        .expect("run");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        stderr.contains("placeholders") || stderr.contains("unresolved"),
        "expected the placeholder refusal, got: {stderr}"
    );
    assert!(!out.join("envelopes").join(format!("{MAC12}.json")).exists());
}

/// Serve the store as a child process; returns the child and its bound
/// address (parsed from the startup line on stderr).
fn serve_child(dir: &Path) -> (Child, String) {
    let store = dir.join("store");
    let mut child = conwrt()
        .args(["provision", "serve"])
        .arg("--dir")
        .arg(&store)
        .args(["--bind", "127.0.0.1:0"])
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn conwrt provision serve");
    let stderr = child.stderr.take().expect("stderr piped");
    let mut line = String::new();
    {
        let mut reader = BufReader::new(stderr);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            line.clear();
            let n = reader.read_line(&mut line).expect("read the startup line");
            if n > 0 && line.contains("on 127.0.0.1:") {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the server never announced its address"
            );
        }
    }
    // the reader holds the pipe; drop it so the child is not blocked
    let address = line
        .rsplit("on ")
        .next()
        .and_then(|tail| tail.split_whitespace().next())
        .expect("parse the bound address")
        .to_string();
    (child, address)
}

fn http_get(address: &str, path: &str) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(address).expect("connect to the server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .expect("request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("response");
    let text = String::from_utf8_lossy(&raw).to_string();
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.as_bytes().to_vec())
        .unwrap_or_default();
    (text, body)
}

#[test]
fn serve_answers_the_envelope_and_404s_the_unknown() {
    let dir = scratch("serve");
    build_envelope(&dir, "1");
    let (mut child, address) = serve_child(&dir);

    let (head, body) = http_get(&address, &format!("/device/{MAC12}/envelope"));
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let envelope: Envelope = serde_json::from_slice(&body).expect("served envelope parses");
    assert_eq!(envelope.device, MAC12);

    let (head, _) = http_get(&address, "/device/000000000000/envelope");
    assert!(head.starts_with("HTTP/1.1 404"), "{head}");

    let (head, _) = http_get(&address, "/etc/passwd");
    assert!(head.starts_with("HTTP/1.1 404"), "{head}");

    child.kill().expect("kill the server");
    let _ = child.wait();
}

#[test]
fn acks_and_keygen_read_and_write_the_expected_files() {
    let dir = scratch("acks");
    // empty ledger: a clean statement, not silence
    let output = conwrt()
        .args(["provision", "acks"])
        .arg("--dir")
        .arg(dir.join("store"))
        .output()
        .expect("run conwrt provision acks");
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "no acks yet"
    );

    // keygen: a fresh 0600 seed, twice-different
    let first = dir.join("seed-1");
    let output = conwrt()
        .args(["provision", "keygen"])
        .arg("--out")
        .arg(&first)
        .output()
        .expect("run keygen");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::fs::read_to_string(&first).expect("seed written");
    assert!(parse_key32(&text).is_ok(), "{text}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&first).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "the seed file is 0600");
    }
    let second = dir.join("seed-2");
    conwrt()
        .args(["provision", "keygen"])
        .arg("--out")
        .arg(&second)
        .output()
        .expect("run keygen again");
    assert_ne!(
        std::fs::read_to_string(&first).unwrap(),
        std::fs::read_to_string(&second).unwrap()
    );
}

/// The ledger reads a pending revert as one. An ack whose checks all
/// passed but whose recovery was never cancelled is not a completed epoch,
/// and the row must say so before anyone counts green rows.
#[test]
fn the_ledger_names_a_pending_revert_and_never_prints_it_as_complete() {
    let dir = scratch("ledger");
    let store = Store::new(&dir).expect("store");
    let ack = |mac12: &str, applied: bool, pass: bool, deadman_cancelled: bool| {
        conwrt_provision::agent::Ack {
            device: mac12.into(),
            epoch: 1,
            checks: vec![conwrt_provision::agent::AckCheck {
                description: "a check".into(),
                pass,
            }],
            applied,
            deadman_cancelled,
            sent_unix: 42,
        }
    };
    store
        .put_ack("aabbccddeeff", &ack("aabbccddeeff", true, true, false))
        .unwrap();
    store
        .put_ack("112233445566", &ack("112233445566", true, true, true))
        .unwrap();
    store
        .put_ack("112233445577", &ack("112233445577", true, false, true))
        .unwrap();
    store
        .put_ack("112233445588", &ack("112233445588", false, true, false))
        .unwrap();
    // #1359: one recorded as it arrived — with the address it was posted
    // from and the time the server received it
    store
        .record_ack(
            "112233445599",
            &ack("112233445599", true, true, true),
            Some("10.0.0.7"),
            1_735_123_456,
        )
        .unwrap();

    let output = conwrt()
        .args(["provision", "acks"])
        .arg("--dir")
        .arg(&dir)
        .output()
        .expect("run conwrt provision acks");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let row = |mac12: &str| {
        stdout
            .lines()
            .find(|line| line.starts_with(mac12))
            .unwrap_or_else(|| panic!("no row for {mac12}:\n{stdout}"))
            .to_string()
    };
    // #1359: every row is followed by where the ack came from and when it
    // arrived — the door for the SSH oracle, which a mac12 does not give
    let from_line = |mac12: &str| {
        let lines: Vec<&str> = stdout.lines().collect();
        let start = lines
            .iter()
            .position(|line| line.starts_with(mac12))
            .unwrap_or_else(|| panic!("no row for {mac12}:\n{stdout}"));
        lines[start + 1..]
            .iter()
            .find(|line| line.trim_start().starts_with("from "))
            .unwrap_or_else(|| panic!("no source line for {mac12}:\n{stdout}"))
            .trim()
            .to_string()
    };
    assert_eq!(
        from_line("112233445599"),
        "from 10.0.0.7, at 2024-12-25T10:44:16 UTC (unix 1735123456); \
         the device says it sent at unix 42"
    );
    // a ledger written before the server recorded the two says so, per row
    assert_eq!(
        from_line("112233445566"),
        "from an address the ledger did not record, at a time the ledger did not record; \
         the device says it sent at unix 42"
    );
    assert!(row("112233445599").contains("complete"));
    let pending = row("aabbccddeeff");
    assert!(
        pending.contains("1/1 checks pass") && pending.contains("RECOVERY PENDING"),
        "{pending}"
    );
    assert!(stdout.contains("PENDING REVERT"), "{stdout}");
    assert!(row("112233445566").contains("complete"));
    assert!(row("112233445577").contains("checks FAILED"));
    let failed = row("112233445588");
    assert!(
        failed.contains("apply script FAILED") && !failed.contains("RECOVERY PENDING"),
        "{failed}"
    );
}

/// A sanity pin on the store API the tests rely on.
#[test]
fn the_store_layout_is_envelopes_and_acks() {
    let dir = scratch("layout");
    let store = Store::new(&dir).expect("store");
    let ack = conwrt_provision::agent::Ack {
        device: MAC12.into(),
        epoch: 1,
        checks: vec![conwrt_provision::agent::AckCheck {
            description: "ok".into(),
            pass: true,
        }],
        applied: true,
        deadman_cancelled: true,
        sent_unix: 42,
    };
    store.put_ack(MAC12, &ack).unwrap();
    assert!(dir.join("acks").join(format!("{MAC12}.json")).exists());
    assert_eq!(store.get_ack(MAC12).as_ref(), Some(&ack));
}

#[test]
fn an_artifact_is_content_addressed_and_rides_the_envelope() {
    let dir = scratch("artifact");
    // a "backend binary" with a known digest
    let backend = dir.join("backend");
    std::fs::write(&backend, b"#!/bin/sh\necho tollgate\n").unwrap();
    let digest = {
        use sha2::Digest as _;
        let d: [u8; 32] = sha2::Sha256::digest(b"#!/bin/sh\necho tollgate\n").into();
        conwrt_provision::keys::hex(&d)
    };
    let out = dir.join("store");
    let output = conwrt()
        .args(["provision", "artifact"])
        .arg("--file")
        .arg(&backend)
        .arg("--out")
        .arg(&out)
        .output()
        .expect("run conwrt provision artifact");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains(&digest), "{stdout}");
    assert!(std::fs::read(out.join("artifacts").join(&digest)).is_ok());

    // and the envelope builder splices its steps + the digest check
    let (salt, seed) = fleet_files(&dir);
    let output = conwrt()
        .args(["provision", "envelope"])
        .arg("--profile")
        .arg(profile(&dir))
        .args(["--model-id", MODEL])
        .args(["--mac", MAC])
        .args(["--epoch", "1"])
        .arg("--fleet-salt-file")
        .arg(&salt)
        .arg("--signing-key-file")
        .arg(&seed)
        .arg("--out")
        .arg(&out)
        .arg("--artifact")
        .arg(format!("{digest}:backend:/usr/bin:755"))
        .args(["--dir", &repo_models()])
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stdout.contains("1 artifact(s)"), "{stdout}");

    let payload = open_envelope(&dir);
    assert!(
        payload.script.contains(&format!("/artifact/{digest}")),
        "the fetch targets the content-addressed route"
    );
    assert!(
        payload.script.contains("CONWRT_PROVISION_SERVER"),
        "the fetch resolves the server through the agent's env"
    );
    assert!(
        payload.script.contains("sha256sum -c -"),
        "the digest is verified before install"
    );
    // #1382: the steps run FIRST — right after `set -e`, before the
    // plan's first step — and place the file by rename, with applets a
    // stock OpenWrt has (`install` is not one of them)
    let script = &payload.script;
    let set_e = script.find("set -e\n").expect("set -e");
    let fetch = script
        .find(&format!("/artifact/{digest}"))
        .expect("the fetch");
    let plan_step = script
        .find("# install package ip-bridge")
        .expect("the plan's first step");
    assert!(set_e < fetch && fetch < plan_step, "{script}");
    assert!(
        script.contains("cp '/tmp/conwrt-provision.backend' '/usr/bin/backend.new'\n"),
        "{script}"
    );
    assert!(
        script.contains("chmod 755 '/usr/bin/backend.new'\n"),
        "{script}"
    );
    assert!(
        script.contains("mv -f '/usr/bin/backend.new' '/usr/bin/backend'\n"),
        "{script}"
    );
    assert!(!script.contains("install -"), "{script}");
    let check = payload
        .checks
        .iter()
        .find(|c| c.description.contains("fleet-signed artifact"))
        .expect("the artifact digest check");
    assert!(check.command.contains(&digest));
}

#[test]
fn an_envelope_is_refused_for_an_artifact_the_store_does_not_have() {
    // #1382: the builder used to seal an envelope for any well-formed
    // spec. On the device that envelope ran the plan and then died at
    // the fetch — every cycle, because the epoch never completed. The
    // store is read back before anything is sealed.
    let dir = scratch("artifact-not-stored");
    let backend = dir.join("backend");
    std::fs::write(&backend, b"#!/bin/sh\necho tollgate\n").unwrap();
    let digest = {
        use sha2::Digest as _;
        let d: [u8; 32] = sha2::Sha256::digest(b"#!/bin/sh\necho tollgate\n").into();
        conwrt_provision::keys::hex(&d)
    };
    let (salt, seed) = fleet_files(&dir);
    let spec = format!("{digest}:backend:/usr/bin:755");
    let put = |out: &Path| {
        let output = conwrt()
            .args(["provision", "artifact"])
            .arg("--file")
            .arg(&backend)
            .arg("--out")
            .arg(out)
            .output()
            .expect("run conwrt provision artifact");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    let build = |out: &Path| {
        conwrt()
            .args(["provision", "envelope"])
            .arg("--profile")
            .arg(profile(&dir))
            .args(["--model-id", MODEL])
            .args(["--mac", MAC])
            .args(["--epoch", "1"])
            .arg("--fleet-salt-file")
            .arg(&salt)
            .arg("--signing-key-file")
            .arg(&seed)
            .arg("--out")
            .arg(out)
            .arg("--artifact")
            .arg(&spec)
            .args(["--dir", &repo_models()])
            .output()
            .expect("run")
    };
    let sealed = |out: &Path| -> usize {
        std::fs::read_dir(out.join("envelopes"))
            .map(|entries| entries.filter_map(Result::ok).count())
            .unwrap_or(0)
    };

    // the control: the same command succeeds against a store that holds it
    let held = dir.join("store-held");
    put(&held);
    let output = build(&held);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(sealed(&held), 1);

    // never placed: refused by name, and nothing is sealed
    let absent = dir.join("store-absent");
    let output = build(&absent);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "an absent artifact must be refused"
    );
    assert!(stderr.contains("--artifact"), "{stderr}");
    assert!(stderr.contains("is not in"), "{stderr}");
    assert!(
        stderr.contains(&format!("{}/artifacts/{digest}", absent.display())),
        "{stderr}"
    );
    assert_eq!(sealed(&absent), 0, "a refused artifact must seal nothing");

    // placed, then changed under its name: refused as corrupt — a
    // different message, because the repair is different
    let corrupt = dir.join("store-corrupt");
    put(&corrupt);
    std::fs::write(corrupt.join("artifacts").join(&digest), b"other bytes").unwrap();
    let output = build(&corrupt);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "a corrupt artifact must be refused"
    );
    assert!(stderr.contains("is in the store but hashes to"), "{stderr}");
    assert!(!stderr.contains("is not in"), "{stderr}");
    assert_eq!(sealed(&corrupt), 0);
}

#[test]
fn malformed_artifact_specs_are_refused_not_quoted() {
    let dir = scratch("artifact-refusals");
    let (salt, seed) = fleet_files(&dir);
    let out = dir.join("store");
    let zeros = "0".repeat(64);
    for bad in [
        "not-a-sha:backend:/usr/bin:755".to_string(),
        format!("{zeros}:back end:/usr/bin:755"), // space in name
        format!("{zeros}:backend:usr/bin:755"),   // relative dest
        format!("{zeros}:backend:/usr/bin:9999"), // bad mode
        format!("{zeros}:backend:/usr/bin"),      // 3 parts
        format!("{zeros}:.:/usr/bin:755"),        // `.` names a directory
        format!("{zeros}:..:/usr/bin:755"),       // so does `..`
    ] {
        let output = conwrt()
            .args(["provision", "envelope"])
            .arg("--profile")
            .arg(profile(&dir))
            .args(["--model-id", MODEL])
            .args(["--mac", MAC])
            .args(["--epoch", "1"])
            .arg("--fleet-salt-file")
            .arg(&salt)
            .arg("--signing-key-file")
            .arg(&seed)
            .arg("--out")
            .arg(&out)
            .arg("--artifact")
            .arg(&bad)
            .args(["--dir", &repo_models()])
            .output()
            .expect("run");
        assert!(!output.status.success(), "the spec {bad:?} must be refused");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("--artifact"),
            "the refusal names the argument"
        );
    }
}
