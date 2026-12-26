//! Binary integration tests for `conwrt image` (#117 parity slice for
//! firmware-manager.py `request`): the REAL CLI against an httpmock ASU —
//! submit → poll → download → verify → cache, then the cache
//! short-circuit. Model coordinates are mirrored from the real corpus at
//! runtime so the test tracks corpus drift instead of pinning copies.

use std::path::PathBuf;
use std::process::Command;

use httpmock::prelude::*;
use serde_json::json;
use sha2::{Digest, Sha256};

const FIRMWARE_BYTES: &[u8] = b"conwrt image parity slice stand-in firmware bytes";

fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path)
}

fn conwrt() -> Command {
    Command::new(env!("CARGO_BIN_EXE_conwrt"))
}

struct ModelCoords {
    target: String,
    profile: String,
    version: String,
}

fn model_coords() -> ModelCoords {
    let model: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(repo("../../models/dlink-covr-x1860-a1.json")).expect("model"),
    )
    .expect("parse model");
    ModelCoords {
        target: model["openwrt"]["target"].as_str().expect("target").into(),
        profile: model["openwrt"]["profile"]
            .as_str()
            .expect("profile")
            .into(),
        version: model["openwrt"]["version"]
            .as_str()
            .expect("version")
            .into(),
    }
}

fn mount_asu(server: &MockServer) -> httpmock::Mock<'_> {
    let m = model_coords();
    // The submit mock counts hits across BOTH runs: the cache
    // short-circuit must never resubmit.
    let submit = server.mock(|when, then| {
        when.method(POST)
            .path("/api/v1/build")
            .body_contains(format!("\"profile\":\"{}\"", m.profile))
            .body_contains("\"packages\":[\"curl\"]");
        then.status(200).json_body(json!({
            "request_hash": "hash123",
            "status": 202,
        }));
    });
    server.mock(|when, then| {
        when.method(GET).path("/api/v1/build/hash123");
        then.status(200).json_body(json!({
            "request_hash": "hash123",
            "status": 200,
            "distro": "openwrt",
            "version": m.version,
            "version_code": "r2782-9gef7f5a",
            "target": m.target,
            "profile": m.profile,
            "packages": {"curl": "8.9.1-r1"},
            "images": [{
                "name": "fw-squashfs-sysupgrade.bin",
                "sha256": sha256_hex(FIRMWARE_BYTES),
                "size": FIRMWARE_BYTES.len(),
                "type": "sysupgrade",
            }],
            "bin_dir": "07/ab",
            "build_at": "2026-10-16T10:00:00",
            "enqueued_at": "2026-10-16T09:59:00",
            "id": 42,
        }));
    });
    server.mock(|when, then| {
        when.method(GET)
            .path("/store/07/ab/fw-squashfs-sysupgrade.bin");
        then.status(200).body(FIRMWARE_BYTES);
    });
    submit
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn run_image(server: &MockServer, images_root: &std::path::Path) -> std::process::Output {
    image_command(server, images_root)
        .output()
        .expect("run conwrt image")
}

/// `conwrt image` against *server*, from an environment that says nothing
/// about self-hosted builders or about the override — whatever the host
/// running the tests has in its own.
fn image_command(server: &MockServer, images_root: &std::path::Path) -> Command {
    let mut command = conwrt();
    command
        .env("CONWRT_ASU_BASE", server.base_url())
        .env("CONWRT_ASU_POLL_MS", "10")
        .env_remove("CONWRT_SELF_HOSTED_ASU")
        .env_remove("CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU")
        .args([
            "image",
            "--model-id",
            "dlink-covr-x1860-a1",
            "--packages",
            "curl",
            "--images-root",
            images_root.to_str().unwrap(),
            "--dir",
            repo("../../models").to_str().unwrap(),
        ]);
    command
}

/// The one cache directory of a profile: `images/<ASU profile>/<cache key>/`.
fn only_cache_dir(images_root: &std::path::Path) -> PathBuf {
    let profile_dir = images_root.join(model_coords().profile);
    std::fs::read_dir(&profile_dir)
        .expect("profile dir")
        .next()
        .expect("one cache dir")
        .expect("entry")
        .path()
}

fn stderr_of(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

// --- the fleet-secret gate ---------------------------------------------------
//
// A defaults file generated with a fleet-wide secret in it carries the
// profile pipeline's marker line (scripts/profile/plan.py). The real CLI
// must refuse it for a builder that was not declared self-hosted, before
// anything is sent; the mock counts.

/// The first line the profile pipeline writes into a generated defaults
/// script that carries fleet-wide secret material.
const MARKED_DEFAULTS: &str =
    "# conwrt-fleet-secret: yes\nuci set system.@system[0].hostname='probe'\n";
const PLAIN_DEFAULTS: &str = "uci set system.@system[0].hostname='probe'\n";
// A v1 fleet derivation line with the salt in place, and no marker.
const SHAPED_DEFAULTS: &str =
    "_pw=$(printf '%s' \"conwrt-fleet-v1:root:salthatismorethan8:$_m\" | sha256sum)\n";

fn defaults_file(dir: &std::path::Path, text: &str) -> PathBuf {
    let path = dir.join("defaults.sh");
    std::fs::write(&path, text).expect("write defaults");
    path
}

/// Every request the mock ASU received, whatever it was.
fn any_request_mock(server: &MockServer) -> httpmock::Mock<'_> {
    server.mock(|when, then| {
        when.any_request();
        then.status(500);
    })
}

#[test]
fn a_marked_defaults_file_is_refused_and_nothing_is_sent() {
    let server = MockServer::start();
    let submit = mount_asu(&server);
    let anything = any_request_mock(&server);
    let root = tempfile::tempdir().expect("tempdir");
    let marked = defaults_file(root.path(), MARKED_DEFAULTS);

    let out = image_command(&server, root.path())
        .arg("--defaults")
        .arg(marked)
        .output()
        .expect("run conwrt image");

    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("ERROR: REFUSED: this image request carries fleet-wide secret material"),
        "{stderr}"
    );
    assert!(
        stderr
            .contains("step(s) carrying it: the defaults file carries fleet-wide secret material"),
        "{stderr}"
    );
    assert!(
        stderr.contains("CONWRT_SELF_HOSTED_ASU=")
            && stderr.contains("CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU=1"),
        "{stderr}"
    );
    assert_eq!(
        stderr.matches("REFUSED").count(),
        1,
        "one message: {stderr}"
    );
    assert!(
        !stderr.contains("hostname='probe'"),
        "no script text: {stderr}"
    );
    assert_eq!(
        submit.hits(),
        0,
        "a refused request must not reach the builder"
    );
    assert_eq!(anything.hits(), 0, "nothing at all is sent");
    assert!(
        !root.path().join(model_coords().profile).exists(),
        "nothing is cached for a refused request"
    );
}

#[test]
fn a_v1_derivation_line_is_refused_with_no_marker_at_all() {
    let server = MockServer::start();
    let submit = mount_asu(&server);
    let root = tempfile::tempdir().expect("tempdir");
    let shaped = defaults_file(root.path(), SHAPED_DEFAULTS);

    let out = image_command(&server, root.path())
        .arg("--defaults")
        .arg(shaped)
        .output()
        .expect("run conwrt image");

    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("ERROR: REFUSED"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(submit.hits(), 0);
    assert!(
        !stderr_of(&out).contains("salthatismorethan8"),
        "no salt on stderr"
    );
}

#[test]
fn a_marked_defaults_file_goes_to_a_builder_listed_as_self_hosted() {
    let server = MockServer::start();
    let submit = mount_asu(&server);
    let root = tempfile::tempdir().expect("tempdir");
    let marked = defaults_file(root.path(), MARKED_DEFAULTS);

    let out = image_command(&server, root.path())
        .env("CONWRT_SELF_HOSTED_ASU", server.base_url())
        .arg("--defaults")
        .arg(marked)
        .output()
        .expect("run conwrt image");

    let stderr = stderr_of(&out);
    assert!(out.status.success(), "stderr: {stderr}");
    assert_eq!(
        submit.hits(),
        1,
        "the builder the operator declared their own is asked"
    );
    assert!(
        !stderr.contains("REFUSED") && !stderr.contains("WARNING"),
        "{stderr}"
    );

    // The cache holds the digest of that script — never the script.
    let metadata = std::fs::read_to_string(only_cache_dir(root.path()).join("build.metadata.json"))
        .expect("metadata");
    assert!(
        metadata.contains(&format!(
            "\"defaults_sha256\": \"{}\"",
            sha256_hex(MARKED_DEFAULTS.as_bytes())
        )),
        "{metadata}"
    );
    assert!(
        !metadata.contains("conwrt-fleet-secret") && !metadata.contains("hostname='probe'"),
        "{metadata}"
    );
}

#[test]
fn the_override_sends_a_marked_defaults_file_and_warns_once() {
    let server = MockServer::start();
    let submit = mount_asu(&server);
    let root = tempfile::tempdir().expect("tempdir");
    let marked = defaults_file(root.path(), MARKED_DEFAULTS);

    let out = image_command(&server, root.path())
        .env("CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU", "1")
        .arg("--defaults")
        .arg(marked)
        .output()
        .expect("run conwrt image");

    let stderr = stderr_of(&out);
    assert!(out.status.success(), "stderr: {stderr}");
    assert_eq!(submit.hits(), 1);
    assert!(
        stderr.contains(&format!(
            "WARNING: fleet-wide secret material is going to a PUBLIC image builder ({}).",
            server.base_url()
        )),
        "{stderr}"
    );
    assert!(
        stderr
            .contains("step(s) carrying it: the defaults file carries fleet-wide secret material"),
        "{stderr}"
    );
    assert_eq!(
        stderr.matches("WARNING").count(),
        1,
        "loud, and said once: {stderr}"
    );
    assert!(!stderr.contains("REFUSED"), "{stderr}");
}

#[test]
fn nothing_but_1_is_the_override() {
    for value in ["true", "yes", "on", "0", "11", ""] {
        let server = MockServer::start();
        let submit = mount_asu(&server);
        let root = tempfile::tempdir().expect("tempdir");
        let marked = defaults_file(root.path(), MARKED_DEFAULTS);

        let out = image_command(&server, root.path())
            .env("CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU", value)
            .arg("--defaults")
            .arg(marked)
            .output()
            .expect("run conwrt image");

        assert_eq!(out.status.code(), Some(1), "{value:?}: {}", stderr_of(&out));
        assert_eq!(submit.hits(), 0, "{value:?}");
    }
}

#[test]
fn an_unmarked_defaults_file_goes_as_before() {
    let server = MockServer::start();
    let submit = mount_asu(&server);
    let root = tempfile::tempdir().expect("tempdir");
    let plain = defaults_file(root.path(), PLAIN_DEFAULTS);

    let out = image_command(&server, root.path())
        .arg("--defaults")
        .arg(plain)
        .output()
        .expect("run conwrt image");

    let stderr = stderr_of(&out);
    assert!(out.status.success(), "stderr: {stderr}");
    assert_eq!(submit.hits(), 1);
    assert!(
        !stderr.contains("REFUSED") && !stderr.contains("WARNING"),
        "{stderr}"
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("defaults: first-boot script attached"));

    // and what it cached is the digest of that file's text, not the text
    let metadata = std::fs::read_to_string(only_cache_dir(root.path()).join("build.metadata.json"))
        .expect("metadata");
    assert!(
        metadata.contains(&format!(
            "\"defaults_sha256\": \"{}\"",
            sha256_hex(PLAIN_DEFAULTS.as_bytes())
        )),
        "{metadata}"
    );
    assert!(!metadata.contains("hostname='probe'"), "{metadata}");
}

#[test]
fn image_requests_builds_and_caches_then_short_circuits() {
    let server = MockServer::start();
    let submit = mount_asu(&server);
    let root = tempfile::tempdir().expect("tempdir");

    // Run 1: submit → poll → download → verify → cache.
    let out = run_image(&server, root.path());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("built:"), "stdout: {stdout}");
    assert!(stdout.contains("packages (1)"), "stdout: {stdout}");

    // Files land in images/<ASU profile>/<cache_key>/ with metadata — the
    // profile field (mixed dash/underscore form, per the #198 lesson), not
    // the model id.
    let profile_dir = root.path().join(model_coords().profile);
    let cache_dir = std::fs::read_dir(&profile_dir)
        .expect("profile dir")
        .next()
        .expect("one cache dir")
        .expect("entry")
        .path();
    assert_eq!(
        std::fs::read(cache_dir.join("fw-squashfs-sysupgrade.bin")).expect("fw"),
        FIRMWARE_BYTES
    );
    assert!(cache_dir.join("build.metadata.json").exists());

    // Run 2: same request — cache short-circuit, no second submit.
    let out2 = run_image(&server, root.path());
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(
        out2.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(stdout2.contains("cached:"), "stdout: {stdout2}");
    submit.assert_hits(1); // the short-circuit never resubmits
}

#[test]
fn unknown_model_is_a_usage_error() {
    let out = conwrt()
        .env("CONWRT_ASU_BASE", "http://127.0.0.1:1")
        .args([
            "image",
            "--model-id",
            "no-such-model",
            "--dir",
            repo("../../models").to_str().unwrap(),
        ])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown model id"));
}
