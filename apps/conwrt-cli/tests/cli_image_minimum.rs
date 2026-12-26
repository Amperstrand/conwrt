//! `conwrt image` and the minimum supported release, through the real CLI.
//!
//! The Rust CLI's own request to a builder is judged like the Python one
//! (`cmd_request` in firmware-manager.py), and in the same place: before the
//! defaults file is read, before the fleet-secret gate, before the cache is
//! read and before anything is sent — the mock counts. An explicit
//! `--release` is any release: below the minimum it is the generic refusal,
//! never the species' record. Without one, the model's own line is the
//! species' record — refused by name, `--release 25.12.7` its door. The
//! override proceeds, the warning said first. Nothing here resolves a branch
//! track: `25` is sent as asked, and the builder resolves it.
//!
//! Model coordinates are read from the real corpus at run time, as
//! `cli_image.rs` reads them: the test tracks corpus drift, not a copy.

use std::path::PathBuf;
use std::process::Command;

use httpmock::prelude::*;
use serde_json::json;
use sha2::{Digest, Sha256};

const FIRMWARE_BYTES: &[u8] = b"conwrt image minimum slice stand-in firmware bytes";
/// A species still qualified on 24.x — its label is `24` — whose image pin
/// is 25.12.7: refused by name until its record moves.
const LABELLED: &str = "glinet-gl-ar150";
/// A species on a supported line: its label is `25`, a branch track.
const SUPPORTED: &str = "dlink-covr-x1860-a1";
/// The first line the profile pipeline writes into a generated defaults
/// script that carries fleet-wide secret material: the fleet gate's mark.
const MARKED_DEFAULTS: &str =
    "# conwrt-fleet-secret: yes\nuci set system.@system[0].hostname='probe'\n";

fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path)
}

struct Coords {
    target: String,
    profile: String,
}

fn coords(model_id: &str) -> Coords {
    let model: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(repo(&format!("../../models/{model_id}.json"))).expect("model"),
    )
    .expect("parse model");
    Coords {
        target: model["openwrt"]["target"].as_str().expect("target").into(),
        profile: model["openwrt"]["profile"]
            .as_str()
            .expect("profile")
            .into(),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// The mock ASU: a build that answers for *model_id*, and a submit mock that
/// matches only a request for *version*. A request for any other version
/// matches nothing, gets no answer, and the test fails with it.
fn mount_asu<'a>(server: &'a MockServer, model_id: &str, version: &str) -> httpmock::Mock<'a> {
    let m = coords(model_id);
    // The submit mock counts hits across every run against this server.
    let submit = server.mock(|when, then| {
        when.method(POST)
            .path("/api/v1/build")
            .body_contains(format!("\"profile\":\"{}\"", m.profile))
            .body_contains(format!("\"version\":\"{version}\""));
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
            "version": version,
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

/// Every request the mock ASU received, whatever it was.
fn any_request_mock(server: &MockServer) -> httpmock::Mock<'_> {
    server.mock(|when, then| {
        when.any_request();
        then.status(500);
    })
}

/// `conwrt image` against *server*, from an environment that says nothing
/// about self-hosted builders, the fleet override or the minimum's —
/// whatever the host running the tests has in its own.
fn image(server: &MockServer, images_root: &std::path::Path, model_id: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_conwrt"));
    command
        .env("CONWRT_ASU_BASE", server.base_url())
        .env("CONWRT_ASU_POLL_MS", "10")
        .env_remove("CONWRT_SELF_HOSTED_ASU")
        .env_remove("CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU")
        .env_remove("CONWRT_ALLOW_UNSUPPORTED_OPENWRT")
        .args([
            "image",
            "--model-id",
            model_id,
            "--images-root",
            images_root.to_str().unwrap(),
            "--dir",
            repo("../../models").to_str().unwrap(),
        ]);
    command
}

fn stderr_of(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn a_species_on_its_own_line_is_refused_by_name_and_nothing_is_sent() {
    let server = MockServer::start();
    let submit = mount_asu(&server, LABELLED, "24");
    let anything = any_request_mock(&server);
    let root = tempfile::tempdir().expect("tempdir");

    let out = image(&server, root.path(), LABELLED)
        .output()
        .expect("run conwrt image");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = stderr_of(&out);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    let refused = format!(
        "image refused: {LABELLED} is qualified on OpenWrt 24, below the minimum supported \
         release 25.12.7"
    );
    assert!(stderr.contains(&refused), "stderr: {stderr}");
    assert!(
        stderr.contains("A 25.12.7 image is published for its profile (its openwrt.release pin)."),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("`--release 25.12.7` targets the species unqualified"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1"),
        "stderr: {stderr}"
    );
    assert!(stdout.is_empty(), "stdout: {stdout}");
    assert_eq!(
        submit.hits(),
        0,
        "a refused request must not reach the builder"
    );
    assert_eq!(anything.hits(), 0, "nothing at all is sent");
    assert!(
        !root.path().join(coords(LABELLED).profile).exists(),
        "nothing is cached for a refused request"
    );
}

#[test]
fn an_explicit_release_below_the_minimum_is_the_generic_refusal() {
    // The user asked for that version: it is judged like any release, and
    // never as the species' record — though this species is labelled 24.
    for (release, refused) in [
        (
            "24.10.2",
            "image refused: OpenWrt 24.10.2 is below the minimum",
        ),
        (
            "25.12.6",
            "image refused: OpenWrt 25.12.6 is below the minimum",
        ),
        (
            "snapshot",
            "image refused: OpenWrt version 'snapshot' names no stable release",
        ),
    ] {
        let server = MockServer::start();
        let submit = mount_asu(&server, LABELLED, release);
        let anything = any_request_mock(&server);
        let root = tempfile::tempdir().expect("tempdir");

        let out = image(&server, root.path(), LABELLED)
            .arg("--release")
            .arg(release)
            .output()
            .expect("run conwrt image");

        let stderr = stderr_of(&out);
        assert_eq!(out.status.code(), Some(1), "{release}: stderr: {stderr}");
        assert!(stderr.contains(refused), "{release}: stderr: {stderr}");
        assert!(
            !stderr.contains("is qualified on"),
            "{release}: stderr: {stderr}"
        );
        assert_eq!(
            submit.hits(),
            0,
            "{release}: a refused request must not reach the builder"
        );
        assert_eq!(anything.hits(), 0, "{release}: nothing at all is sent");
    }
}

#[test]
fn release_names_the_release_the_builder_is_asked_for() {
    // The door: a species still labelled 24 is built for the release the
    // operator names — the species unqualified — and nothing is said.
    let server = MockServer::start();
    let submit = mount_asu(&server, LABELLED, "25.12.7");
    let root = tempfile::tempdir().expect("tempdir");

    let out = image(&server, root.path(), LABELLED)
        .arg("--release")
        .arg("25.12.7")
        .output()
        .expect("run conwrt image");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = stderr_of(&out);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    let asked = format!("request: openwrt 25.12.7 for {LABELLED}");
    assert!(stdout.contains(&asked), "stdout: {stdout}");
    assert!(!stderr.contains("WARNING"), "stderr: {stderr}");
    assert_eq!(
        submit.hits(),
        1,
        "asked for 25.12.7: the mock answers nothing else"
    );
}

#[test]
fn the_override_builds_the_species_own_line_and_warns_first() {
    let server = MockServer::start();
    let submit = mount_asu(&server, LABELLED, "24");
    let root = tempfile::tempdir().expect("tempdir");

    let out = image(&server, root.path(), LABELLED)
        .env("CONWRT_ALLOW_UNSUPPORTED_OPENWRT", "1")
        .output()
        .expect("run conwrt image");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = stderr_of(&out);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(
        submit.hits(),
        1,
        "the builder is asked for the species' own line"
    );
    let said = format!(
        "WARNING: CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1 is set: proceeding anyway. \
         {LABELLED} is qualified on OpenWrt 24, below the minimum supported release 25.12.7"
    );
    assert!(stderr.contains(&said), "stderr: {stderr}");
    assert_eq!(
        stderr.matches("WARNING").count(),
        1,
        "loud, and said once: {stderr}"
    );
    let asked = format!("request: openwrt 24 for {LABELLED}");
    assert!(stdout.contains(&asked), "stdout: {stdout}");
}

#[test]
fn nothing_but_1_is_the_override() {
    for value in ["true", "yes", "0", ""] {
        let server = MockServer::start();
        let submit = mount_asu(&server, LABELLED, "24");
        let root = tempfile::tempdir().expect("tempdir");

        let out = image(&server, root.path(), LABELLED)
            .env("CONWRT_ALLOW_UNSUPPORTED_OPENWRT", value)
            .output()
            .expect("run conwrt image");

        assert_eq!(out.status.code(), Some(1), "{value:?}: {}", stderr_of(&out));
        assert_eq!(submit.hits(), 0, "{value:?}");
    }
}

#[test]
fn the_minimum_is_judged_before_the_fleet_secret_gate() {
    // Both would refuse: a species on its own line, and a defaults file that
    // carries fleet-wide secret material. The minimum comes first, as in the
    // Python request, and nothing is sent either way.
    let server = MockServer::start();
    let submit = mount_asu(&server, LABELLED, "24");
    let anything = any_request_mock(&server);
    let root = tempfile::tempdir().expect("tempdir");
    let marked = root.path().join("defaults.sh");
    std::fs::write(&marked, MARKED_DEFAULTS).expect("write defaults");

    let out = image(&server, root.path(), LABELLED)
        .arg("--defaults")
        .arg(marked)
        .output()
        .expect("run conwrt image");

    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("image refused: glinet-gl-ar150 is qualified on OpenWrt 24"),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("fleet-wide secret material"),
        "the fleet gate is not reached: {stderr}"
    );
    assert_eq!(submit.hits(), 0);
    assert_eq!(anything.hits(), 0);
}

#[test]
fn a_species_on_a_supported_line_is_built_for_its_own_version() {
    // A branch track is sent as asked — nothing here resolves it; the
    // builder does — and a species on a supported line is asked for its own
    // version, with nothing said.
    let server = MockServer::start();
    let submit = mount_asu(&server, SUPPORTED, "25");
    let root = tempfile::tempdir().expect("tempdir");

    let out = image(&server, root.path(), SUPPORTED)
        .output()
        .expect("run conwrt image");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = stderr_of(&out);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    let asked = format!("request: openwrt 25 for {SUPPORTED}");
    assert!(stdout.contains(&asked), "stdout: {stdout}");
    assert!(!stderr.contains("WARNING"), "stderr: {stderr}");
    assert_eq!(submit.hits(), 1);
}
