//! Binary integration tests for `conwrt source-image` (#117 §3 vanilla
//! slice): the REAL CLI against an httpmock downloads server —
//! resolve → fetch sha256sums → verify → cache, then the cache
//! short-circuit. Mirrors the `conwrt image` ASU-slice test pattern:
//! model coordinates come from the real corpus at runtime.

use std::path::PathBuf;
use std::process::Command;

use httpmock::prelude::*;
use sha2::{Digest, Sha256};

const IMAGE_BYTES: &[u8] = b"conwrt source-image vanilla parity payload";

fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path)
}

fn conwrt() -> Command {
    Command::new(env!("CARGO_BIN_EXE_conwrt"))
}

/// `(target, profile)` of a real model, read from the corpus at runtime.
fn coords(model_id: &str) -> (String, String) {
    let model: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(repo(&format!("../../models/{model_id}.json"))).expect("model"),
    )
    .expect("parse model");
    (
        model["openwrt"]["target"].as_str().expect("target").into(),
        model["openwrt"]["profile"]
            .as_str()
            .expect("profile")
            .into(),
    )
}

/// The release a model pins (`openwrt.release`), read from the corpus — the
/// tests that follow the pin follow the corpus, not a literal of their own.
fn pinned_release(model_id: &str) -> String {
    let model: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(repo(&format!("../../models/{model_id}.json"))).expect("model"),
    )
    .expect("parse model");
    model["openwrt"]["release"]
        .as_str()
        .expect("the model pins a release")
        .into()
}

fn expected_filename(model_id: &str, release: &str) -> String {
    let (target, profile) = coords(model_id);
    format!(
        "openwrt-{release}-{}-{profile}-squashfs-sysupgrade.bin",
        target.replace('/', "-")
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn run(server: &MockServer, model_id: &str, args: &[&str]) -> std::process::Output {
    run_with(server, model_id, args, &[])
}

/// `conwrt source-image` against the mock, with extra environment pairs.
/// The override is removed unless a test sets it: a developer shell must not
/// answer for the CLI.
fn run_with(
    server: &MockServer,
    model_id: &str,
    args: &[&str],
    env: &[(&str, &str)],
) -> std::process::Output {
    let mut command = conwrt();
    command
        .arg("source-image")
        .arg("--model-id")
        .arg(model_id)
        .arg("--images-root")
        .arg(args[0])
        .arg("--downloads-base")
        .arg(server.url(""))
        .arg("--dir")
        .arg(repo("../../models"))
        .args(&args[1..])
        .env("CONWRT_CONFIG", "/nonexistent-config.toml")
        .env_remove("CONWRT_ALLOW_UNSUPPORTED_OPENWRT");
    for (key, value) in env {
        command.env(key, value);
    }
    command.output().expect("run conwrt source-image")
}

fn mock_downloads<'a>(
    server: &'a MockServer,
    model_id: &str,
    release: &str,
) -> (httpmock::Mock<'a>, httpmock::Mock<'a>) {
    let (target, _profile) = coords(model_id);
    let filename = expected_filename(model_id, release);
    let sums = format!("{}  {}\n", sha256_hex(IMAGE_BYTES), filename);
    let sums_path = format!("/releases/{release}/targets/{target}/sha256sums");
    let image_path = format!("/releases/{release}/targets/{target}/{filename}");
    let sums_mock = server.mock(|when, then| {
        when.method(GET).path(sums_path);
        then.status(200).body(sums);
    });
    let image_mock = server.mock(|when, then| {
        when.method(GET).path(image_path);
        then.status(200).body(IMAGE_BYTES);
    });
    (sums_mock, image_mock)
}

#[test]
fn sources_verifies_and_caches_then_short_circuits() {
    let server = MockServer::start();
    let release = pinned_release("dlink-covr-x1860-a1");
    let (_sums, image_mock) = mock_downloads(&server, "dlink-covr-x1860-a1", &release);
    let root = tempfile::tempdir().expect("images root");

    let out = run(
        &server,
        "dlink-covr-x1860-a1",
        &[
            root.path().to_str().expect("path"),
            "--release",
            &release,
            "--image-suffix",
            "squashfs-sysupgrade.bin",
        ],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "exit {:?}\nstdout: {stdout}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("SHA-256 verified"), "stdout: {stdout}");
    let cached = root
        .path()
        .join(expected_filename("dlink-covr-x1860-a1", &release));
    assert!(cached.exists(), "{} missing", cached.display());
    assert_eq!(
        sha256_hex(&std::fs::read(&cached).expect("read cached")),
        sha256_hex(IMAGE_BYTES)
    );

    let out2 = run(
        &server,
        "dlink-covr-x1860-a1",
        &[
            root.path().to_str().expect("path"),
            "--release",
            &release,
            "--image-suffix",
            "squashfs-sysupgrade.bin",
        ],
    );
    assert!(out2.status.success());
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(stdout2.contains("cached"), "second run: {stdout2}");
    assert_eq!(
        image_mock.hits(),
        1,
        "the image endpoint must be fetched exactly once"
    );
}

#[test]
fn release_defaults_to_the_model_and_suffix_overrides() {
    let server = MockServer::start();
    // The model pins a 25.12.x release (read from the corpus, not a
    // literal) and image_suffix squashfs-factory.bin — no --release needed;
    // the suffix override selects the sysupgrade flavour.
    let release = pinned_release("dlink-covr-x1860-a1");
    let (_sums, _image) = mock_downloads(&server, "dlink-covr-x1860-a1", &release);
    let root = tempfile::tempdir().expect("images root");
    let out = run(
        &server,
        "dlink-covr-x1860-a1",
        &[
            root.path().to_str().expect("path"),
            "--image-suffix",
            "squashfs-sysupgrade.bin",
        ],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        root.path()
            .join(expected_filename("dlink-covr-x1860-a1", &release))
            .exists()
    );
    assert!(
        conwrt_image::vanilla::release_standing(&release)
            == conwrt_image::vanilla::ReleaseStanding::Supported,
        "the corpus pin must be at or above the minimum: {release}"
    );
}

#[test]
fn unpinned_model_follows_the_repo_default_without_a_warning() {
    // zyxel-nr7101 declares no `openwrt.release`: it inherits the repo
    // default, which is the minimum supported release or above.
    let server = MockServer::start();
    let default = conwrt_image::vanilla::DEFAULT_RELEASE;
    let (_sums, _image) = mock_downloads(&server, "zyxel-nr7101", default);
    let root = tempfile::tempdir().expect("images root");
    let out = run(
        &server,
        "zyxel-nr7101",
        &[root.path().to_str().expect("path")],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {stderr}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        root.path()
            .join(expected_filename("zyxel-nr7101", default))
            .exists()
    );
    assert!(!stderr.contains("WARNING"), "stderr: {stderr}");
}

#[test]
fn an_older_release_is_refused_before_anything_is_downloaded() {
    // The minimum supported release (owner ruling 2026-12-25): an explicit
    // --release below it is refused — nothing is fetched, nothing is
    // cached — and the refusal names the release, the minimum and the way
    // out, in the Python side's words (one golden).
    let server = MockServer::start();
    let (sums, image) = mock_downloads(&server, "zyxel-nr7101", "24.10.8");
    let root = tempfile::tempdir().expect("images root");
    let out = run(
        &server,
        "zyxel-nr7101",
        &[root.path().to_str().expect("path"), "--release", "24.10.8"],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "stdout: {}\nstderr: {stderr}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        stderr.contains(&format!(
            "source-image refused: {}",
            conwrt_image::vanilla::unsupported_release_refusal("24.10.8").expect("unsupported")
        )),
        "stderr: {stderr}"
    );
    assert_eq!(sums.hits(), 0, "no checksum index is fetched");
    assert_eq!(image.hits(), 0, "no image is fetched");
    assert_eq!(
        std::fs::read_dir(root.path())
            .map(|entries| entries.count())
            .unwrap_or(0),
        0,
        "nothing is cached"
    );
}

#[test]
fn a_model_pin_below_the_minimum_is_refused_too() {
    // The refusal depends on the release, not on how it was chosen: a model
    // whose `openwrt.release` pin is below the minimum (the two the 25.12.7
    // release publishes no image for) is refused without --release.
    let server = MockServer::start();
    let release = pinned_release("zyxel-gs1900-24e");
    assert!(
        conwrt_image::vanilla::unsupported_release_refusal(&release).is_some(),
        "this test wants a model pinned below the minimum: zyxel-gs1900-24e is on {release}"
    );
    let (sums, image) = mock_downloads(&server, "zyxel-gs1900-24e", &release);
    let root = tempfile::tempdir().expect("images root");
    let out = run(
        &server,
        "zyxel-gs1900-24e",
        &[root.path().to_str().expect("path")],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "stderr: {stderr}");
    assert!(
        stderr.contains(
            &conwrt_image::vanilla::unsupported_release_refusal(&release).expect("unsupported")
        ),
        "stderr: {stderr}"
    );
    assert_eq!(sums.hits(), 0);
    assert_eq!(image.hits(), 0);
}

#[test]
fn the_override_downloads_an_older_release_with_a_warning() {
    // CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1 is the one way past the floor: the
    // release is sourced, and the same sentence is said first, as a warning.
    let server = MockServer::start();
    let (_sums, _image) = mock_downloads(&server, "zyxel-nr7101", "24.10.8");
    let root = tempfile::tempdir().expect("images root");
    let out = run_with(
        &server,
        "zyxel-nr7101",
        &[root.path().to_str().expect("path"), "--release", "24.10.8"],
        &[("CONWRT_ALLOW_UNSUPPORTED_OPENWRT", "1")],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {stderr}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        root.path()
            .join(expected_filename("zyxel-nr7101", "24.10.8"))
            .exists()
    );
    assert!(
        stderr.contains(&format!(
            "WARNING: {}",
            conwrt_image::vanilla::unsupported_release_warning("24.10.8").expect("unsupported")
        )),
        "stderr: {stderr}"
    );
    // any other value is not the override
    let out = run_with(
        &server,
        "zyxel-nr7101",
        &[
            root.path().to_str().expect("path"),
            "--release",
            "24.10.8",
            "--force",
        ],
        &[("CONWRT_ALLOW_UNSUPPORTED_OPENWRT", "true")],
    );
    assert!(
        !out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
