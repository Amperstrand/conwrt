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
    conwrt()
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
        .output()
        .expect("run conwrt source-image")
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
    let (_sums, image_mock) = mock_downloads(&server, "dlink-covr-x1860-a1", "25.12.6");
    let root = tempfile::tempdir().expect("images root");

    let out = run(
        &server,
        "dlink-covr-x1860-a1",
        &[
            root.path().to_str().expect("path"),
            "--release",
            "25.12.6",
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
        .join(expected_filename("dlink-covr-x1860-a1", "25.12.6"));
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
            "25.12.6",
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
    // The model pins release 25.12.6 and image_suffix squashfs-factory.bin
    // (since the 2026-10-22 bump) — no --release needed; the suffix
    // override selects the sysupgrade flavour.
    let (_sums, _image) = mock_downloads(&server, "dlink-covr-x1860-a1", "25.12.6");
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
            .join(expected_filename("dlink-covr-x1860-a1", "25.12.6"))
            .exists()
    );
}

#[test]
fn unpinned_model_follows_the_repo_default_without_a_warning() {
    // zyxel-nr7101 declares no `openwrt.release`: it inherits the repo
    // default, and the default line is not deprecated (25.12).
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
fn deprecated_model_pin_downloads_with_a_warning_on_stderr() {
    // glinet-gl-ar150 pins `openwrt.release` 24.10.2 — the pin that keeps an
    // un-requalified species from flipping with the default
    // (docs/DEPRECATION-24.10.md). No --release is passed: the pin decides,
    // the image still downloads, and the warning is on stderr.
    let server = MockServer::start();
    let (_sums, _image) = mock_downloads(&server, "glinet-gl-ar150", "24.10.2");
    let root = tempfile::tempdir().expect("images root");
    let out = run(
        &server,
        "glinet-gl-ar150",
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
            .join(expected_filename("glinet-gl-ar150", "24.10.2"))
            .exists()
    );
    assert!(
        stderr.contains(&format!(
            "WARNING: {}",
            conwrt_image::vanilla::deprecation_warning("24.10.2").expect("deprecated")
        )),
        "stderr: {stderr}"
    );
}

#[test]
fn deprecated_override_on_an_unpinned_model_warns_too() {
    // An explicit --release 24.10.x is still honoured and still warned: the
    // warning is about the release, not about how it was chosen.
    let server = MockServer::start();
    let (_sums, _image) = mock_downloads(&server, "zyxel-nr7101", "24.10.8");
    let root = tempfile::tempdir().expect("images root");
    let out = run(
        &server,
        "zyxel-nr7101",
        &[root.path().to_str().expect("path"), "--release", "24.10.8"],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {stderr}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        stderr.contains("WARNING: OpenWrt 24.10.8 is DEPRECATED"),
        "stderr: {stderr}"
    );
}
