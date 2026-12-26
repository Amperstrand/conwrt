//! `conwrt plan` and the minimum supported release, through the real CLI.
//!
//! A species whose `openwrt.version` is still `24` is refused offline, as
//! the species' record: the refusal names the line, the image published for
//! it, the doors and the requalification. `--version 25.12.7` is the first
//! door (it plans the species for that release, unqualified); the override is
//! the other. An explicit old `--version` is the generic refusal.

use std::path::PathBuf;
use std::process::{Command, Output};

fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path)
}

/// `conwrt plan --model-id <id> --profile doh` against the real corpus, the
/// override removed unless the test sets it.
fn plan(model_id: &str, extra: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_conwrt"));
    command
        .args(["plan", "--model-id", model_id, "--profile", "doh", "--dir"])
        .arg(repo("../../models"))
        .args(extra)
        .env("CONWRT_CONFIG", "/nonexistent-config.toml")
        .env_remove("CONWRT_ALLOW_UNSUPPORTED_OPENWRT");
    for (key, value) in env {
        command.env(key, value);
    }
    command.output().expect("run conwrt plan")
}

const LABEL: &str =
    "glinet-gl-ar150 is qualified on OpenWrt 24, below the minimum supported release 25.12.7";

#[test]
fn a_species_still_qualified_below_the_minimum_is_refused_by_name_with_its_doors() {
    let out = plan("glinet-gl-ar150", &[], &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stderr.contains(&format!("refused: {LABEL}")),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("A 25.12.7 image is published for its profile (its openwrt.release pin)."),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("`--version 25.12.7` targets the species unqualified"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("Requalification pending: see docs/UPGRADE-TO-25.12.md"),
        "stderr: {stderr}"
    );
    assert!(stdout.is_empty(), "stdout: {stdout}");
}

#[test]
fn version_plans_the_species_for_the_release_it_names() {
    let out = plan("glinet-gl-ar150", &["--version", "25.12.7"], &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains("plan:     doh → model glinet-gl-ar150"),
        "stdout: {stdout}"
    );
    assert!(!stderr.contains("WARNING"), "stderr: {stderr}");
    // an explicit old release is the generic refusal, as for any release
    let out = plan("glinet-gl-ar150", &["--version", "24.10.2"], &[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "stderr: {stderr}");
    assert!(
        stderr.contains("refused: OpenWrt 24.10.2 is below the minimum supported release 25.12.7"),
        "stderr: {stderr}"
    );
}

#[test]
fn the_override_plans_the_species_own_line_with_its_warning() {
    let out = plan(
        "glinet-gl-ar150",
        &[],
        &[("CONWRT_ALLOW_UNSUPPORTED_OPENWRT", "1")],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains("plan:     doh → model glinet-gl-ar150"),
        "stdout: {stdout}"
    );
    assert!(
        stderr.contains(&format!(
            "WARNING: CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1 is set: proceeding anyway. {LABEL}"
        )),
        "stderr: {stderr}"
    );
}

#[test]
fn a_species_on_the_minimum_plans_with_nothing_said() {
    let out = plan("glinet-mt3000", &[], &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains("plan:     doh → model glinet-mt3000"),
        "stdout: {stdout}"
    );
    assert!(!stderr.contains("WARNING"), "stderr: {stderr}");
}
