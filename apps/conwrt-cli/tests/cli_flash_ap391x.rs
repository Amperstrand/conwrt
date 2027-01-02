//! `conwrt flash-ap391x` through the real binary (#68): what it refuses,
//! and what it tells the operator to do with a prepared block.
//!
//! The block under test is `conwrt-core`'s fixture: a sanitized
//! reconstruction of a stock CFG1 captured on a unit. No device is
//! involved — the command is offline — and nothing here writes anywhere
//! but a scratch directory.

use std::process::{Command, Output};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/conwrt-core/tests/fixtures/ap391x_cfg1_stock_redacted.bin"
);

fn run(dir: &std::path::Path, backup: &std::path::Path, stage: &str, write: bool) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_conwrt"));
    cmd.arg("flash-ap391x")
        .arg("--cfg1-backup")
        .arg(backup)
        .args([
            "--tftp-server",
            "192.0.2.10",
            "--ap-ip",
            "192.0.2.20",
            "--stage",
            stage,
        ]);
    if write {
        cmd.arg("--output").arg(dir.join("cfg1-prepared.bin"));
    }
    cmd.output().expect("the binary runs")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The fixture with one payload byte flipped: a block that no longer
/// matches its own CRC.
fn damaged(dir: &std::path::Path) -> std::path::PathBuf {
    let mut block = std::fs::read(FIXTURE).expect("the fixture");
    let equals = block[5..]
        .iter()
        .position(|&b| b == b'=')
        .expect("a variable");
    block[5 + equals + 1] ^= 0x01;
    let path = dir.join("damaged.bin");
    std::fs::write(&path, block).expect("scratch file");
    path
}

/// The fixture with its active flag cleared. The flag is outside the CRC'd
/// payload (bytes 5..), so this block is intact AND marked inactive — a
/// spare slot's shape.
fn inactive(dir: &std::path::Path) -> std::path::PathBuf {
    let mut block = std::fs::read(FIXTURE).expect("the fixture");
    block[4] = 0x00;
    let path = dir.join("inactive.bin");
    std::fs::write(&path, block).expect("scratch file");
    path
}

#[test]
fn a_captured_stock_block_is_prepared_and_the_write_step_is_by_name() {
    let dir = tempfile::tempdir().expect("scratch dir");
    let out_path = dir.path().join("cfg1-prepared.bin");
    let out = run(dir.path(), std::path::Path::new(FIXTURE), "final", true);
    let said = stdout(&out);
    assert!(out.status.success(), "{said}\n{}", stderr(&out));

    let block = std::fs::read(&out_path).expect("the block was written");
    assert_eq!(block.len(), 65536);

    // the recipe, and what the unit must read back: the digest of the file
    assert!(said.contains("run boot_openwrt; run boot_net"), "{said}");
    assert!(
        said.contains(&conwrt_profiles::sha256_hex(&block)),
        "{said}"
    );

    // by NAME — the MTD number of CFG1 differs between the stock firmware
    // and OpenWrt, so a step with a number in it writes a different
    // partition on one of the two
    assert!(said.contains("grep -m1 '\"CFG1\"' /proc/mtd"), "{said}");
    assert!(said.contains("\"CFG2\""), "{said}");
    assert!(!said.contains("/dev/mtd"), "{said}");
    assert!(said.contains("head -c 65536"), "{said}");
}

#[test]
fn a_dry_run_builds_the_block_and_writes_nothing() {
    let dir = tempfile::tempdir().expect("scratch dir");
    let out = run(dir.path(), std::path::Path::new(FIXTURE), "stage1", false);
    let said = stdout(&out);
    assert!(out.status.success(), "{said}\n{}", stderr(&out));
    assert!(said.contains("run boot_net"), "{said}");
    assert!(said.contains("dry-run"), "{said}");
    let left = std::fs::read_dir(dir.path())
        .expect("the scratch dir")
        .count();
    assert_eq!(left, 0, "a dry run leaves no file");
}

#[test]
fn a_backup_that_does_not_match_its_own_crc_is_refused_and_nothing_is_written() {
    let dir = tempfile::tempdir().expect("scratch dir");
    let out = run(dir.path(), &damaged(dir.path()), "final", true);
    let said = stderr(&out);
    assert_eq!(out.status.code(), Some(2));
    assert!(said.contains("refused"), "{said}");
    assert!(said.contains("CRC"), "{said}");
    assert!(said.contains("by NAME"), "{said}");
    assert!(said.contains("nothing was written"), "{said}");
    assert!(
        !dir.path().join("cfg1-prepared.bin").exists(),
        "a refused run must not leave a block to write"
    );
}

#[test]
fn a_block_marked_inactive_is_refused_though_it_is_intact() {
    let dir = tempfile::tempdir().expect("scratch dir");
    let out = run(dir.path(), &inactive(dir.path()), "final", true);
    let said = stderr(&out);
    assert_eq!(out.status.code(), Some(2));
    assert!(said.contains("active flag is 0x00"), "{said}");
    assert!(!dir.path().join("cfg1-prepared.bin").exists());
}

#[test]
fn an_unknown_stage_is_refused() {
    let dir = tempfile::tempdir().expect("scratch dir");
    let out = run(dir.path(), std::path::Path::new(FIXTURE), "stage2", true);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("--stage must be 'stage1' or 'final'"),
        "{}",
        stderr(&out)
    );
    assert!(!dir.path().join("cfg1-prepared.bin").exists());
}
