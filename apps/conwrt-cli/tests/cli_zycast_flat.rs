//! CLI tests for the legacy flat zycast path (`conwrt zycast -i <iface>
//! <image> --validate`): the research sender that predates the profile
//! framework. #1317: its "all gates passed" line must enumerate the gates
//! that actually ran and say the profile gates did not — never read as the
//! framework's gate set — and `--allow-raw` (which here bypasses the ONLY
//! format check this path has) prints the research notice at the point of
//! use. Nothing here touches the network: `--validate` returns before any
//! socket is created.

use std::process::Command;

fn conwrt() -> Command {
    Command::new(env!("CARGO_BIN_EXE_conwrt"))
}

fn tmpdir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("conwrt-cli-flat-{}-{}", name, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A synthetic RAS image (LE "0RDH" magic), enough for the payload gate.
fn ras_image(dir: &std::path::Path) -> std::path::PathBuf {
    let img = dir.join("flat.bin");
    let mut data = vec![0u8; 0x120];
    data[0..4].copy_from_slice(b"0RDH");
    std::fs::write(&img, &data).unwrap();
    img
}

#[test]
fn the_flat_validate_names_its_gates_and_the_missing_profile_gates() {
    // #1317: "all gates passed" (the phrase esim_preflight greps, kept
    // verbatim) must enumerate the flat path's payload gates AND state
    // that no profile gates ran, with the command that runs them.
    let d = tmpdir("validate");
    let img = ras_image(&d);
    let out = conwrt()
        .args(["zycast", "-i", "lo", "--validate"])
        .arg(&img)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("all gates passed"),
        "esim_preflight greps this phrase verbatim:\n{}",
        text
    );
    assert!(
        text.contains("magic") && text.contains("flash-mutex"),
        "the summary enumerates the gates that ran:\n{}",
        text
    );
    assert!(
        text.contains("no profile gates ran"),
        "the omission must be stated:\n{}",
        text
    );
    assert!(
        text.contains("flat research path"),
        "the path must be named:\n{}",
        text
    );
    assert!(
        text.contains("zycast validate --profile"),
        "the summary points at the framework command:\n{}",
        text
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_flat_allow_raw_prints_the_research_notice() {
    // #1317: --allow-raw on the flat path carried the image past the ONLY
    // format check it has (under a profile it is a warning on ONE gate).
    // The notice prints at the point of use — here, before the validate
    // summary, and the validate still succeeds (research is allowed, it
    // is just named).
    let d = tmpdir("allow-raw");
    let img = d.join("raw.bin");
    std::fs::write(&img, vec![0x41u8; 0x120]).unwrap();
    let out = conwrt()
        .args(["zycast", "-i", "lo", "--validate", "--allow-raw"])
        .arg(&img)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("research path"),
        "the --allow-raw notice must print:\n{}",
        text
    );
    assert!(
        text.contains("NO profile gates"),
        "the notice names what is missing:\n{}",
        text
    );
    assert!(
        text.contains("--allow-raw"),
        "the notice names the flag that was used:\n{}",
        text
    );
    let _ = std::fs::remove_dir_all(&d);
}
