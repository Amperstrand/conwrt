//! CLI smoke tests: run the real `conwrt` binary through the documented
//! user journeys (profiles, build, validate, analyze, simulate) without
//! ever touching the network.

use std::process::Command;

fn conwrt() -> Command {
    Command::new(env!("CARGO_BIN_EXE_conwrt"))
}

fn tmpdir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("conwrt-cli-{}-{}", name, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn profiles_lists_the_registry() {
    let out = conwrt().args(["zycast", "profiles"]).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("NR7101"), "NR7101 missing:\n{}", text);
    assert!(text.contains("proven"));
    assert!(text.contains("LTE5398-M904"));
    assert!(text.contains("blocked")); // NR7103 / DX5401-B1 negative results
}

#[test]
fn profiles_grade_filter_works() {
    let out = conwrt()
        .args(["zycast", "profiles", "--grade", "proven"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("NR7101"));
    assert!(!text.contains("LTE3301-PLUS"));
}

#[test]
fn simulate_can_rehearse_a_derived_profile_with_the_override() {
    // A simulation sends no packets. Without the override the grade gate
    // made rehearsal impossible for exactly the unproven models.
    let plain = conwrt()
        .args(["zycast", "simulate", "--profile", "lte7490-m904"])
        .output()
        .unwrap();
    assert!(!plain.status.success());

    let with = conwrt()
        .args([
            "zycast",
            "simulate",
            "--profile",
            "lte7490-m904",
            "--allow-unverified",
            "--late-join-after",
            "500",
            "--drop-rate",
            "0.05",
        ])
        .output()
        .unwrap();
    assert!(
        with.status.success(),
        "{}",
        String::from_utf8_lossy(&with.stderr)
    );
    let text = String::from_utf8_lossy(&with.stdout);
    assert!(text.contains("\"success\": true"), "{}", text);
}

#[test]
fn a_flash_accepted_on_hardware_simulates_without_the_override() {
    // LTE5388-M804 was `derived` until its zycast flash was accepted on
    // 2026-12-13; a proven profile must not keep asking for the override.
    let out = conwrt()
        .args(["zycast", "simulate", "--profile", "lte5388-m804"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("\"success\": true"), "{}", text);
}

#[test]
fn full_user_journey_build_validate_analyze_simulate() {
    let dir = tmpdir("journey");
    let payload = dir.join("payload.bin");
    std::fs::write(&payload, vec![0xA7u8; 4096]).unwrap();

    // 1. build a zytrx image for the NR7101
    let image = dir.join("image.bin");
    let out = conwrt()
        .args([
            "zytrx",
            "build",
            "--profile",
            "nr7101",
            "--sw-version",
            "9.99(ABUV.9)conwrt-recovery",
            payload.to_str().unwrap(),
            "--output",
            image.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "zytrx build failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(image.exists());
    assert_eq!(std::fs::metadata(&image).unwrap().len(), 380 + 4096);

    // 2. validate it against the right profile: all gates pass
    let out = conwrt()
        .args([
            "zycast",
            "validate",
            "--profile",
            "nr7101",
            "--image-type",
            "ras",
            image.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "validate failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("all gates passed"));
    assert!(text.contains("model id"));

    // 3. validate it against the WRONG profile: model-id gate refuses
    let out = conwrt()
        .args([
            "zycast",
            "validate",
            "--profile",
            "lte5398-m904",
            "--image-type",
            "ras",
            image.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "wrong-profile validate must fail");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("model-id"));
    assert!(text.contains("REFUSED"));

    // 4. header info
    let out = conwrt()
        .args(["zytrx", "info", image.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("NR7101"));
    assert!(text.contains("conwrt-recovery"));

    // 5. binary analysis identifies the image and the write map
    let out = conwrt()
        .args(["analyze", "image", image.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("zytrx"));
    assert!(text.contains("matches profile 'NR7101'"));
    assert!(text.contains("zycast would write 'ras'"));

    // 6. bootloader analysis on a synthetic dump containing the
    //    Z-LOADER banner identifies the family
    let dump = dir.join("bootloader.bin");
    let mut blob = vec![0u8; 0x80000];
    let banner = b"Z-LOADER V1.30 | 06/03/2020 08:39:30";
    blob[0x100..0x100 + banner.len()].copy_from_slice(banner);
    let listen = b"Multiboot Listening...";
    blob[0x2000..0x2000 + listen.len()].copy_from_slice(listen);
    std::fs::write(&dump, &blob).unwrap();
    let out = conwrt()
        .args(["analyze", "bootloader", dump.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("zloader-1.30-multiboot"),
        "family not identified:\n{}",
        text
    );
    assert!(text.contains("NR7101"));

    // 7. end-to-end simulator run for the profile (no network)
    let out = conwrt()
        .args([
            "zycast",
            "simulate",
            "--profile",
            "nr7101",
            "--image-size",
            "8192",
            "--drop-rate",
            "0.1",
            "--seed",
            "7",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "simulate failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("\"success\": true"));
}

#[test]
fn dry_run_send_prints_plan_and_gates_without_traffic() {
    let dir = tmpdir("dryrun");
    let payload = dir.join("payload.bin");
    std::fs::write(&payload, vec![0x5Au8; 2048]).unwrap();
    let image = dir.join("image.bin");
    assert!(
        conwrt()
            .args([
                "zytrx",
                "build",
                "--profile",
                "nr7101",
                "--sw-version",
                "dry",
                payload.to_str().unwrap(),
                "--output",
                image.to_str().unwrap(),
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    // (later steps fail loudly if the build broke)

    let out = conwrt()
        .args([
            "zycast",
            "send",
            "--profile",
            "nr7101",
            "--image-type",
            "ras",
            image.to_str().unwrap(),
            "--dry-run",
            "--forever",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "dry run failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("dry run: no packets were sent"));
    assert!(text.contains("flash mutex"));
    assert!(text.contains("Kernel2"));
    assert!(text.contains("infinite"));
}

#[test]
fn send_loops_are_bounded_by_default() {
    // conwrt policy: the bootloader listens on EVERY boot, so an unbounded
    // sender is a reflash loop. Only --forever lifts the bound, and it is
    // mutually exclusive with --loops.
    let dir = tmpdir("bounded");
    let payload = dir.join("payload.bin");
    std::fs::write(&payload, vec![0x5Au8; 2048]).unwrap();
    let image = dir.join("image.bin");
    assert!(
        conwrt()
            .args([
                "zytrx",
                "build",
                "--profile",
                "nr7101",
                "--sw-version",
                "dry",
                payload.to_str().unwrap(),
                "--output",
                image.to_str().unwrap(),
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    let text = |extra: &[&str]| {
        let mut args = vec![
            "zycast",
            "send",
            "--profile",
            "nr7101",
            image.to_str().unwrap(),
            "--dry-run",
        ];
        args.extend_from_slice(extra);
        String::from_utf8_lossy(&conwrt().args(args).output().unwrap().stdout).into_owned()
    };
    let default = text(&[]);
    assert!(
        default.contains("loops         : 15 (bounded"),
        "{}",
        default
    );
    assert!(!default.contains("infinite"), "{}", default);
    let explicit = text(&["--loops", "3"]);
    assert!(
        explicit.contains("loops         : 3 (bounded"),
        "{}",
        explicit
    );
    let both = conwrt()
        .args([
            "zycast",
            "send",
            "--profile",
            "nr7101",
            image.to_str().unwrap(),
            "--dry-run",
            "--loops",
            "3",
            "--forever",
        ])
        .output()
        .unwrap();
    assert!(!both.status.success());
}

#[test]
fn send_without_interface_is_refused() {
    // Fail closed: an unset egress interface would stream the multicast out
    // the OS default route toward unintended listeners.
    let dir = tmpdir("no-iface");
    let payload = dir.join("payload.bin");
    std::fs::write(&payload, vec![0x5Au8; 2048]).unwrap();
    let image = dir.join("image.bin");
    assert!(
        conwrt()
            .args([
                "zytrx",
                "build",
                "--profile",
                "nr7101",
                "--sw-version",
                "dry",
                payload.to_str().unwrap(),
                "--output",
                image.to_str().unwrap(),
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    let out = conwrt()
        .args([
            "zycast",
            "send",
            "--profile",
            "nr7101",
            image.to_str().unwrap(),
            "--yes",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "send without --interface must be refused"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--interface is required"), "{}", err);
}

#[test]
fn unverified_profile_send_is_refused() {
    let dir = tmpdir("unverified");
    let payload = dir.join("payload.bin");
    std::fs::write(&payload, vec![0x11u8; 1024]).unwrap();
    let image = dir.join("image.bin");
    assert!(
        conwrt()
            .args([
                "zytrx",
                "build",
                "--profile",
                "nr7101",
                "--sw-version",
                "x",
                payload.to_str().unwrap(),
                "--output",
                image.to_str().unwrap(),
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    // (later steps fail loudly if the build broke)

    // WSM20 is unverified and carries no model id: refused without the
    // override, allowed with it (the image carries another model's id, so
    // --allow-unknown-model is needed as well).
    let out = conwrt()
        .args([
            "zycast",
            "validate",
            "--profile",
            "wsm20",
            image.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());

    let out = conwrt()
        .args([
            "zycast",
            "validate",
            "--profile",
            "wsm20",
            "--allow-unverified",
            "--allow-unknown-model",
            image.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn a_profile_model_id_refuses_another_models_image_despite_every_override() {
    // NR5101 is unverified AND carries a measured model id. An NR7101 image
    // must be refused on the model-id gate even with all three overrides,
    // and an image built for the NR5101 must pass validation with them.
    let dir = tmpdir("model-id");
    let payload = dir.join("payload.bin");
    std::fs::write(&payload, vec![0x22u8; 1024]).unwrap();
    let foreign = dir.join("nr7101.bin");
    let own = dir.join("nr5101.bin");
    for (profile, out) in [("nr7101", &foreign), ("nr5101", &own)] {
        let status = conwrt()
            .args([
                "zytrx",
                "build",
                "--profile",
                profile,
                "--sw-version",
                "x",
                payload.to_str().unwrap(),
                "--output",
                out.to_str().unwrap(),
            ])
            .output()
            .unwrap()
            .status;
        assert!(status.success(), "zytrx build failed for {profile}");
    }

    let out = conwrt()
        .args([
            "zycast",
            "validate",
            "--profile",
            "nr5101",
            "--allow-unverified",
            "--allow-unknown-model",
            foreign.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("model-id") && text.contains("FAIL"), "{text}");

    let out = conwrt()
        .args([
            "zycast",
            "validate",
            "--profile",
            "nr5101",
            "--allow-unverified",
            own.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn signature_gated_profile_send_is_refused() {
    let dir = tmpdir("sig");
    let payload = dir.join("payload.bin");
    std::fs::write(&payload, vec![0x33u8; 1024]).unwrap();
    let image = dir.join("image.bin");
    assert!(
        conwrt()
            .args([
                "zytrx",
                "build",
                "--profile",
                "nr7101",
                "--sw-version",
                "x",
                payload.to_str().unwrap(),
                "--output",
                image.to_str().unwrap(),
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    // (later steps fail loudly if the build broke)

    let out = conwrt()
        .args([
            "zycast",
            "validate",
            "--profile",
            "dx5401-b1",
            "--allow-unverified",
            "--allow-raw",
            "--allow-unknown-model",
            image.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("signature"),
        "expected signature refusal:\n{}",
        text
    );
}

#[test]
fn legacy_flat_zycast_validate_remains_compatible() {
    let dir = tmpdir("legacy-flat");
    let payload = dir.join("payload.bin");
    std::fs::write(&payload, vec![0x42u8; 1024]).unwrap();
    let image = dir.join("image.bin");
    assert!(
        conwrt()
            .args([
                "zytrx",
                "build",
                "--profile",
                "nr7101",
                "--sw-version",
                "1.00(ABUV.0)D0",
                payload.to_str().unwrap(),
                "--output",
                image.to_str().unwrap(),
            ])
            .output()
            .unwrap()
            .status
            .success()
    );

    let out = conwrt()
        .args([
            "zycast",
            "--validate",
            "--expect-model",
            "7101",
            "-i",
            "lo",
            image.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "legacy flat validate failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("all gates passed"));
}

#[test]
fn analyze_bootloader_handles_a_profile_without_a_partition_table() {
    // Several profiles carry no partitions (NR7102, NR7103, NR5101,
    // LTE7480-M804, NR7302); --profile used to index partitions[0].
    let dir = tmpdir("analyze");
    let dump = dir.join("dump.bin");
    let bytes: Vec<u8> = (0..65_536u32).map(|i| i as u8).collect();
    std::fs::write(&dump, bytes).unwrap();
    let out = conwrt()
        .args([
            "analyze",
            "bootloader",
            dump.to_str().unwrap(),
            "--profile",
            "nr7102",
            "--full-flash",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(text.contains("has no partition table"), "{text}");
}
