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

/// #1309: a profile without a model id is not refused by `simulate` on
/// the model-id gate, which would ask for an override against an image
/// that does not exist (the simulator builds its own). The refusal, where
/// there is one, names the model's own reason; where the run proceeds the
/// report says that the gate was evaluated as allowed.
#[test]
fn a_profile_without_a_model_id_is_not_refused_by_simulate_on_the_model_id_gate() {
    let model_id_line = "image carries 0x00000000";
    for (profile, own_reason) in [
        (
            "nr7302",
            "the checks of its ZIP-FOTA receiver are not known",
        ),
        ("dx5401-b1", "profile is blocked"),
        ("ex5700", "profile is blocked"),
    ] {
        let out = conwrt()
            .args(["zycast", "simulate", "--profile", profile])
            .output()
            .unwrap();
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!out.status.success(), "{profile}");
        assert!(said.contains(own_reason), "{profile}: {said}");
        assert!(!said.contains(model_id_line), "{profile}: {said}");
    }
    // The WSM20 with the override its grade asks for refuses on its own
    // ground: its profile records no write target, so nothing is known of
    // where its receiver writes (#1321). Said once, not as one rejection
    // per file — and still not on the model-id line.
    let out = conwrt()
        .args([
            "zycast",
            "simulate",
            "--profile",
            "wsm20",
            "--allow-unverified",
        ])
        .output()
        .unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{said}");
    assert!(
        said.contains("records no write target for image type 'ras'"),
        "{said}"
    );
    assert!(!said.contains(model_id_line), "{said}");

    // The same profile with a write target, from a file: the run proceeds
    // and the report carries the assumption.
    let dir = tmpdir("no-model-id");
    let shipped = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/conwrt-zycast/profiles/zyxel-wsm20.json"
    );
    let mut profile: serde_json::Value =
        serde_json::from_slice(&std::fs::read(shipped).unwrap()).unwrap();
    profile["zycast"]["write_map"] = serde_json::json!({ "ras": ["firmware"] });
    let path = dir.join("wsm20-with-a-write-map.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&profile).unwrap()).unwrap();
    let out = conwrt()
        .args(["zycast", "simulate", "--profile"])
        .arg(&path)
        .arg("--allow-unverified")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let said = format!("{stdout}{}", String::from_utf8_lossy(&out.stderr));
    assert!(!said.contains(model_id_line), "{said}");
    let report: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "the report is JSON ({e}): {}",
            &stdout[..stdout.len().min(400)]
        )
    });
    let notes = report["notes"]
        .as_array()
        .expect("the report carries notes");
    assert!(
        notes.iter().any(|n| n
            .as_str()
            .is_some_and(|n| n.contains("the profile has no known model id")
                && n.contains("a real send needs --allow-unknown-model"))),
        "{notes:?}"
    );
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
    // overrides.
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

    // #1313: the image's id is NR7101's — registered, not unknown. The
    // overrides do not carry it: a known-model answer sits above
    // --allow-unknown-model, exactly as the (Some, Some) mismatch does.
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
    assert!(!out.status.success());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains("registered to NR7101"),
        "the refusal must name the model the registry assigns the id to:\n{}",
        text
    );

    // An id NO bundled profile owns is the override's legitimate case:
    // patch the id (and fix the header CRC) and the send is allowed again.
    let unknown = dir.join("unknown-id.bin");
    std::fs::copy(&image, &unknown).unwrap();
    patch_model_id(&unknown, 0x9988_7766);
    let out = conwrt()
        .args([
            "zycast",
            "validate",
            "--profile",
            "wsm20",
            "--allow-unverified",
            "--allow-unknown-model",
            unknown.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// Patch a built zytrx image's model id to an unregistered value and fix
/// the header CRC — the #1313 fixture: an id NO bundled profile owns, which
/// is what `--allow-unknown-model` is actually for.
fn patch_model_id(image: &std::path::Path, new_id: u32) {
    use conwrt_protocols::zytrx::{HEADER_LEN, OFF_CRC32_H, OFF_MODELID, crc32_register};
    let mut data = std::fs::read(image).unwrap();
    assert!(data.len() >= HEADER_LEN, "not a zytrx image");
    data[OFF_MODELID..OFF_MODELID + 4].copy_from_slice(&new_id.to_be_bytes());
    // crc32_h is the raw register over the 380 header bytes with the
    // crc32_h field itself zeroed (the C tool computes it before assigning).
    let mut scratch = data[..HEADER_LEN].to_vec();
    scratch[OFF_CRC32_H..OFF_CRC32_H + 4].fill(0);
    data[OFF_CRC32_H..OFF_CRC32_H + 4].copy_from_slice(&crc32_register(&scratch).to_be_bytes());
    std::fs::write(image, data).unwrap();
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
fn zytrx_build_writes_the_model_id_in_the_profiles_byte_order() {
    use conwrt_protocols::zytrx::{HEADER_LEN, OFF_MODELID, ZytrxHeader};
    // The NR5101's vendor package stores its four model-id digits reversed
    // (`01 00 01 05`); the NR7101's stores them in digit order
    // (`07 01 00 01`). `zytrx build` follows the profile either way.
    let dir = tmpdir("model-id-order");
    let payload = dir.join("payload.bin");
    std::fs::write(&payload, vec![0x33u8; 1024]).unwrap();
    for (profile, want) in [
        ("nr5101", [0x01, 0x00, 0x01, 0x05]),
        ("nr7101", [0x07, 0x01, 0x00, 0x01]),
    ] {
        let out = dir.join(format!("{profile}.bin"));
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
        let data = std::fs::read(&out).unwrap();
        assert_eq!(&data[OFF_MODELID..OFF_MODELID + 4], &want[..], "{profile}");
    }

    // The NR5101's digits in the NR7101's order, as an older build wrote
    // them: analyze still names the profile and says the gate refuses it.
    let mut hdr = [0u8; HEADER_LEN];
    ZytrxHeader::build(
        &[0x33u8; 1024],
        "NR5101",
        "MT7621A",
        0x0501_0001,
        "x",
        &mut hdr,
    );
    let mut old = hdr.to_vec();
    old.extend_from_slice(&[0x33u8; 1024]);
    let old_path = dir.join("nr5101-digit-order.bin");
    std::fs::write(&old_path, &old).unwrap();
    let out = conwrt()
        .args(["analyze", "image", old_path.to_str().unwrap()])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "{text}");
    assert!(text.contains("matches profile 'NR5101'"), "{text}");
    assert!(
        text.contains(
            "note: profile NR5101 stores its model id in reversed order \
             (0x01000105); the send gate refuses these bytes"
        ),
        "{text}"
    );
    assert!(text.contains("kernelCs  : 0x12345678 (the dummy"), "{text}");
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
    // Several profiles carry no partitions (NR7103, NR5101, LTE7480-M804,
    // NR7302); --profile used to index partitions[0].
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
            "nr7103",
            "--full-flash",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(text.contains("has no partition table"), "{text}");
}

/// Compress `bytes` as an LZMA-alone stream of unknown length, as liblzma
/// writes one.
fn lzma_alone(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let options = xz2::stream::LzmaOptions::new_preset(6).unwrap();
    let stream = xz2::stream::Stream::new_lzma_encoder(&options).unwrap();
    let mut encoder = xz2::write::XzEncoder::new_stream(Vec::new(), stream);
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn a_bootloader_that_hides_its_banner_in_an_lzma_stage_is_identified() {
    // The NR7102's Bootloader partition is an ECNT container whose stages
    // are LZMA-alone streams: a plain string search finds no family in it.
    let dir = tmpdir("analyze-lzma");
    let mut stage = vec![0u8; 20_000];
    stage[300..313].copy_from_slice(b"ZyXEL zloader");
    let client = b"Multiboot client version: 2.0";
    stage[900..900 + client.len()].copy_from_slice(client);
    let mut dump = vec![0u8; 0x400];
    dump[..4].copy_from_slice(b"ECNT");
    dump.extend(lzma_alone(&stage));
    let path = dir.join("bootloader.bin");
    std::fs::write(&path, &dump).unwrap();

    let out = conwrt()
        .args([
            "analyze",
            "bootloader",
            path.to_str().unwrap(),
            "--profile",
            "nr7102",
            "--full-flash",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(text.contains("container : ECNT"), "{text}");
    assert!(
        text.contains("lzma      : 1 stream(s): 0x400 (20000 bytes)"),
        "{text}"
    );
    assert!(text.contains("family    : zloader-2.0-multiboot"), "{text}");
    assert!(text.contains("inside the LZMA stream at 0x400"), "{text}");
    assert!(text.contains("\"NR7102\""), "{text}");
    assert!(
        text.contains("bootloader   0x00000000..0x00080000  head: ECNT"),
        "{text}"
    );

    // The banner alone is not the family: both strings must occur.
    let mut banner_only = vec![0u8; 0x400];
    banner_only[..4].copy_from_slice(b"ECNT");
    banner_only.extend(lzma_alone(&stage[..800]));
    let path = dir.join("banner-only.bin");
    std::fs::write(&path, &banner_only).unwrap();
    let out = conwrt()
        .args(["analyze", "bootloader", path.to_str().unwrap()])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(text.contains("unidentified"), "{text}");
    assert!(
        text.contains("the LZMA streams above were searched too"),
        "{text}"
    );
    assert!(!text.contains("profiles  :"), "{text}");
}

/// A synthetic HDR2 image for the NR7102, as the simulator builds one.
fn hdr2_image(dir: &std::path::Path) -> std::path::PathBuf {
    let p = conwrt_zycast::registry::get("nr7102").expect("NR7102 profile");
    let path = dir.join("Kernel.hdr2");
    std::fs::write(
        &path,
        conwrt_zycast::sim::make_test_image(p, 8192, "9.99(CLI.1)conwrt"),
    )
    .unwrap();
    path
}

/// A plain-generation (`HDR0`) image with a given model id.
fn hdr0_image(modelid: u32, version: &str) -> Vec<u8> {
    let payload = vec![0x44u8; 1024];
    let mut hdr = [0u8; conwrt_protocols::zytrx::HEADER_LEN];
    conwrt_protocols::zytrx::ZytrxHeader::build(
        &payload, "NR7102", "en7565", modelid, version, &mut hdr,
    );
    let mut image = hdr.to_vec();
    image.extend_from_slice(&payload);
    image
}

#[test]
fn a_held_profile_refuses_to_send_until_released() {
    // The NR7102's stock receiver is on the campaign stop-list: the profile
    // carries a hold, and only --release-hold lifts it.
    let dir = tmpdir("held");
    let image = hdr2_image(&dir);
    let base = [
        "zycast",
        "send",
        "--profile",
        "nr7102",
        "--allow-unverified",
        "--dry-run",
        "--interface",
        "127.0.0.1",
    ];

    let out = conwrt()
        .args(base)
        .arg(image.to_str().unwrap())
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{text}");
    assert!(
        text.contains("hold") && text.contains("--release-hold"),
        "{text}"
    );

    // Released: a small image at the default 15 loops ends long before the
    // daemon arms, so the plan itself is refused and names what would work.
    let out = conwrt()
        .args(base)
        .args(["--release-hold"])
        .arg(image.to_str().unwrap())
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{text}");
    assert!(
        text.contains("arms 55 s after power-on and then waits 3 s") && text.contains("--loops"),
        "{text}"
    );

    // With enough loops the dry run prints the receiver's rule.
    let out = conwrt()
        .args(base)
        .args(["--release-hold", "--loops", "400"])
        .arg(image.to_str().unwrap())
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    assert!(
        text.contains("receiver      : a daemon in the stock firmware, an install path"),
        "{text}"
    );
    assert!(
        text.contains("arms 55 s after power-on, then waits 3 s for a first packet"),
        "{text}"
    );
    assert!(
        text.contains("start rule    : start this sender FIRST, then power the unit on"),
        "{text}"
    );
    assert!(
        text.contains("window cover  : 400 loops keep the stream up for"),
        "{text}"
    );

    // A plain-generation image with this model's id is refused all the
    // same: the daemon reads the magic before anything else.
    let plain = dir.join("plain.bin");
    std::fs::write(&plain, hdr0_image(0x0701_0002, "1.00(ABYD.2)C0")).unwrap();
    let out = conwrt()
        .args(base)
        .args(["--release-hold", "--loops", "400"])
        .arg(plain.to_str().unwrap())
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("conwrt hdr2 build"), "{text}");
}

#[test]
fn a_userspace_receiver_is_simulated_on_its_own_clock() {
    // The daemon arms 55 s after power-on: 15 short loops never reach it,
    // the report says so and the command exits non-zero.
    let short = conwrt()
        .args([
            "zycast",
            "simulate",
            "--profile",
            "nr7102",
            "--allow-unverified",
            "--loops",
            "15",
            "--image-size",
            "1024",
        ])
        .output()
        .unwrap();
    assert!(
        !short.status.success(),
        "a stream that misses the window is not a rehearsal"
    );
    let text = String::from_utf8_lossy(&short.stdout);
    assert!(text.contains("\"success\": false"), "{}", text);
    assert!(text.contains("\"covered\": false"), "{}", text);
    assert!(text.contains("\"class\": \"userspace\""), "{}", text);
    let err = String::from_utf8_lossy(&short.stderr);
    assert!(err.contains("the stream ends after"), "{}", err);

    let full = conwrt()
        .args([
            "zycast",
            "simulate",
            "--profile",
            "nr7102",
            "--allow-unverified",
        ])
        .output()
        .unwrap();
    assert!(
        full.status.success(),
        "{}",
        String::from_utf8_lossy(&full.stderr)
    );
    let text = String::from_utf8_lossy(&full.stdout);
    assert!(text.contains("\"success\": true"), "{}", text);
    assert!(text.contains("\"covered\": true"), "{}", text);
    assert!(text.contains("\"class\": \"userspace\""), "{}", text);
}

#[test]
fn builders_refuse_a_profile_of_the_other_generation() {
    let dir = tmpdir("generations");
    let payload = dir.join("payload.bin");
    std::fs::write(&payload, vec![0x55u8; 1024]).unwrap();

    // The NR7102 takes HDR2: the plain builder says which one to use.
    let out = conwrt()
        .args([
            "zytrx",
            "build",
            "--profile",
            "nr7102",
            "--sw-version",
            "x",
            payload.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("conwrt hdr2 build"), "{text}");

    // An NR7101 profile is refused by the HDR2 builder, before any
    // template is read.
    let out = conwrt()
        .args([
            "hdr2",
            "build",
            "--profile",
            "nr7101",
            "--template",
            payload.to_str().unwrap(),
            payload.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("conwrt zytrx build"), "{text}");
}

#[test]
fn a_profile_file_that_fails_to_parse_names_the_file_and_error() {
    // #1316: a file that exists but does not parse used to be reported as
    // "unknown profile", sending the operator to the list — the real
    // problem (a JSON/schema error) was never shown.
    let d = tmpdir("bad-profile");
    let bad = d.join("bad.json");
    std::fs::write(&bad, "{").unwrap();
    let out = conwrt()
        .args(["zycast", "validate", "--profile"])
        .arg(&bad)
        .arg("/dev/null")
        .output()
        .unwrap();
    assert!(!out.status.success(), "a malformed profile must fail");
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("profile file") && text.contains("is not a valid profile"),
        "the error must name the file and say it is invalid:\n{}",
        text
    );
    assert!(
        !text.contains("unknown profile"),
        "the unknown-profile message must not appear for a file that exists:\n{}",
        text
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_warn_gate_summarizes_as_no_gate_failed_not_all_passed() {
    // #1314: "OK: all gates passed" was printed whenever ok() held —
    // including with WARN gates. The last line is what scripts and tired
    // operators read; a warning is not a pass. The LTE3301-PLUS profile
    // is grade `derived`: its grade gate is a documented WARN (send
    // allowed with the override, note attached) — the honest summary is
    // "no gate failed", never "all gates passed".
    let d = tmpdir("warn-gate");
    let payload = d.join("payload.bin");
    std::fs::write(&payload, vec![0x42u8; 1024]).unwrap();
    let image = d.join("image.bin");
    assert!(
        conwrt()
            .args([
                "zytrx",
                "build",
                "--profile",
                "lte3301-plus",
                "--sw-version",
                "1.00(ABUV.0)D0",
                payload.to_str().unwrap(),
                "--output",
                image.to_str().unwrap(),
            ])
            .output()
            .unwrap()
            .status
            .success(),
        "the zytrx build must succeed"
    );
    let out = conwrt()
        .args([
            "zycast",
            "validate",
            "--profile",
            "lte3301-plus",
            "--allow-unverified",
        ])
        .arg(image.to_str().unwrap())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&d);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains("WARN") || text.contains("warning"),
        "the fixture should show at least one warning:\n{}",
        text
    );
    assert!(
        !text.contains("all gates passed"),
        "a WARN run must not claim all gates passed:\n{}",
        text
    );
    assert!(
        text.contains("no gate failed"),
        "the honest summary line is missing:\n{}",
        text
    );
}

#[test]
fn the_send_confirmation_says_what_the_profile_records() {
    // #1319: the confirmation must name the partitions the PROFILE records
    // ("both firmware partitions" only where writes_both_partitions is
    // true) and attribute the 10-minute write window to the NR7101
    // (docs/zycast.md §1b) instead of presenting one model's measurement
    // as every model's. The send aborts at the prompt (stdin is EOF), so
    // the text is captured with no socket ever opened.
    let dir = tmpdir("send-confirm");
    let payload = dir.join("payload.bin");
    std::fs::write(&payload, vec![0x33u8; 1024]).unwrap();

    // NR7101 records writes_both_partitions = true.
    let image = dir.join("nr7101.bin");
    assert!(
        conwrt()
            .args([
                "zytrx",
                "build",
                "--profile",
                "nr7101",
                "--sw-version",
                "c",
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
            "--image-type",
            "ras",
            image.to_str().unwrap(),
            "--interface",
            "192.0.2.1",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "the abort must exit non-zero");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains("aborted by user"),
        "the send must stop at the prompt (no traffic was sent):\n{}",
        text
    );
    assert!(
        text.contains("both firmware partitions") && text.contains("NR7101"),
        "the NR7101 confirmation names both partitions and the window's source:\n{}",
        text
    );
    assert!(
        text.contains("docs/zycast.md") && text.contains("floor"),
        "the window must be attributed and marked a floor:\n{}",
        text
    );

    // LTE3316-M604 records writes_both_partitions = false: the confirmation
    // must not tell the operator to back up both partitions.
    let image = dir.join("lte3316.bin");
    assert!(
        conwrt()
            .args([
                "zytrx",
                "build",
                "--profile",
                "lte3316-m604",
                "--sw-version",
                "c",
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
            "lte3316-m604",
            "--image-type",
            "ras",
            "--allow-unverified",
            image.to_str().unwrap(),
            "--interface",
            "192.0.2.1",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains("aborted by user"),
        "the send must stop at the prompt (no traffic was sent):\n{}",
        text
    );
    assert!(
        text.contains("the firmware partition") && !text.contains("both firmware partitions"),
        "a single-partition profile backs up one partition:\n{}",
        text
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_closed_output_pipe_does_not_exit_101() {
    // #1315: Rust starts with SIGPIPE ignored, so `conwrt zycast profiles
    // | head` used to die with exit 101 — the panic exit status — the
    // moment the reader closed the pipe. main() restores the default
    // disposition now: the writer ends with SIGPIPE (or exits cleanly if
    // everything was already written), never as a "panic". Spawn with a
    // piped stdout and drop the read end immediately — before the child's
    // first write — so the closed pipe is certain to be hit.
    use std::io::Read;
    let mut child = conwrt()
        .args(["zycast", "profiles"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut out = child.stdout.take().unwrap();
    let mut first = [0u8; 1];
    let _ = out.read(&mut first); // make sure the pipe is live, then close it
    drop(out);
    let status = child.wait().unwrap();
    assert_ne!(
        status.code(),
        Some(101),
        "exit 101 is the panic status; a closed pipe must not look like one"
    );
}
