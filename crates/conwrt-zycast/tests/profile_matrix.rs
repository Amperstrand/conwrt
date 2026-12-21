//! Data-driven profile matrix test.
//!
//! For every embedded profile:
//!
//! * if it has complete hardware knowledge (flash geometry or partition
//!   layout, a `ras` write map, no signature gate) and a sendable evidence
//!   grade, an end-to-end simulated transfer of a valid image for that
//!   profile **must complete and flash**;
//! * if it is signature-gated or grade-blocked, a send **must be refused
//!   at the safety gates** — before any traffic;
//! * profiles without flash geometry must refuse to run the simulator
//!   with a clear error instead of guessing.

use conwrt_protocols::zycast_wire::ImageType;
use conwrt_zycast::profile::{EvidenceGrade, ModelIdOrder};
use conwrt_zycast::registry;
use conwrt_zycast::sim::{self, SimDriverConfig};
use conwrt_zycast::zycast::PlanError;

#[test]
fn every_sendable_profile_with_write_map_completes_end_to_end() {
    let mut ran = 0;
    for p in registry::all() {
        let complete_write_map = p
            .zycast
            .write_map
            .get("ras")
            .map(|t| !t.is_empty())
            .unwrap_or(false);
        let simulatable = complete_write_map
            && !p.zycast.signature_gate
            && sim::effective_flash_geometry(p).is_some();
        if !simulatable {
            continue;
        }
        let img = sim::make_test_image(p, 8192, "9.99(MATRIX.1)conwrt-recovery");
        // Profiles below the default grade bar are exercised through the
        // same explicit override a human would pass (--allow-unverified);
        // the without-override refusal is covered by the tests below. No
        // packet leaves the host, so a profile's send hold does not apply.
        let ov = conwrt_zycast::safety::Overrides {
            allow_unverified: !p.evidence.grade.sends_by_default(),
            allow_unknown_model: p.model_id().is_none(),
            allow_raw: false,
            allow_bootbase: false,
            erase_rom: false,
            erase_romd: false,
            release_hold: true,
        };
        let report = sim::simulate_transfer_with(
            p,
            vec![sim::file_input(ImageType::Ras, img)],
            SimDriverConfig::default(),
            &ov,
        )
        .unwrap_or_else(|e| panic!("{}: plan failed: {}", p.model, e));
        assert!(
            report.success,
            "{}: transfer did not flash: {:?}",
            p.model, report.files
        );
        assert_eq!(report.files.len(), 1, "{}: unexpected file count", p.model);
        assert!(report.stats.erase_ops > 0, "{}: no erase ops", p.model);
        println!(
            "matrix ok: {} (grade {}, receiver {})",
            p.model, p.evidence.grade, report.receiver.class
        );
        ran += 1;
    }
    // The matrix must not silently shrink to nothing: the four MT7621
    // family members (NR7101, LTE5398-M904, LTE3301-PLUS, LTE7490-M904)
    // and the NR7102 are known to qualify today.
    assert!(
        ran >= 5,
        "expected at least 5 simulatable profiles, ran {}",
        ran
    );
}

#[test]
fn a_profile_with_a_send_hold_refuses_until_released() {
    let held: Vec<_> = registry::all()
        .into_iter()
        .filter(|p| p.zycast.send_hold.is_some())
        .collect();
    assert!(
        held.iter().any(|p| p.model == "NR7102"),
        "the NR7102 hold must be in the registry"
    );
    for p in held {
        let img = sim::make_test_image(p, 4096, "9.99(TEST.0)");
        // --allow-unverified does not lift a hold.
        let held_ov = conwrt_zycast::safety::Overrides {
            allow_unverified: true,
            ..conwrt_zycast::safety::Overrides::default()
        };
        let res = sim::simulate_transfer_with(
            p,
            vec![sim::file_input(ImageType::Ras, img.clone())],
            SimDriverConfig::default(),
            &held_ov,
        );
        match res {
            Err(PlanError::Gates(g)) => assert_eq!(
                g.first_failure().map(|f| f.name),
                Some("hold"),
                "{}: refused for the wrong reason",
                p.model
            ),
            other => panic!("{} with a send hold produced {:?}", p.model, other),
        }
        let released = conwrt_zycast::safety::Overrides {
            allow_unverified: true,
            release_hold: true,
            ..conwrt_zycast::safety::Overrides::default()
        };
        let report = sim::simulate_transfer_with(
            p,
            vec![sim::file_input(ImageType::Ras, img)],
            SimDriverConfig::default(),
            &released,
        )
        .unwrap_or_else(|e| panic!("{}: released plan failed: {}", p.model, e));
        assert!(report.success, "{}: {:?}", p.model, report.files);
    }
}

#[test]
fn a_receiver_that_arms_late_is_not_reached_by_a_short_stream() {
    let mut checked = 0;
    for p in registry::all() {
        if p.receiver_class() != conwrt_zycast::profile::ReceiverClass::Userspace
            || sim::effective_flash_geometry(p).is_none()
        {
            continue;
        }
        let img = sim::make_test_image(p, 8192, "9.99(TEST.0)");
        let ov = conwrt_zycast::safety::Overrides {
            allow_unverified: true,
            release_hold: true,
            ..conwrt_zycast::safety::Overrides::default()
        };
        // The default 15 loops of the CLI end long before the daemon arms.
        let report = sim::simulate_transfer_with(
            p,
            vec![sim::file_input(ImageType::Ras, img.clone())],
            SimDriverConfig {
                fixed_loops: Some(15),
                ..SimDriverConfig::default()
            },
            &ov,
        )
        .unwrap();
        assert!(
            !report.success,
            "{}: flashed before its receiver armed",
            p.model
        );
        let w = report
            .receiver
            .window
            .expect("a userspace profile with geometry has a measured arm time");
        assert!(!w.covered, "{}", p.model);
        assert!(w.note.contains("--loops"), "{}: {}", p.model, w.note);
        // Unbounded, the stream is there when the window opens.
        let report = sim::simulate_transfer_with(
            p,
            vec![sim::file_input(ImageType::Ras, img)],
            SimDriverConfig::default(),
            &ov,
        )
        .unwrap();
        assert!(report.success, "{}: {:?}", p.model, report.receiver);
        let w = report.receiver.window.unwrap();
        assert!(w.covered);
        assert!(
            w.engaged_at_s.unwrap() >= p.receiver.as_ref().unwrap().arms_after_s.unwrap() as f64
        );
        checked += 1;
    }
    assert!(checked >= 1, "the NR7102 must be covered");
}

#[test]
fn signature_gated_profiles_are_refused_before_traffic() {
    let gated: Vec<_> = registry::all()
        .into_iter()
        .filter(|p| p.zycast.signature_gate)
        .collect();
    assert!(
        !gated.is_empty(),
        "the registry must keep its signature-gated negative results"
    );
    for p in gated {
        let img = sim::make_test_image(p, 4096, "9.99(TEST.0)");
        let res = sim::simulate_transfer(
            p,
            vec![sim::file_input(ImageType::Ras, img)],
            SimDriverConfig::default(),
        );
        assert!(
            matches!(res, Err(PlanError::Gates(_))),
            "{} was not refused",
            p.model
        );
    }
}

#[test]
fn blocked_grade_profiles_are_refused() {
    for p in registry::by_grade(EvidenceGrade::Blocked) {
        let img = sim::make_test_image(p, 4096, "9.99(TEST.0)");
        let res = sim::simulate_transfer(
            p,
            vec![sim::file_input(ImageType::Ras, img)],
            SimDriverConfig::default(),
        );
        assert!(
            matches!(res, Err(PlanError::Gates(_))),
            "blocked profile {} was not refused",
            p.model
        );
    }
}

/// #1321: a profile that records no write target for the image being
/// sent has nothing to say about where its receiver writes. The
/// simulator refuses once, on that ground, after the gates — not with one
/// rejection per file in a report that runs to the datagram cap.
#[test]
fn a_profile_with_no_write_target_for_the_image_is_refused_once() {
    let held = conwrt_zycast::safety::Overrides {
        allow_unverified: true,
        ..conwrt_zycast::safety::Overrides::default()
    };
    let mut refused_here = 0;
    for p in registry::all() {
        let has_targets = p
            .zycast
            .write_map
            .get(ImageType::Ras.name())
            .is_some_and(|t| !t.is_empty());
        if has_targets || sim::effective_flash_geometry(p).is_none() {
            continue;
        }
        let img = sim::make_test_image(p, 4096, "9.99(TEST.0)");
        let res = sim::simulate_transfer_with(
            p,
            vec![sim::file_input(ImageType::Ras, img)],
            SimDriverConfig::default(),
            &held,
        );
        match res {
            // refused on its merits by a gate (blocked, signature gate, a
            // hold): the earlier and the more fundamental reason
            Err(PlanError::Gates(_)) => {}
            Err(PlanError::Bad(msg)) => {
                assert!(
                    msg.contains("records no write target for image type 'ras'")
                        && msg.contains("does not model it"),
                    "{}: unclear refusal: {}",
                    p.model,
                    msg
                );
                refused_here += 1;
            }
            other => panic!("{} with no write map produced {:?}", p.model, other),
        }
    }
    assert!(
        refused_here >= 1,
        "no profile reached the write-map refusal; the test proves nothing"
    );
}

#[test]
fn profiles_without_geometry_refuse_the_simulator_clearly() {
    for p in registry::all() {
        if sim::effective_flash_geometry(p).is_some() {
            continue;
        }
        let img = sim::make_test_image(p, 4096, "9.99(TEST.0)");
        let res = sim::simulate_transfer(
            p,
            vec![sim::file_input(ImageType::Ras, img)],
            SimDriverConfig::default(),
        );
        match res {
            Err(PlanError::Bad(msg)) => {
                // The NR7302 gets past the gates to its own refusal: the
                // model-id gate no longer stops a profile without a model
                // id first (#1309).
                assert!(
                    msg.contains("simulator is unavailable")
                        || msg.contains("geometry")
                        || msg.contains("does not model that generation"),
                    "{}: unclear refusal: {}",
                    p.model,
                    msg
                );
            }
            // If the profile is ALSO grade/sig-gated the gates refuse first;
            // that is fine — it is still refused before any traffic.
            Err(PlanError::Gates(_)) => {}
            other => panic!(
                "{} without geometry unexpectedly produced {:?}",
                p.model, other
            ),
        }
    }
}

#[test]
fn unverified_profiles_require_explicit_override() {
    for grade in [EvidenceGrade::Derived, EvidenceGrade::Unverified] {
        for p in registry::by_grade(grade) {
            let img = sim::make_test_image(p, 4096, "9.99(TEST.0)");
            let res = sim::simulate_transfer(
                p,
                vec![sim::file_input(ImageType::Ras, img)],
                SimDriverConfig::default(),
            );
            assert!(
                matches!(res, Err(PlanError::Gates(_))),
                "{} (grade {}) sent without --allow-unverified",
                p.model,
                grade
            );
        }
    }
}

#[test]
fn nr7101_baseline_remains_supported_with_full_evidence() {
    let p = registry::get("nr7101").expect("NR7101 profile must exist");
    assert_eq!(p.evidence.grade, EvidenceGrade::Proven);
    assert!(p.supports(ImageType::Ras));
    assert_eq!(p.zycast.write_map.get("ras").map(|v| v.len()), Some(2));
    assert_eq!(p.model_id(), Some(0x0701_0001));
}

#[test]
fn only_the_nr5101_stores_its_model_id_reversed() {
    let p = registry::get("nr5101").expect("NR5101 profile must exist");
    assert_eq!(p.zytrx.model_id_order, ModelIdOrder::Reversed);
    // The four digit bytes of the NR5101's vendor header, read big-endian.
    assert_eq!(p.model_id_in_file(), Some(0x0100_0105));
    // Every other profile keeps the default: digit order, as before.
    for p in registry::all() {
        if p.model != "NR5101" {
            assert_eq!(p.zytrx.model_id_order, ModelIdOrder::Digits, "{}", p.model);
            assert_eq!(p.model_id_in_file(), p.model_id(), "{}", p.model);
        }
    }
}

#[test]
fn the_lte7480_takes_its_model_id_from_its_package() {
    let p = registry::get("lte7480-m804").expect("LTE7480-M804 profile must exist");
    // The vendor package carries 07 04 08 01; the rule would give 07 04 08 00.
    assert_eq!(p.model_id(), Some(0x0704_0801));
    assert_eq!(p.model_id_in_file(), p.model_id());
}
