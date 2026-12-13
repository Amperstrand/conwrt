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
use conwrt_zycast::profile::EvidenceGrade;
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
        // the without-override refusal is covered by the tests below.
        let ov = conwrt_zycast::safety::Overrides {
            allow_unverified: !p.evidence.grade.sends_by_default(),
            allow_unknown_model: p.model_id().is_none(),
            allow_raw: false,
            allow_bootbase: false,
            erase_rom: false,
            erase_romd: false,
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
        println!("matrix ok: {} (grade {})", p.model, p.evidence.grade);
        ran += 1;
    }
    // The matrix must not silently shrink to nothing: the four MT7621
    // family members (NR7101, LTE5398-M904, LTE3301-PLUS, LTE7490-M904)
    // are known to qualify today.
    assert!(
        ran >= 4,
        "expected at least 4 simulatable profiles, ran {}",
        ran
    );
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
                assert!(
                    msg.contains("simulator is unavailable") || msg.contains("geometry"),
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
