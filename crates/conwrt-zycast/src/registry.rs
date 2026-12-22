//! The built-in profile registry.
//!
//! Every profile in `models/` is embedded at build time so the CLI works
//! without any runtime files. The registry validates each embedded profile
//! when it is first requested; a broken profile therefore fails loudly in
//! tests (and CI) rather than silently misbehaving in the field.
//!
//! External profile files can be loaded with [`load_profile_file`] and go
//! through exactly the same validation.

use crate::profile::{EvidenceGrade, Profile, ProfileError};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

/// Embedded profiles: `(file name, JSON text)`.
pub const EMBEDDED: &[(&str, &str)] = &[
    (
        "zyxel-nr7101.json",
        include_str!("../profiles/zyxel-nr7101.json"),
    ),
    (
        "zyxel-nr7302.json",
        include_str!("../profiles/zyxel-nr7302.json"),
    ),
    (
        "zyxel-lte5398-m904.json",
        include_str!("../profiles/zyxel-lte5398-m904.json"),
    ),
    (
        "zyxel-lte7480-m804.json",
        include_str!("../profiles/zyxel-lte7480-m804.json"),
    ),
    (
        "zyxel-lte3301-plus.json",
        include_str!("../profiles/zyxel-lte3301-plus.json"),
    ),
    (
        "zyxel-lte7490-m904.json",
        include_str!("../profiles/zyxel-lte7490-m904.json"),
    ),
    (
        "zyxel-lte5388-m804.json",
        include_str!("../profiles/zyxel-lte5388-m804.json"),
    ),
    (
        "zyxel-wsm20.json",
        include_str!("../profiles/zyxel-wsm20.json"),
    ),
    (
        "zyxel-nr5101.json",
        include_str!("../profiles/zyxel-nr5101.json"),
    ),
    (
        "zyxel-nr7102.json",
        include_str!("../profiles/zyxel-nr7102.json"),
    ),
    (
        "zyxel-nr7103.json",
        include_str!("../profiles/zyxel-nr7103.json"),
    ),
    (
        "zyxel-ex5601-t0.json",
        include_str!("../profiles/zyxel-ex5601-t0.json"),
    ),
    (
        "zyxel-ex5700-telenor.json",
        include_str!("../profiles/zyxel-ex5700-telenor.json"),
    ),
    (
        "zyxel-dx5401-b1.json",
        include_str!("../profiles/zyxel-dx5401-b1.json"),
    ),
    (
        "zyxel-lte3316-m604.json",
        include_str!("../profiles/zyxel-lte3316-m604.json"),
    ),
];

type RegistryMap = BTreeMap<String, Profile>;

fn registry() -> &'static RegistryMap {
    static REG: OnceLock<RegistryMap> = OnceLock::new();
    REG.get_or_init(|| {
        let mut map = RegistryMap::new();
        for (file, text) in EMBEDDED {
            let p = Profile::from_json(text)
                .unwrap_or_else(|e| panic!("embedded profile {} is invalid: {}", file, e));
            map.insert(p.model.to_lowercase(), p);
        }
        map
    })
}

/// All embedded profiles, sorted by model name.
pub fn all() -> Vec<&'static Profile> {
    registry().values().collect()
}

/// Resolve a model id (as the image file stores it) to the bundled profile
/// it is registered to, matching the digits in either byte order: the four
/// BCD digits identify the model, and a swapped order is still that model's
/// digits (the `model-id` gate treats the other order as a mismatch, not as
/// a different model). `None` means no bundled profile carries the id —
/// genuinely unknown to the registry.
pub fn by_model_id(id: u32) -> Option<&'static Profile> {
    all().into_iter().find(|p| {
        p.model_id()
            .is_some_and(|n| n == id || n.swap_bytes() == id)
    })
}

/// All embedded profiles filtered by evidence grade.
pub fn by_grade(grade: EvidenceGrade) -> Vec<&'static Profile> {
    all()
        .into_iter()
        .filter(|p| p.evidence.grade == grade)
        .collect()
}

/// Look up a profile by model name or alias (case-insensitive).
pub fn get(name: &str) -> Option<&'static Profile> {
    let key = name.trim().to_lowercase();
    let reg = registry();
    if let Some(p) = reg.get(&key) {
        return Some(p);
    }
    reg.values()
        .find(|p| p.aliases.iter().any(|a| a.to_lowercase() == key))
}

/// Load and validate a profile from an external JSON file.
pub fn load_profile_file(path: &Path) -> Result<Profile, ProfileError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ProfileError::Serde(format!("cannot read {}: {}", path.display(), e)))?;
    Profile::from_json(&text)
}

/// The bootloader family fingerprint database (`profiles/fingerprints.json`).
///
/// Used by the binary-analysis tooling to identify a bootloader dump and
/// map it onto the family capabilities (and, transitively, the candidate
/// device profiles).
pub fn fingerprints() -> &'static crate::profile::FingerprintDb {
    static DB: OnceLock<crate::profile::FingerprintDb> = OnceLock::new();
    DB.get_or_init(|| {
        serde_json::from_str(include_str!("../profiles/fingerprints.json"))
            .expect("embedded fingerprint database is invalid")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_embedded_profile_is_valid() {
        assert!(EMBEDDED.len() >= 10);
        for (file, text) in EMBEDDED {
            Profile::from_json(text)
                .unwrap_or_else(|e| panic!("embedded profile {} is invalid: {}", file, e));
        }
    }

    #[test]
    fn lookup_by_name_and_alias() {
        assert!(get("nr7101").is_some());
        assert!(get("Zyxel NR7101").is_some() || get("nr7101").is_some());
        assert!(get("no-such-model").is_none());
    }

    #[test]
    fn fingerprint_db_loads() {
        let db = fingerprints();
        assert!(!db.families.is_empty());
        assert!(db.families.iter().any(|f| f.id == "zloader-1.30-multiboot"));
    }

    #[test]
    fn short_layout_strings_do_not_identify_a_family_on_their_own() {
        // "BL2" and "FIP" are three bytes each: they occur by chance in any
        // compressed image (the NR7102 vendor firmware was reported as this
        // family before match_all existed).
        let db = fingerprints();
        let mut blob = vec![0u8; 4096];
        blob[100..103].copy_from_slice(b"BL2");
        blob[200..203].copy_from_slice(b"FIP");
        assert!(db.identify(&blob).is_none());
    }

    #[test]
    fn a_layout_pattern_needs_all_of_its_strings() {
        let db = fingerprints();
        let layout = b"mtdparts=nand0:BL2@0(1m),u-boot-env@100000(512k),Factory@180000(2m),FIP@370000(2m),ubi@580000";
        let (family, hit) = db
            .identify(layout)
            .expect("the BL2/FIP layout is identified when all its strings occur");
        assert_eq!(family.id, "atf-bl2-fip");
        assert_eq!(hit, "BL2");
    }

    #[test]
    fn every_match_all_family_has_more_than_one_string() {
        for family in &fingerprints().families {
            if family.match_all {
                assert!(family.fingerprints.len() > 1, "{}", family.id);
            }
        }
    }

    #[test]
    fn the_econet_zloader_needs_both_of_its_strings() {
        // "ZyXEL zloader" is also the prefix of the zloader-2.x banner, so
        // the banner alone names no family of this record.
        let db = fingerprints();
        let mut stage = vec![0u8; 1024];
        stage[100..113].copy_from_slice(b"ZyXEL zloader");
        assert!(db.identify(&stage).is_none(), "{:?}", db.identify(&stage));
        let banner = b"ZyXEL zloader v2.02";
        let mut nbg = vec![0u8; 64];
        nbg[10..10 + banner.len()].copy_from_slice(banner);
        assert_eq!(db.identify(&nbg).unwrap().0.id, "zloader-2.x");

        let client = b"Multiboot client version: 2.0";
        stage[500..500 + client.len()].copy_from_slice(client);
        let (family, hit) = db
            .identify(&stage)
            .expect("both strings identify the family");
        assert_eq!(family.id, "zloader-2.0-multiboot");
        assert_eq!(hit, "ZyXEL zloader");
        assert!(family.multicast_receiver && !family.signature_gate);
    }
}
