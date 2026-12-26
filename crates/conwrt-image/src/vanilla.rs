//! Pure resolution logic for sourcing **vanilla** OpenWrt images from
//! `downloads.openwrt.org` — parity for `scripts/conwrt/image_source.py`.
//!
//! Everything here is side-effect free (no HTTP, no filesystem, no env
//! reads): environment overrides are values the caller supplies, so the
//! precedence chains are unit-testable in isolation.

use crate::error::ImageError;

/// Fallback release when neither the model nor overrides provide one
/// (`DEFAULT_RELEASE` in image_source.py). The default line is OpenWrt
/// 25.12 — the minimum supported release, and never below it;
/// `scripts/gen_status.py` reads this literal and the Python one and
/// refuses to generate when they disagree.
pub const DEFAULT_RELEASE: &str = "25.12.7";

/// The minimum OpenWrt release conwrt supports, anywhere (owner ruling
/// 2026-12-25: 25.12.7 "has important security updates in effect making any
/// previous version no longer interesting"). The same literal as
/// `MIN_SUPPORTED_RELEASE` in `scripts/profile/target.py` and
/// `MIN_SUPPORTED_OPENWRT` in `conwrt-core` — `tests/test_version_pins_minimum.py`
/// holds them together. This crate does not depend on `conwrt-core`, so the
/// rule is written twice and both are held to the same goldens.
pub const MIN_SUPPORTED_RELEASE: &str = "25.12.7";

/// The one way past the floor: set to exactly `1`, and a release that would
/// be refused is sourced with a warning instead
/// ([`unsupported_openwrt_allowed`]).
pub const ALLOW_UNSUPPORTED_OPENWRT_ENV: &str = "CONWRT_ALLOW_UNSUPPORTED_OPENWRT";

/// The page that says what became of the 24.10 line and how a species
/// leaves it (`DEPRECATION_DOC` in image_source.py).
pub const DEPRECATION_DOC: &str = "docs/DEPRECATION-24.10.md";

/// How a release stands against [`MIN_SUPPORTED_RELEASE`] — the rule is
/// `profile.target.release_standing` on the Python side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseStanding {
    /// At or above the minimum, and nothing but a stable release is named.
    Supported,
    /// Below the minimum: 25.12.6, 25.12.0, every 24.10.x, older.
    Older,
    /// Nothing stable can be ordered against the minimum: `SNAPSHOT`, an
    /// `-rc`, a git-describe string. A security floor cannot be verified
    /// against it, so it is refused like an older one.
    NoRelease,
}

/// The leading numeric components of `version` and what follows them:
/// `25.12.7` → `([25, 12, 7], "")`, `24.10-SNAPSHOT` → `([24, 10],
/// "-SNAPSHOT")`. `None` when it starts with no number, or when a component
/// is not a `u32`.
///
/// THE RULE IS WRITTEN FOUR TIMES, on purpose — here, in `conwrt-core`
/// (`plan/types.rs`; this crate cannot depend on it), in
/// `scripts/profile/target.py` (Python) and in
/// `scripts/lib/openwrt-minimum.sh` (the shell recipes). A change to it is
/// made in all four, in one commit; `tests/test_version_pins_minimum.py`
/// holds them to each other case for case and to the same goldens.
fn leading_release_numbers(version: &str) -> Option<(Vec<u32>, &str)> {
    let mut rest = version.trim();
    let mut numbers = Vec::new();
    loop {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            break;
        }
        numbers.push(rest[..digits].parse().ok()?);
        rest = &rest[digits..];
        match rest.strip_prefix('.') {
            Some(after)
                if after
                    .bytes()
                    .next()
                    .is_some_and(|byte| byte.is_ascii_digit()) =>
            {
                rest = after;
            }
            _ => break,
        }
    }
    if numbers.is_empty() {
        None
    } else {
        Some((numbers, rest))
    }
}

/// How `version` stands against [`MIN_SUPPORTED_RELEASE`]. A track — fewer
/// numbers than the minimum — is its newest stable release: `25` and
/// `25.12` are supported while the newest 25.x is at least 25.12.7.
#[must_use]
pub fn release_standing(version: &str) -> ReleaseStanding {
    let Some((numbers, rest)) = leading_release_numbers(version) else {
        return ReleaseStanding::NoRelease;
    };
    let minimum = MIN_SUPPORTED_RELEASE
        .split('.')
        .map(|part| part.parse().expect("MIN_SUPPORTED_RELEASE is numeric"));
    for (have, need) in numbers.iter().copied().zip(minimum) {
        if have < need {
            return ReleaseStanding::Older;
        }
        if have > need {
            break;
        }
    }
    if rest.is_empty() {
        ReleaseStanding::Supported
    } else {
        ReleaseStanding::NoRelease
    }
}

/// The sentence the refusal and the warning share (`unsupported_release_reason`
/// in `profile/target.py`).
fn unsupported_reason(release: &str, standing: ReleaseStanding) -> String {
    if standing == ReleaseStanding::Older {
        format!(
            "OpenWrt {release} is below the minimum supported release {MIN_SUPPORTED_RELEASE} \
             (owner ruling 2026-12-25: earlier releases lack its security updates and are \
             not supported here)."
        )
    } else {
        format!(
            "OpenWrt version '{release}' names no stable release, so it cannot be shown to be \
             at least the minimum supported release {MIN_SUPPORTED_RELEASE}."
        )
    }
}

/// The refusal for `release` — the version found, the minimum and the way
/// out — or `None` when it is supported. The text is the Python side's
/// (`profile.target.unsupported_release_refusal`) and `conwrt-core`'s: all
/// three are held to `tests/fixtures/parity/unsupported_openwrt_*.txt`.
#[must_use]
pub fn unsupported_release_refusal(release: &str) -> Option<String> {
    match release_standing(release) {
        ReleaseStanding::Supported => None,
        standing => Some(format!(
            "{} Refusing. To proceed anyway, set {ALLOW_UNSUPPORTED_OPENWRT_ENV}=1: it warns \
             and continues.",
            unsupported_reason(release, standing)
        )),
    }
}

/// What is said instead when the override is set: the same reason,
/// announced as a warning. `None` when `release` is supported.
#[must_use]
pub fn unsupported_release_warning(release: &str) -> Option<String> {
    match release_standing(release) {
        ReleaseStanding::Supported => None,
        standing => Some(format!(
            "{ALLOW_UNSUPPORTED_OPENWRT_ENV}=1 is set: proceeding anyway. {}",
            unsupported_reason(release, standing)
        )),
    }
}

/// Whether a value of [`ALLOW_UNSUPPORTED_OPENWRT_ENV`] is the operator
/// saying so: exactly `1`.
#[must_use]
pub fn allow_unsupported_value(value: Option<&str>) -> bool {
    value == Some("1")
}

/// Whether [`ALLOW_UNSUPPORTED_OPENWRT_ENV`] is set to exactly `1` in this
/// process.
#[must_use]
pub fn unsupported_openwrt_allowed() -> bool {
    allow_unsupported_value(std::env::var(ALLOW_UNSUPPORTED_OPENWRT_ENV).ok().as_deref())
}

/// Fallback image flavour (`DEFAULT_IMAGE_SUFFIX` in image_source.py).
pub const DEFAULT_IMAGE_SUFFIX: &str = "squashfs-sysupgrade.bin";

/// Default downloads host (`DEFAULT_BASE_URL` in image_source.py).
pub const DEFAULT_DOWNLOADS_BASE: &str = "https://downloads.openwrt.org";

/// The model coordinates needed to source a vanilla image.
///
/// Deliberately decoupled from `conwrt-types`: the typed `OpenwrtInfo`
/// does not carry `release`/`image_suffix` yet (that lands with the
/// models-parity work), so callers fill this from whatever source they
/// have — model JSON, CLI flags, or tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VanillaModel {
    /// Model identifier, used in error messages.
    pub id: String,
    /// OpenWrt target, `<target>/<subtarget>` (e.g. `ramips/mt7621`).
    pub target: String,
    /// ImageBuilder/ASU profile (e.g. `dlink_covr-x1860-a1`).
    pub profile: String,
    /// `openwrt.release` from the model, when present.
    pub release: Option<String>,
    /// `openwrt.image_suffix` from the model, when present.
    pub image_suffix: Option<String>,
}

/// Precedence inputs for release resolution: CLI override > environment
/// > model > [`DEFAULT_RELEASE`] (image_source.py folds `CONWRT_OPENWRT_
/// RELEASE`/`OPENWRT_RELEASE`; the caller reads those and passes them in).
#[derive(Debug, Clone, Default)]
pub struct ReleaseOverrides<'a> {
    /// Explicit `--release` value.
    pub cli: Option<&'a str>,
    /// Value of `CONWRT_OPENWRT_RELEASE` / `OPENWRT_RELEASE`.
    pub env: Option<&'a str>,
}

/// Precedence inputs for suffix resolution: CLI override > environment
/// > model > [`DEFAULT_IMAGE_SUFFIX`] (`CONWRT_IMAGE_SUFFIX`).
#[derive(Debug, Clone, Default)]
pub struct SuffixOverrides<'a> {
    /// Explicit `--image-suffix` value.
    pub cli: Option<&'a str>,
    /// Value of `CONWRT_IMAGE_SUFFIX`.
    pub env: Option<&'a str>,
}

/// `true` for full `X.Y.Z` release versions (the `^\d+\.\d+\.\d+$` check
/// in image_source.py). Majors (`24`) and snapshots are not downloadable
/// from the releases tree.
pub fn is_full_release(candidate: &str) -> bool {
    let mut parts = candidate.split('.');
    let numeric = |part: Option<&str>| {
        part.is_some_and(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    };
    numeric(parts.next())
        && numeric(parts.next())
        && numeric(parts.next())
        && parts.next().is_none()
}

/// Resolves the download release for a model with image_source.py's
/// precedence and validation.
pub fn resolve_release(
    model: &VanillaModel,
    overrides: &ReleaseOverrides<'_>,
) -> Result<String, ImageError> {
    let candidate = overrides
        .cli
        .or(overrides.env)
        .or(model.release.as_deref())
        .unwrap_or(DEFAULT_RELEASE)
        .trim();
    if is_full_release(candidate) {
        Ok(candidate.to_string())
    } else {
        Err(ImageError::InvalidRelease(candidate.to_string()))
    }
}

/// Resolves the image flavour suffix (no validation — any suffix goes,
/// like image_source.py).
pub fn resolve_image_suffix(model: &VanillaModel, overrides: &SuffixOverrides<'_>) -> String {
    overrides
        .cli
        .or(overrides.env)
        .or(model.image_suffix.as_deref())
        .unwrap_or(DEFAULT_IMAGE_SUFFIX)
        .to_string()
}

/// Builds the vanilla image file name:
/// `openwrt-<release>-<target with '/'→'-'>-<profile>-<suffix>`.
///
/// Fails with [`ImageError::InvalidTarget`] when the target lacks the
/// `<target>/<subtarget>` shape, and [`ImageError::MissingProfile`] when
/// the profile is empty — the same `ValueError`s image_filename raises.
pub fn image_filename(
    model: &VanillaModel,
    release: &str,
    suffix: &str,
) -> Result<String, ImageError> {
    if !model.target.contains('/') {
        return Err(ImageError::InvalidTarget {
            model: model.id.clone(),
            target: model.target.clone(),
        });
    }
    if model.profile.is_empty() {
        return Err(ImageError::MissingProfile(model.id.clone()));
    }
    Ok(format!(
        "openwrt-{release}-{}-{}-{suffix}",
        model.target.replace('/', "-"),
        model.profile
    ))
}

/// Target directory URL: `<base>/releases/<release>/targets/<target>`.
pub fn target_dir_url(base: &str, target: &str, release: &str) -> String {
    format!("{base}/releases/{release}/targets/{target}")
}

/// Full image URL: the target directory URL plus the image file name.
pub fn image_url(
    base: &str,
    model: &VanillaModel,
    release: &str,
    suffix: &str,
) -> Result<String, ImageError> {
    Ok(format!(
        "{}/{filename}",
        target_dir_url(base, &model.target, release),
        filename = image_filename(model, release, suffix)?
    ))
}

/// Returns the SHA-256 recorded for `filename` in a `sha256sums` index,
/// lowercased, or `None` when absent.
///
/// OpenWrt's index uses `<hash> *<filename>` (binary-mode marker); plain
/// `<hash>  <filename>` and `#` comment lines are also handled — the
/// exact parsing of `parse_sha256sums` in image_source.py.
pub fn parse_sha256sums(text: &str, filename: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let digest = parts.next()?;
        let listed = parts
            .next()
            .unwrap_or_default()
            .trim_start()
            .trim_start_matches('*')
            .trim();
        if listed == filename {
            return Some(digest.to_lowercase());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model() -> VanillaModel {
        VanillaModel {
            id: "dlink_covr-x1860-a1".into(),
            target: "ramips/mt7621".into(),
            profile: "dlink_covr-x1860-a1".into(),
            release: Some("25.12.4".into()),
            image_suffix: Some("squashfs-factory.bin".into()),
        }
    }

    #[test]
    fn full_release_validation_matches_the_python_regex() {
        for good in ["24.10.2", "25.12.4", "1.0.0", "99.99.99"] {
            assert!(is_full_release(good), "{good} should be a full release");
        }
        for bad in [
            "24",        // ASU major
            "24.10",     // missing patch
            "24.10.2.1", // four components
            "SNAPSHOT",  // snapshot track
            "24.x.2",    // non-numeric
            ".24.10.2",  // empty component
            "24..2",     // empty component
            "",          // empty
        ] {
            assert!(!is_full_release(bad), "{bad} should be rejected");
        }
    }

    #[test]
    fn release_precedence_is_cli_env_model_default() {
        let model = model();
        let none = ReleaseOverrides::default();
        assert_eq!(resolve_release(&model, &none).expect("model"), "25.12.4");

        let bare = VanillaModel {
            release: None,
            ..model.clone()
        };
        assert_eq!(
            resolve_release(&bare, &none).expect("default"),
            DEFAULT_RELEASE
        );

        let env = ReleaseOverrides {
            cli: None,
            env: Some("24.10.1"),
        };
        assert_eq!(resolve_release(&bare, &env).expect("env"), "24.10.1");
        assert_eq!(
            resolve_release(&model, &env).expect("env beats model"),
            "24.10.1"
        );

        let cli = ReleaseOverrides {
            cli: Some("23.05.5"),
            env: Some("24.10.1"),
        };
        assert_eq!(resolve_release(&model, &cli).expect("cli wins"), "23.05.5");
    }

    #[test]
    fn invalid_release_rejects_majors_like_python() {
        let model = VanillaModel {
            release: Some("24".into()),
            ..model()
        };
        let err = resolve_release(&model, &ReleaseOverrides::default())
            .expect_err("major is not downloadable");
        assert!(matches!(err, ImageError::InvalidRelease(value) if value == "24"));
    }

    #[test]
    fn default_release_is_a_full_release_at_the_minimum_or_above() {
        // Moving the default is a deliberate act: this test, the Python
        // twin (tests/test_default_release.py) and the model pins move
        // together. Below the minimum it would make every model without a
        // pin refused.
        assert!(is_full_release(DEFAULT_RELEASE), "{DEFAULT_RELEASE}");
        assert!(
            DEFAULT_RELEASE.starts_with("25.12."),
            "default line moved to {DEFAULT_RELEASE}"
        );
        assert_eq!(
            release_standing(DEFAULT_RELEASE),
            ReleaseStanding::Supported
        );
        assert_eq!(MIN_SUPPORTED_RELEASE, "25.12.7");
        assert_eq!(
            ALLOW_UNSUPPORTED_OPENWRT_ENV,
            "CONWRT_ALLOW_UNSUPPORTED_OPENWRT"
        );
    }

    #[test]
    fn the_minimum_decides_like_the_python_side() {
        // tests/test_version_pins_minimum.py holds this table and the
        // Python one to the same cases.
        for release in [
            "25.12.7", "25.12.10", "25.13.0", "26", "26.1.0", "25", "25.12",
        ] {
            assert_eq!(
                release_standing(release),
                ReleaseStanding::Supported,
                "{release}"
            );
            assert!(unsupported_release_refusal(release).is_none(), "{release}");
            assert!(unsupported_release_warning(release).is_none(), "{release}");
        }
        for release in [
            "25.12.6", "25.12.0", "25.11.9", "24.10.8", "24.10.2", "24.10", "24", "23.05.5",
        ] {
            assert_eq!(
                release_standing(release),
                ReleaseStanding::Older,
                "{release}"
            );
        }
        for release in [
            "snapshot",
            "SNAPSHOT",
            "25.12.7-rc1",
            "25.12-SNAPSHOT",
            "r28739-d6b9",
            "",
        ] {
            assert_eq!(
                release_standing(release),
                ReleaseStanding::NoRelease,
                "{release:?}"
            );
        }
        assert_eq!(release_standing("24.10-SNAPSHOT"), ReleaseStanding::Older);
    }

    #[test]
    fn the_refusal_and_the_warning_are_the_shared_goldens() {
        // One golden for every implementation: Python
        // (tests/test_version_pins_minimum.py) and conwrt-core include the
        // same files, so a rewording on any side fails all of them.
        const GOLDEN_REFUSAL: &str =
            include_str!("../../../tests/fixtures/parity/unsupported_openwrt_24.10.2.txt");
        const GOLDEN_NO_RELEASE: &str =
            include_str!("../../../tests/fixtures/parity/unsupported_openwrt_snapshot.txt");
        const GOLDEN_OVERRIDE: &str =
            include_str!("../../../tests/fixtures/parity/unsupported_openwrt_override_24.10.2.txt");
        assert_eq!(
            unsupported_release_refusal("24.10.2").as_deref(),
            Some(GOLDEN_REFUSAL.trim_end_matches('\n'))
        );
        assert_eq!(
            unsupported_release_refusal("snapshot").as_deref(),
            Some(GOLDEN_NO_RELEASE.trim_end_matches('\n'))
        );
        assert_eq!(
            unsupported_release_warning("24.10.2").as_deref(),
            Some(GOLDEN_OVERRIDE.trim_end_matches('\n'))
        );
        assert_eq!(unsupported_release_refusal(DEFAULT_RELEASE), None);
        assert!(unsupported_release_refusal("23.05.5").is_some());
        assert!(allow_unsupported_value(Some("1")));
        assert!(!allow_unsupported_value(Some("true")));
        assert!(!allow_unsupported_value(None));
    }

    #[test]
    fn suffix_precedence_is_cli_env_model_default() {
        let model = model();
        assert_eq!(
            resolve_image_suffix(&model, &SuffixOverrides::default()),
            "squashfs-factory.bin"
        );

        let bare = VanillaModel {
            image_suffix: None,
            ..model.clone()
        };
        assert_eq!(
            resolve_image_suffix(&bare, &SuffixOverrides::default()),
            DEFAULT_IMAGE_SUFFIX
        );

        let env = SuffixOverrides {
            cli: None,
            env: Some("initramfs-kernel.bin"),
        };
        assert_eq!(resolve_image_suffix(&bare, &env), "initramfs-kernel.bin");

        let cli = SuffixOverrides {
            cli: Some("squashfs-sysupgrade.bin"),
            env: Some("initramfs-kernel.bin"),
        };
        assert_eq!(
            resolve_image_suffix(&model, &cli),
            "squashfs-sysupgrade.bin"
        );
    }

    #[test]
    fn filename_format_matches_python() {
        let model = model();
        assert_eq!(
            image_filename(&model, "24.10.2", "squashfs-sysupgrade.bin").expect("filename"),
            "openwrt-24.10.2-ramips-mt7621-dlink_covr-x1860-a1-squashfs-sysupgrade.bin"
        );
    }

    #[test]
    fn filename_rejects_bad_targets_and_missing_profiles() {
        let bad_target = VanillaModel {
            target: "mt7621".into(),
            ..model()
        };
        assert!(matches!(
            image_filename(&bad_target, "24.10.2", DEFAULT_IMAGE_SUFFIX),
            Err(ImageError::InvalidTarget { .. })
        ));

        let no_profile = VanillaModel {
            profile: String::new(),
            ..model()
        };
        assert!(matches!(
            image_filename(&no_profile, "24.10.2", DEFAULT_IMAGE_SUFFIX),
            Err(ImageError::MissingProfile(_))
        ));
    }

    #[test]
    fn url_construction_matches_python() {
        let model = model();
        assert_eq!(
            target_dir_url("https://downloads.openwrt.org", "ramips/mt7621", "24.10.2"),
            "https://downloads.openwrt.org/releases/24.10.2/targets/ramips/mt7621"
        );
        assert_eq!(
            image_url(
                "https://downloads.openwrt.org",
                &model,
                "24.10.2",
                "squashfs-factory.bin"
            )
            .expect("url"),
            "https://downloads.openwrt.org/releases/24.10.2/targets/ramips/mt7621/\
             openwrt-24.10.2-ramips-mt7621-dlink_covr-x1860-a1-squashfs-factory.bin"
        );
    }

    #[test]
    fn sha256sums_parser_handles_openwrt_index_shapes() {
        let index = "\
# comment line
abc123 *openwrt-24.10.2-ramips-mt7621-good.bin
DEF456  openwrt-24.10.2-ramips-mt7621-spaced.bin
   \n
not-a-checksum-line\n
789abc\t*missing-file.bin\n";
        assert_eq!(
            parse_sha256sums(index, "openwrt-24.10.2-ramips-mt7621-good.bin").as_deref(),
            Some("abc123"),
            "binary-mode marker form"
        );
        assert_eq!(
            parse_sha256sums(index, "openwrt-24.10.2-ramips-mt7621-spaced.bin").as_deref(),
            Some("def456"),
            "plain double-space form, digest lowercased"
        );
        assert_eq!(
            parse_sha256sums(index, "openwrt-24.10.2-ramips-mt7621-absent.bin"),
            None,
            "absent file yields None"
        );
    }
}
