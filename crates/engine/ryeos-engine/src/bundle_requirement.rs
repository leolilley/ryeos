//! A bundle's dependency on another bundle, by name and version.
//!
//! A bundle manifest's `requires_bundles` and a publication index entry's
//! `requires` are lists of [`BundleRequirement`]: one type and one grammar, so
//! the two can never disagree on spelling.
//!
//! The grammar has two forms and nothing else parses:
//! - **exact**: a bare comparable version, `1.2.3`;
//! - **caret**: a leading `^`, `^1.2`, meaning at least that version and below
//!   the next increment of its leftmost non-zero written part (semver's caret:
//!   `^1.2` is below 2.0.0, `^0.5` below 0.6.0, `^0.0` below 0.1.0, `^0.0.3`
//!   below 0.0.4).
//!
//! A comparable version is `N`, `N.N` or `N.N.N` of decimal numbers without
//! leading zeros; a missing part reads as 0, so `1.0` equals `1.0.0`. A
//! requirement on anything else is refused where the manifest is written
//! (`requirement_version_not_comparable`), and a version that is not
//! comparable satisfies no requirement.

use serde::{Deserialize, Serialize};

/// The most requirements one bundle may declare.
pub const MAX_BUNDLE_REQUIREMENTS: usize = 32;

/// The code of a requirement whose version is neither an exact comparable
/// version nor a caret over one.
pub const REQUIREMENT_VERSION_NOT_COMPARABLE: &str = "requirement_version_not_comparable";

/// One requirement: a bundle name and a version requirement in the grammar
/// above. The version is kept as written, so signed bytes round-trip.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleRequirement {
    pub name: String,
    pub version: String,
}

impl BundleRequirement {
    /// The parsed version requirement.
    pub fn version_req(&self) -> Result<VersionReq, RequirementError> {
        VersionReq::parse(&self.version)
    }

    /// Whether `version`, as a bundle declares it, satisfies this requirement.
    /// A version that does not parse, or a requirement that does not, is never
    /// satisfied.
    pub fn is_satisfied_by(&self, version: &str) -> bool {
        self.version_req()
            .map(|req| req.matches(version))
            .unwrap_or(false)
    }
}

/// A version of the comparable form: three numbers, missing ones read as 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ComparableVersion([u64; 3]);

impl ComparableVersion {
    /// Parse `N`, `N.N` or `N.N.N`; `None` for anything else.
    pub fn parse(version: &str) -> Option<Self> {
        Self::parse_parts(version).map(|(parts, _)| Self(parts))
    }

    /// The three parts, and how many were written.
    fn parse_parts(version: &str) -> Option<([u64; 3], usize)> {
        let mut parts = [0u64; 3];
        let mut written = 0;
        for piece in version.split('.') {
            if written == 3 || !is_decimal(piece) {
                return None;
            }
            parts[written] = piece.parse().ok()?;
            written += 1;
        }
        Some((parts, written))
    }
}

/// Whether a bundle version is in its one written form: a version that parses
/// as comparable is written in all three parts (`1.0.0`, never `1.0` or `1`),
/// so two versions that compare equal are never two different strings. A
/// version that is not comparable is a label, kept as written; it satisfies no
/// requirement.
pub fn is_canonical_version(version: &str) -> bool {
    match ComparableVersion::parse_parts(version) {
        Some((_, written)) => written == 3,
        None => true,
    }
}

/// Digits only, at least one, and no leading zero unless the number is 0.
fn is_decimal(piece: &str) -> bool {
    !piece.is_empty()
        && piece.bytes().all(|byte| byte.is_ascii_digit())
        && (piece == "0" || !piece.starts_with('0'))
}

/// A parsed version requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionReq {
    Exact(ComparableVersion),
    /// At least `low`, below `high`.
    Caret {
        low: ComparableVersion,
        high: ComparableVersion,
    },
}

impl VersionReq {
    pub fn parse(requirement: &str) -> Result<Self, RequirementError> {
        let not_comparable = || RequirementError::VersionNotComparable {
            version: requirement.to_owned(),
        };
        match requirement.strip_prefix('^') {
            None => ComparableVersion::parse(requirement)
                .map(Self::Exact)
                .ok_or_else(not_comparable),
            Some(rest) => {
                let (parts, written) =
                    ComparableVersion::parse_parts(rest).ok_or_else(not_comparable)?;
                // The leftmost non-zero written part is bumped; when every
                // written part is zero, the last written one is.
                let bump = parts[..written]
                    .iter()
                    .position(|part| *part != 0)
                    .unwrap_or(written - 1);
                let mut high = [0u64; 3];
                high[..bump].copy_from_slice(&parts[..bump]);
                high[bump] = parts[bump].checked_add(1).ok_or_else(not_comparable)?;
                Ok(Self::Caret {
                    low: ComparableVersion(parts),
                    high: ComparableVersion(high),
                })
            }
        }
    }

    /// Whether `version` satisfies this requirement. A version that is not
    /// comparable satisfies nothing.
    pub fn matches(&self, version: &str) -> bool {
        let Some(version) = ComparableVersion::parse(version) else {
            return false;
        };
        match self {
            Self::Exact(exact) => version == *exact,
            Self::Caret { low, high } => version >= *low && version < *high,
        }
    }
}

/// Why a requirement list is refused where a manifest is written or read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RequirementError {
    #[error(
        "{REQUIREMENT_VERSION_NOT_COMPARABLE}: `{version}` is not an exact version (`1.2.3`) or a caret over one (`^1.2`)"
    )]
    VersionNotComparable { version: String },
    #[error("invalid required bundle name `{name}`: {detail}")]
    InvalidName { name: String, detail: String },
    #[error("bundle requirements must be sorted by name: `{after}` comes after `{before}`")]
    Unsorted { before: String, after: String },
    #[error("bundle `{name}` is required more than once")]
    Duplicate { name: String },
    #[error("{count} bundle requirements; at most {MAX_BUNDLE_REQUIREMENTS}")]
    TooMany { count: usize },
}

impl RequirementError {
    /// The typed code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::VersionNotComparable { .. } => REQUIREMENT_VERSION_NOT_COMPARABLE,
            Self::InvalidName { .. } => "requirement_name_invalid",
            Self::Unsorted { .. } => "requirements_unsorted",
            Self::Duplicate { .. } => "requirement_duplicate",
            Self::TooMany { .. } => "requirements_too_many",
        }
    }
}

/// Check a requirement list: at most [`MAX_BUNDLE_REQUIREMENTS`], sorted by
/// name, each name once and valid, each version in the grammar.
pub fn validate_requirements(requirements: &[BundleRequirement]) -> Result<(), RequirementError> {
    if requirements.len() > MAX_BUNDLE_REQUIREMENTS {
        return Err(RequirementError::TooMany {
            count: requirements.len(),
        });
    }
    for (index, requirement) in requirements.iter().enumerate() {
        crate::protocol_vocabulary::validate_bundle_name(&requirement.name).map_err(|error| {
            RequirementError::InvalidName {
                name: requirement.name.clone(),
                detail: error.to_string(),
            }
        })?;
        requirement.version_req()?;
        if let Some(before) = index.checked_sub(1).map(|i| &requirements[i]) {
            match before.name.cmp(&requirement.name) {
                std::cmp::Ordering::Less => {}
                std::cmp::Ordering::Equal => {
                    return Err(RequirementError::Duplicate {
                        name: requirement.name.clone(),
                    });
                }
                std::cmp::Ordering::Greater => {
                    return Err(RequirementError::Unsorted {
                        before: before.name.clone(),
                        after: requirement.name.clone(),
                    });
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_comparable_version_has_one_written_form() {
        assert!(is_canonical_version("1.0.0"));
        assert!(is_canonical_version("0.5.0"));
        assert!(!is_canonical_version("1.0"));
        assert!(!is_canonical_version("1"));
        assert!(is_canonical_version("2026-11-a"));
        assert!(is_canonical_version("1.0.0-beta"));
    }

    fn req(name: &str, version: &str) -> BundleRequirement {
        BundleRequirement {
            name: name.to_owned(),
            version: version.to_owned(),
        }
    }

    #[test]
    fn exact_matches_only_the_same_comparable_version() {
        let exact = VersionReq::parse("1.0").unwrap();
        assert!(exact.matches("1.0"));
        assert!(exact.matches("1.0.0"));
        assert!(exact.matches("1"));
        assert!(!exact.matches("1.0.1"));
        assert!(!exact.matches("1.1"));
    }

    #[test]
    fn caret_follows_the_leftmost_non_zero_written_part() {
        for (requirement, inside, outside) in [
            ("^1.2", ["1.2.0", "1.9.9"], ["1.1.9", "2.0.0"]),
            ("^0.5", ["0.5.0", "0.5.7"], ["0.4.9", "0.6.0"]),
            ("^0.0", ["0.0.0", "0.0.9"], ["0.1.0", "1.0.0"]),
            ("^0.0.3", ["0.0.3", "0.0.3"], ["0.0.2", "0.0.4"]),
            ("^0", ["0.0.0", "0.9.9"], ["1.0.0", "1.0.1"]),
            ("^2", ["2.0.0", "2.99.0"], ["1.9.9", "3.0.0"]),
        ] {
            let parsed = VersionReq::parse(requirement).unwrap();
            for version in inside {
                assert!(
                    parsed.matches(version),
                    "{requirement} should match {version}"
                );
            }
            for version in outside {
                assert!(
                    !parsed.matches(version),
                    "{requirement} should not match {version}"
                );
            }
        }
    }

    #[test]
    fn a_version_that_is_not_comparable_satisfies_nothing() {
        let exact = VersionReq::parse("1.0.0").unwrap();
        let caret = VersionReq::parse("^1").unwrap();
        for version in [
            "1.0.0-rc1",
            "1.0.0+build",
            "v1",
            "1.0.0.0",
            "01.0",
            "",
            "1..0",
        ] {
            assert!(!exact.matches(version), "{version}");
            assert!(!caret.matches(version), "{version}");
        }
    }

    #[test]
    fn a_requirement_that_is_not_comparable_is_refused_with_its_code() {
        for requirement in [
            "1.0.0-rc1",
            "~1.2",
            ">=1.0",
            "1.x",
            "*",
            "^",
            "^^1",
            "^1.0.0-rc1",
            "01.2",
            "1.2.3.4",
            "",
        ] {
            let error = VersionReq::parse(requirement).unwrap_err();
            assert_eq!(
                error.code(),
                REQUIREMENT_VERSION_NOT_COMPARABLE,
                "{requirement}"
            );
        }
    }

    #[test]
    fn a_list_must_be_sorted_unique_bounded_and_valid() {
        validate_requirements(&[req("a", "1"), req("b", "^0.5")]).unwrap();
        validate_requirements(&[]).unwrap();
        assert_eq!(
            validate_requirements(&[req("b", "1"), req("a", "1")])
                .unwrap_err()
                .code(),
            "requirements_unsorted"
        );
        assert_eq!(
            validate_requirements(&[req("a", "1"), req("a", "2")])
                .unwrap_err()
                .code(),
            "requirement_duplicate"
        );
        assert_eq!(
            validate_requirements(&[req("../x", "1")])
                .unwrap_err()
                .code(),
            "requirement_name_invalid"
        );
        assert_eq!(
            validate_requirements(&[req("a", "latest")])
                .unwrap_err()
                .code(),
            REQUIREMENT_VERSION_NOT_COMPARABLE
        );
        let many: Vec<_> = (0..=MAX_BUNDLE_REQUIREMENTS)
            .map(|i| req(&format!("b{i:03}"), "1"))
            .collect();
        assert_eq!(
            validate_requirements(&many).unwrap_err().code(),
            "requirements_too_many"
        );
    }

    #[test]
    fn the_requirement_round_trips_as_written() {
        let requirement = req("knowledge", "^0.5");
        let yaml = serde_yaml::to_string(&requirement).unwrap();
        assert_eq!(yaml, "name: knowledge\nversion: ^0.5\n");
        let read: BundleRequirement = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(read, requirement);
        assert!(
            serde_yaml::from_str::<BundleRequirement>("name: a\nversion: '1'\nextra: x\n").is_err()
        );
    }
}
