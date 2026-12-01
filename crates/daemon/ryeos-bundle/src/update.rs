//! Whether an installed publication-lane bundle may be replaced by another
//! publication of the same name: the rules an update is judged by, before any
//! blob is fetched and again at apply under the registry lock.
//!
//! The installed bundle's lane marker is the floor. The target must come from
//! the same publisher key and be served by the same pinned node; it must come
//! from an index no older than the one the installed bundle came through; one
//! version is never two different records; and the target's version orders
//! above the installed one unless the operator asked for a rollback on the
//! command line. A rollback lifts only that version order. An update that
//! would leave another installed bundle's `requires_bundles` unmet is refused,
//! naming the dependent: a plan never updates a dependency by itself.

use ryeos_engine::bundle_requirement::{BundleRequirement, ComparableVersion};

/// The publisher key differs from the one the installed bundle was pulled under.
pub const PUBLICATION_PUBLISHER_CHANGED: &str = "publication_publisher_changed";
/// The serving node key differs from the one the installed bundle was pulled from.
pub const PUBLICATION_NODE_CHANGED: &str = "publication_node_changed";
/// The target came through an index older than the installed bundle's.
pub const UPDATE_INDEX_ROLLBACK_REFUSED: &str = "update_index_rollback_refused";
/// The target is the installed version under another record.
pub const UPDATE_EQUIVOCATION_REFUSED: &str = "update_equivocation_refused";
/// The target's version does not order above the installed one.
pub const UPDATE_ROLLBACK_REFUSED: &str = "update_rollback_refused";
/// A version on either side is not comparable, so the two cannot be ordered.
pub const UPDATE_VERSION_NOT_COMPARABLE: &str = "update_version_not_comparable";
/// Another installed bundle requires a version the target does not satisfy.
pub const UPDATE_STRANDS_DEPENDENT: &str = "update_strands_dependent";

/// One side of an update: what a lane marker records for the installed bundle,
/// or what the resolved index entry and its manifests say for the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneCoordinate {
    pub publisher_fingerprint: String,
    pub node_fingerprint: String,
    /// The index sequence the bundle came through; absent for a pull by link.
    pub index_sequence: Option<u64>,
    pub version: String,
    pub record_hash: String,
}

/// What the update does when every rule passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateVerdict {
    /// Stage the target and replace the installed bundle at apply.
    Replace,
    /// The target is exactly what is installed; nothing is staged.
    AlreadyCurrent,
}

/// Why an update is refused. Every refusal names what it compared.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpdateRefusal {
    #[error(
        "{PUBLICATION_PUBLISHER_CHANGED}: `{bundle}` was pulled under publisher fp:{installed}, and this publication is signed by fp:{target}; remove the bundle and pull the publication again"
    )]
    PublisherChanged {
        bundle: String,
        installed: String,
        target: String,
    },
    #[error(
        "{PUBLICATION_NODE_CHANGED}: `{bundle}` was pulled from node fp:{installed}, and this publication is served by fp:{target}; remove the bundle and pull the publication again"
    )]
    NodeChanged {
        bundle: String,
        installed: String,
        target: String,
    },
    #[error(
        "{UPDATE_INDEX_ROLLBACK_REFUSED}: `{bundle}` came through index sequence {installed}, and this publication comes through sequence {target}, which is older"
    )]
    IndexRollback {
        bundle: String,
        installed: u64,
        target: String,
    },
    #[error(
        "{UPDATE_EQUIVOCATION_REFUSED}: `{bundle}` {version} is installed from record {installed}, and this publication offers the same version as record {target}"
    )]
    Equivocation {
        bundle: String,
        version: String,
        installed: String,
        target: String,
    },
    #[error(
        "{UPDATE_ROLLBACK_REFUSED}: `{bundle}` {installed} is installed, and {target} does not order above it; to install it anyway, run the update again with --allow-rollback"
    )]
    Rollback {
        bundle: String,
        installed: String,
        target: String,
    },
    #[error(
        "{UPDATE_VERSION_NOT_COMPARABLE}: `{bundle}` {installed} is installed and the target is {target}; an update orders versions, and `{version}` is not a comparable version"
    )]
    NotComparable {
        bundle: String,
        installed: String,
        target: String,
        version: String,
    },
    #[error(
        "{UPDATE_STRANDS_DEPENDENT}: `{dependent}` requires `{bundle}` {requires}, which {target} does not satisfy; update `{dependent}` with it or remove it first"
    )]
    StrandsDependent {
        bundle: String,
        target: String,
        dependent: String,
        requires: String,
    },
}

impl UpdateRefusal {
    /// The typed code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::PublisherChanged { .. } => PUBLICATION_PUBLISHER_CHANGED,
            Self::NodeChanged { .. } => PUBLICATION_NODE_CHANGED,
            Self::IndexRollback { .. } => UPDATE_INDEX_ROLLBACK_REFUSED,
            Self::Equivocation { .. } => UPDATE_EQUIVOCATION_REFUSED,
            Self::Rollback { .. } => UPDATE_ROLLBACK_REFUSED,
            Self::NotComparable { .. } => UPDATE_VERSION_NOT_COMPARABLE,
            Self::StrandsDependent { .. } => UPDATE_STRANDS_DEPENDENT,
        }
    }
}

/// Judge replacing `installed` with `target` for bundle `bundle`. The checks run
/// in this order: publisher, node, index sequence floor, equivocation, then the
/// version order, which `allow_rollback` alone may lift.
pub fn judge_update(
    bundle: &str,
    installed: &LaneCoordinate,
    target: &LaneCoordinate,
    allow_rollback: bool,
) -> Result<UpdateVerdict, UpdateRefusal> {
    if target.publisher_fingerprint != installed.publisher_fingerprint {
        return Err(UpdateRefusal::PublisherChanged {
            bundle: bundle.to_owned(),
            installed: installed.publisher_fingerprint.clone(),
            target: target.publisher_fingerprint.clone(),
        });
    }
    if target.node_fingerprint != installed.node_fingerprint {
        return Err(UpdateRefusal::NodeChanged {
            bundle: bundle.to_owned(),
            installed: installed.node_fingerprint.clone(),
            target: target.node_fingerprint.clone(),
        });
    }
    if let Some(floor) = installed.index_sequence
        && target
            .index_sequence
            .is_none_or(|sequence| sequence < floor)
    {
        return Err(UpdateRefusal::IndexRollback {
            bundle: bundle.to_owned(),
            installed: floor,
            target: target
                .index_sequence
                .map_or_else(|| "none (a pull by link)".to_owned(), |s| s.to_string()),
        });
    }
    let comparable = |version: &str| {
        ComparableVersion::parse(version).ok_or_else(|| UpdateRefusal::NotComparable {
            bundle: bundle.to_owned(),
            installed: installed.version.clone(),
            target: target.version.clone(),
            version: version.to_owned(),
        })
    };
    let (from, to) = (
        comparable(&installed.version)?,
        comparable(&target.version)?,
    );
    if from == to {
        return if target.record_hash == installed.record_hash {
            Ok(UpdateVerdict::AlreadyCurrent)
        } else {
            Err(UpdateRefusal::Equivocation {
                bundle: bundle.to_owned(),
                version: installed.version.clone(),
                installed: installed.record_hash.clone(),
                target: target.record_hash.clone(),
            })
        };
    }
    if to < from && !allow_rollback {
        return Err(UpdateRefusal::Rollback {
            bundle: bundle.to_owned(),
            installed: installed.version.clone(),
            target: target.version.clone(),
        });
    }
    Ok(UpdateVerdict::Replace)
}

/// Refuse replacing `bundle` with `target_version` when another installed
/// bundle requires `bundle` at a version the target does not satisfy.
/// `dependents` lists each other installed bundle's name with its verified
/// manifest's `requires_bundles`; the bundle being replaced is skipped.
pub fn refuse_stranding_dependents<'a>(
    bundle: &str,
    target_version: &str,
    dependents: impl IntoIterator<Item = (&'a str, &'a [BundleRequirement])>,
) -> Result<(), UpdateRefusal> {
    for (dependent, requires) in dependents {
        if dependent == bundle {
            continue;
        }
        if let Some(requirement) = requires
            .iter()
            .find(|requirement| requirement.name == bundle)
            && !requirement.is_satisfied_by(target_version)
        {
            return Err(UpdateRefusal::StrandsDependent {
                bundle: bundle.to_owned(),
                target: target_version.to_owned(),
                dependent: dependent.to_owned(),
                requires: requirement.version.clone(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(version: &str, sequence: Option<u64>, record: char) -> LaneCoordinate {
        LaneCoordinate {
            publisher_fingerprint: "a".repeat(64),
            node_fingerprint: "b".repeat(64),
            index_sequence: sequence,
            version: version.to_owned(),
            record_hash: record.to_string().repeat(64),
        }
    }

    #[test]
    fn a_newer_version_from_the_same_publisher_and_node_replaces() {
        assert_eq!(
            judge_update(
                "notes",
                &at("1.0.0", Some(3), 'c'),
                &at("1.1.0", Some(4), 'd'),
                false
            ),
            Ok(UpdateVerdict::Replace)
        );
        // The same index sequence is not older.
        assert_eq!(
            judge_update(
                "notes",
                &at("1.0.0", Some(3), 'c'),
                &at("1.1.0", Some(3), 'd'),
                false
            ),
            Ok(UpdateVerdict::Replace)
        );
        // A bundle pulled by link has no floor.
        assert_eq!(
            judge_update(
                "notes",
                &at("1.0.0", None, 'c'),
                &at("1.1.0", Some(1), 'd'),
                false
            ),
            Ok(UpdateVerdict::Replace)
        );
    }

    #[test]
    fn the_same_record_is_already_current_and_the_same_version_under_another_is_equivocation() {
        assert_eq!(
            judge_update(
                "notes",
                &at("1.0.0", Some(3), 'c'),
                &at("1.0.0", Some(4), 'c'),
                false
            ),
            Ok(UpdateVerdict::AlreadyCurrent)
        );
        for allow_rollback in [false, true] {
            let refusal = judge_update(
                "notes",
                &at("1.0.0", Some(3), 'c'),
                &at("1.0.0", Some(4), 'd'),
                allow_rollback,
            )
            .unwrap_err();
            assert_eq!(refusal.code(), UPDATE_EQUIVOCATION_REFUSED);
            assert!(refusal.to_string().contains(&"d".repeat(64)), "{refusal}");
        }
    }

    #[test]
    fn a_lower_version_is_refused_unless_the_operator_allowed_a_rollback() {
        let refusal = judge_update(
            "notes",
            &at("1.1.0", Some(4), 'd'),
            &at("1.0.0", Some(5), 'c'),
            false,
        )
        .unwrap_err();
        assert_eq!(refusal.code(), UPDATE_ROLLBACK_REFUSED);
        let shown = refusal.to_string();
        assert!(
            shown.contains("1.1.0")
                && shown.contains("1.0.0")
                && shown.contains("--allow-rollback"),
            "{shown}"
        );
        assert_eq!(
            judge_update(
                "notes",
                &at("1.1.0", Some(4), 'd'),
                &at("1.0.0", Some(5), 'c'),
                true
            ),
            Ok(UpdateVerdict::Replace)
        );
    }

    #[test]
    fn allow_rollback_never_lifts_the_publisher_node_or_index_floor() {
        let installed = at("1.1.0", Some(4), 'd');
        let mut other_publisher = at("1.0.0", Some(5), 'c');
        other_publisher.publisher_fingerprint = "e".repeat(64);
        let mut other_node = at("1.0.0", Some(5), 'c');
        other_node.node_fingerprint = "f".repeat(64);
        for (target, code) in [
            (other_publisher, PUBLICATION_PUBLISHER_CHANGED),
            (other_node, PUBLICATION_NODE_CHANGED),
            (at("1.0.0", Some(3), 'c'), UPDATE_INDEX_ROLLBACK_REFUSED),
            (at("1.2.0", None, 'c'), UPDATE_INDEX_ROLLBACK_REFUSED),
        ] {
            for allow_rollback in [false, true] {
                let refusal =
                    judge_update("notes", &installed, &target, allow_rollback).unwrap_err();
                assert_eq!(refusal.code(), code, "{refusal}");
            }
        }
    }

    #[test]
    fn a_version_that_is_not_comparable_cannot_be_updated_from_or_to() {
        for (from, to) in [("2026-a", "1.0.0"), ("1.0.0", "2026-b")] {
            let refusal = judge_update(
                "notes",
                &at(from, Some(1), 'c'),
                &at(to, Some(2), 'd'),
                true,
            )
            .unwrap_err();
            assert_eq!(refusal.code(), UPDATE_VERSION_NOT_COMPARABLE);
        }
    }

    #[test]
    fn an_update_that_leaves_a_dependent_unmet_is_refused_naming_it() {
        let requires = |version: &str| {
            vec![BundleRequirement {
                name: "notes".into(),
                version: version.into(),
            }]
        };
        let (caret, exact, unrelated) = (requires("^1.0"), requires("1.0.0"), Vec::new());
        refuse_stranding_dependents(
            "notes",
            "1.4.0",
            [("site", caret.as_slice()), ("other", unrelated.as_slice())],
        )
        .unwrap();
        let refusal = refuse_stranding_dependents(
            "notes",
            "2.0.0",
            [("other", unrelated.as_slice()), ("site", caret.as_slice())],
        )
        .unwrap_err();
        assert_eq!(refusal.code(), UPDATE_STRANDS_DEPENDENT);
        assert!(
            refusal.to_string().contains("`site` requires `notes` ^1.0"),
            "{refusal}"
        );
        assert_eq!(
            refuse_stranding_dependents("notes", "1.0.1", [("pinned", exact.as_slice())])
                .unwrap_err()
                .code(),
            UPDATE_STRANDS_DEPENDENT
        );
        // The bundle's own requirements are not a dependent's.
        refuse_stranding_dependents("notes", "2.0.0", [("notes", caret.as_slice())]).unwrap();
    }
}
