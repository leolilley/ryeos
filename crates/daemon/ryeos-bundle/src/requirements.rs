//! What a pull checks on a bundle's own manifest before it fetches any other
//! blob: every bundle the manifest requires is installed at a satisfying
//! version, and every kind it requires or uses is one this node knows.
//!
//! The manifest read here is the one blob a pull fetches first, hashed against
//! the countersigned publication manifest, so its content is bound by the
//! record before its own signature is checked at apply.

use std::collections::BTreeMap;

use crate::manifest::BundleManifest;

/// A required bundle is not installed on this node.
pub const MISSING_DEPENDENCY: &str = "missing_dependency";
/// A required bundle is installed at a version the requirement does not admit.
pub const DEPENDENCY_UNSATISFIABLE: &str = "dependency_unsatisfiable";
/// A required or used kind is one this node does not know.
pub const MISSING_KIND: &str = "missing_kind";

/// Why a bundle is refused before its blobs are fetched.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnmetRequirement {
    #[error(
        "{MISSING_DEPENDENCY}: `{bundle}` requires bundle `{name}` {version}, which this node has not installed; install it first"
    )]
    MissingDependency {
        bundle: String,
        name: String,
        version: String,
    },
    #[error(
        "{DEPENDENCY_UNSATISFIABLE}: `{bundle}` requires bundle `{name}` {version}, and this node has `{name}` {installed}"
    )]
    DependencyUnsatisfiable {
        bundle: String,
        name: String,
        version: String,
        installed: String,
    },
    #[error(
        "{DEPENDENCY_UNSATISFIABLE}: `{bundle}` requires bundle `{name}` {version}, and `{name}` is installed but not admitted on this node: {reason}"
    )]
    DependencyNotAdmitted {
        bundle: String,
        name: String,
        version: String,
        reason: String,
    },
    #[error(
        "{MISSING_KIND}: `{bundle}` requires kind `{kind}`, which no bundle installed on this node provides"
    )]
    MissingKind { bundle: String, kind: String },
}

/// What this node has under one installed bundle's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Installed {
    /// Loaded at boot, with the version its verified manifest declares.
    Admitted { version: String },
    /// Registered but not running: the boot loader leaves it out, or its
    /// manifest does not verify. It satisfies no requirement.
    NotAdmitted { reason: String },
}

impl UnmetRequirement {
    /// The typed code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingDependency { .. } => MISSING_DEPENDENCY,
            Self::DependencyUnsatisfiable { .. } | Self::DependencyNotAdmitted { .. } => {
                DEPENDENCY_UNSATISFIABLE
            }
            Self::MissingKind { .. } => MISSING_KIND,
        }
    }
}

/// Refuse `manifest` when a bundle it requires is not installed and admitted
/// at a satisfying version (`installed` maps each registered bundle's name to
/// what this node has under it, core included; a bundle not admitted satisfies
/// nothing), or when a kind it requires or uses, other than one it provides
/// itself, is not one `kind_known` admits.
/// Requirements are checked in the manifest's order, then kinds.
pub fn refuse_unmet_requirements(
    manifest: &BundleManifest,
    installed: &BTreeMap<String, Installed>,
    kind_known: &dyn Fn(&str) -> bool,
) -> Result<(), UnmetRequirement> {
    for requirement in &manifest.requires_bundles {
        match installed.get(&requirement.name) {
            None => {
                return Err(UnmetRequirement::MissingDependency {
                    bundle: manifest.name.clone(),
                    name: requirement.name.clone(),
                    version: requirement.version.clone(),
                });
            }
            Some(Installed::NotAdmitted { reason }) => {
                return Err(UnmetRequirement::DependencyNotAdmitted {
                    bundle: manifest.name.clone(),
                    name: requirement.name.clone(),
                    version: requirement.version.clone(),
                    reason: reason.clone(),
                });
            }
            Some(Installed::Admitted { version }) if !requirement.is_satisfied_by(version) => {
                return Err(UnmetRequirement::DependencyUnsatisfiable {
                    bundle: manifest.name.clone(),
                    name: requirement.name.clone(),
                    version: requirement.version.clone(),
                    installed: version.clone(),
                });
            }
            Some(Installed::Admitted { .. }) => {}
        }
    }
    for kind in manifest
        .requires_kinds
        .iter()
        .chain(manifest.uses_kinds.iter())
    {
        if manifest.provides_kinds.contains(kind) || kind_known(kind) {
            continue;
        }
        return Err(UnmetRequirement::MissingKind {
            bundle: manifest.name.clone(),
            kind: kind.clone(),
        });
    }
    Ok(())
}

/// A natively installed bundle requires a bundle from a publication lane.
pub const NATIVE_REQUIRES_PUBLICATION_BUNDLE: &str = "native_requires_publication_bundle";

/// One bundle registered on this node, as the lane rule reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    pub name: String,
    /// Registered in a lane (a publication), not by a native install.
    pub laned: bool,
    /// The names its verified manifest requires. Empty when it requires
    /// nothing or its manifest does not verify.
    pub requires: Vec<String>,
}

/// A native bundle would depend on a publication-lane bundle.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{NATIVE_REQUIRES_PUBLICATION_BUNDLE}: native bundle `{native}` requires `{laned}`, which {how}; a publication-lane bundle may require a native one, never the reverse"
)]
pub struct LaneRequirementRefusal {
    pub native: String,
    pub laned: String,
    how: &'static str,
}

/// Refuse installing `name` (requiring `requires`, in a lane when `laned`)
/// when it would leave a native bundle requiring a publication-lane bundle:
/// a native install that requires a name registered in a lane, or a laned
/// install of a name a registered native bundle requires. A registration of
/// `name` itself is the one being replaced and is not read.
pub fn refuse_native_requiring_laned(
    name: &str,
    requires: &[String],
    laned: bool,
    registered: &[Registered],
) -> Result<(), LaneRequirementRefusal> {
    let others = registered.iter().filter(|other| other.name != name);
    if laned {
        if let Some(native) = others
            .filter(|other| !other.laned)
            .find(|other| other.requires.iter().any(|required| required == name))
        {
            return Err(LaneRequirementRefusal {
                native: native.name.clone(),
                laned: name.to_owned(),
                how: "this install would put in a publication lane",
            });
        }
        return Ok(());
    }
    for required in requires {
        if others
            .clone()
            .any(|other| other.laned && &other.name == required)
        {
            return Err(LaneRequirementRefusal {
                native: name.to_owned(),
                laned: required.clone(),
                how: "is registered on this node in a publication lane",
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ryeos_engine::bundle_requirement::BundleRequirement;

    use super::*;

    fn manifest(requires: &[(&str, &str)], kinds: &[&str]) -> BundleManifest {
        let mut manifest: BundleManifest = serde_yaml::from_str(
            "name: needy\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\n",
        )
        .unwrap();
        manifest.requires_bundles = requires
            .iter()
            .map(|(name, version)| BundleRequirement {
                name: (*name).to_owned(),
                version: (*version).to_owned(),
            })
            .collect();
        manifest.uses_kinds = kinds.iter().map(|kind| (*kind).to_owned()).collect();
        manifest
    }

    fn installed() -> BTreeMap<String, Installed> {
        [("core", "0.5.0"), ("knowledge", "0.5.0")]
            .into_iter()
            .map(|(name, version)| {
                (
                    name.to_owned(),
                    Installed::Admitted {
                        version: version.to_owned(),
                    },
                )
            })
            .collect()
    }

    fn known(kind: &str) -> bool {
        matches!(kind, "tool" | "knowledge")
    }

    fn registered(name: &str, laned: bool, requires: &[&str]) -> Registered {
        Registered {
            name: name.to_owned(),
            laned,
            requires: requires.iter().map(|r| (*r).to_owned()).collect(),
        }
    }

    #[test]
    fn a_native_install_requiring_a_laned_bundle_is_refused() {
        let node = [
            registered("core", false, &[]),
            registered("notes", true, &[]),
        ];
        let refusal =
            refuse_native_requiring_laned("site", &["core".into(), "notes".into()], false, &node)
                .unwrap_err();
        assert!(
            refusal
                .to_string()
                .starts_with(NATIVE_REQUIRES_PUBLICATION_BUNDLE),
            "{refusal}"
        );
        assert_eq!(
            (refusal.native.as_str(), refusal.laned.as_str()),
            ("site", "notes")
        );
    }

    #[test]
    fn a_laned_install_of_a_name_a_native_bundle_requires_is_refused() {
        let node = [
            registered("core", false, &[]),
            registered("site", false, &["notes"]),
        ];
        let refusal = refuse_native_requiring_laned("notes", &[], true, &node).unwrap_err();
        assert_eq!(
            (refusal.native.as_str(), refusal.laned.as_str()),
            ("site", "notes")
        );
    }

    #[test]
    fn a_laned_bundle_may_require_a_native_one_and_natives_may_require_natives() {
        let node = [
            registered("core", false, &[]),
            registered("site", false, &["core"]),
            registered("notes", true, &["core"]),
        ];
        refuse_native_requiring_laned("extra", &["core".into()], true, &node).unwrap();
        refuse_native_requiring_laned("tools", &["core".into(), "site".into()], false, &node)
            .unwrap();
        // A laned bundle requiring a laned one is the plan's concern, not this rule's.
        refuse_native_requiring_laned("more", &["notes".into()], true, &node).unwrap();
        // The registration being replaced is not read.
        refuse_native_requiring_laned("notes", &[], false, &[registered("notes", true, &[])])
            .unwrap();
    }

    #[test]
    fn requirements_met_by_installed_bundles_pass() {
        refuse_unmet_requirements(
            &manifest(&[("core", "^0.5"), ("knowledge", "0.5")], &["knowledge"]),
            &installed(),
            &known,
        )
        .unwrap();
    }

    #[test]
    fn a_bundle_that_is_not_installed_is_a_missing_dependency() {
        let refusal =
            refuse_unmet_requirements(&manifest(&[("graph", "^0.5")], &[]), &installed(), &known)
                .unwrap_err();
        assert_eq!(refusal.code(), MISSING_DEPENDENCY);
        assert!(refusal.to_string().contains("`graph` ^0.5"), "{refusal}");
    }

    #[test]
    fn an_installed_version_outside_the_requirement_is_unsatisfiable() {
        for (name, version) in [("core", "^1"), ("knowledge", "0.6"), ("core", "^0.6")] {
            let refusal =
                refuse_unmet_requirements(&manifest(&[(name, version)], &[]), &installed(), &known)
                    .unwrap_err();
            assert_eq!(refusal.code(), DEPENDENCY_UNSATISFIABLE, "{name} {version}");
            assert!(refusal.to_string().contains("0.5.0"), "{refusal}");
        }
    }

    #[test]
    fn an_installed_version_that_is_not_comparable_satisfies_nothing() {
        let mut odd = installed();
        odd.insert(
            "knowledge".into(),
            Installed::Admitted {
                version: "0.5.0-dev".into(),
            },
        );
        let refusal =
            refuse_unmet_requirements(&manifest(&[("knowledge", "^0.5")], &[]), &odd, &known)
                .unwrap_err();
        assert_eq!(refusal.code(), DEPENDENCY_UNSATISFIABLE);
    }

    #[test]
    fn a_kind_no_installed_bundle_provides_is_missing() {
        let refusal = refuse_unmet_requirements(&manifest(&[], &["graph"]), &installed(), &known)
            .unwrap_err();
        assert_eq!(refusal.code(), MISSING_KIND);
        assert!(refusal.to_string().contains("`graph`"), "{refusal}");
    }

    #[test]
    fn a_kind_the_bundle_provides_itself_is_not_required_of_the_node() {
        let mut provides = manifest(&[], &["graph"]);
        provides.provides_kinds = vec!["graph".into()];
        refuse_unmet_requirements(&provides, &installed(), &known).unwrap();
    }

    #[test]
    fn a_bundle_that_is_registered_but_not_admitted_satisfies_nothing() {
        for reason in [
            "the boot loader leaves it out: publication_lane_policy_unavailable",
            "its manifest does not verify: signature mismatch",
        ] {
            let mut held = installed();
            held.insert(
                "pulled".into(),
                Installed::NotAdmitted {
                    reason: reason.into(),
                },
            );
            let refusal =
                refuse_unmet_requirements(&manifest(&[("pulled", "1")], &[]), &held, &known)
                    .unwrap_err();
            assert_eq!(refusal.code(), DEPENDENCY_UNSATISFIABLE);
            assert!(refusal.to_string().contains("not admitted"), "{refusal}");
            assert!(refusal.to_string().contains(reason), "{refusal}");
            // A bundle that does not require it is not held back by it.
            refuse_unmet_requirements(&manifest(&[("knowledge", "^0.5")], &[]), &held, &known)
                .unwrap();
        }
    }
}
