//! The pull's plan: from one root bundle and an index of what can be pulled,
//! the bundles to fetch, dependencies first, decided before anything is
//! fetched.
//!
//! The index is a hint the fetched manifests confirm (each fetched manifest's
//! name, version and requirements are compared with the entry the plan used);
//! the plan only decides what to ask for. Core is never pulled: a requirement
//! on a bundle this node has installed is met or refused by its installed
//! version and never resolved from the index. Every planned bundle comes from
//! the publication lane; a native-lane entry is refused, since a native bundle
//! must already be installed.

use std::collections::{BTreeMap, BTreeSet};

use ryeos_engine::bundle_requirement::{BundleRequirement, ComparableVersion};

use crate::requirements::{DEPENDENCY_UNSATISFIABLE, Installed, MISSING_DEPENDENCY};

/// The deepest chain of requirements a plan follows.
pub const MAX_PLAN_DEPTH: usize = 16;
/// The most bundles one plan fetches, the root included.
pub const MAX_PLAN_SIZE: usize = 64;

pub const DEPENDENCY_CYCLE: &str = "dependency_cycle";
pub const PUBLISHER_UNPINNED: &str = "publisher_unpinned";
pub const LANE_MIXED_PLAN: &str = "lane_mixed_plan";
pub const DEPENDENCY_PLAN_TOO_LARGE: &str = "dependency_plan_too_large";

/// The lane an index entry is served in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanLane {
    Publication,
    Native,
}

/// One pullable bundle as the index lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanEntry {
    pub lane: PlanLane,
    pub name: String,
    pub version: String,
    pub record_hash: String,
    pub publisher: String,
    pub requires: Vec<BundleRequirement>,
}

/// What a plan decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The bundles to fetch, each after everything it requires; the root last.
    pub fetch: Vec<PlanEntry>,
    /// Requirements met by bundles this node already has, with the installed
    /// version that met each.
    pub met_by_installed: Vec<(BundleRequirement, String)>,
}

/// Why no plan is made. Each names the cure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanRefusal {
    #[error(
        "{MISSING_DEPENDENCY}: `{bundle}` requires bundle `{name}` {version}, which is neither installed on this node nor listed in the index"
    )]
    MissingDependency {
        bundle: String,
        name: String,
        version: String,
    },
    #[error("{DEPENDENCY_UNSATISFIABLE}: `{bundle}` requires bundle `{name}` {version}; {found}")]
    Unsatisfiable {
        bundle: String,
        name: String,
        version: String,
        found: String,
    },
    #[error("{DEPENDENCY_CYCLE}: {}", cycle.join(" -> "))]
    Cycle { cycle: Vec<String> },
    #[error(
        "{LANE_MIXED_PLAN}: `{name}` {version} is served in the native lane; a pull fetches only publication-lane bundles, so a native bundle must already be installed"
    )]
    NativeEntry { name: String, version: String },
    #[error("{DEPENDENCY_PLAN_TOO_LARGE}: {detail}")]
    TooLarge { detail: String },
    #[error(
        "{PUBLISHER_UNPINNED}: the plan needs bundles signed by publishers this node has not pinned: {}; pin each with `ryeos trust pin` and pull again",
        fingerprints.join(", ")
    )]
    PublishersUnpinned { fingerprints: Vec<String> },
}

impl PlanRefusal {
    /// The typed code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingDependency { .. } => MISSING_DEPENDENCY,
            Self::Unsatisfiable { .. } => DEPENDENCY_UNSATISFIABLE,
            Self::Cycle { .. } => DEPENDENCY_CYCLE,
            Self::NativeEntry { .. } => LANE_MIXED_PLAN,
            Self::TooLarge { .. } => DEPENDENCY_PLAN_TOO_LARGE,
            Self::PublishersUnpinned { .. } => PUBLISHER_UNPINNED,
        }
    }
}

/// Plan the pull of `root`: walk its requirements depth-first, meet each from
/// the installed bundles when one of that name is installed, else from the
/// highest satisfying entry in `index`, one version per name, and order the
/// fetches dependencies first. Every planned bundle's publisher must be one
/// `is_pinned` admits; all unpinned ones are named at once.
pub fn plan_pull(
    root: &PlanEntry,
    index: &[PlanEntry],
    installed: &BTreeMap<String, Installed>,
    is_pinned: &dyn Fn(&str) -> bool,
) -> Result<Plan, PlanRefusal> {
    if root.lane != PlanLane::Publication {
        return Err(PlanRefusal::NativeEntry {
            name: root.name.clone(),
            version: root.version.clone(),
        });
    }
    let mut walk = Walk {
        index,
        installed,
        chosen: BTreeMap::new(),
        finished: BTreeSet::new(),
        path: Vec::new(),
        plan: Plan {
            fetch: Vec::new(),
            met_by_installed: Vec::new(),
        },
    };
    walk.chosen.insert(root.name.clone(), (root.clone(), None));
    walk.visit(root)?;

    let unpinned: Vec<String> = walk
        .plan
        .fetch
        .iter()
        .map(|entry| entry.publisher.clone())
        .filter(|publisher| !is_pinned(publisher))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !unpinned.is_empty() {
        return Err(PlanRefusal::PublishersUnpinned {
            fingerprints: unpinned,
        });
    }
    Ok(walk.plan)
}

/// The bundle whose requirement chose a version, and that requirement.
#[derive(Debug, Clone)]
struct Chooser {
    bundle: String,
    version: String,
}

struct Walk<'a> {
    index: &'a [PlanEntry],
    installed: &'a BTreeMap<String, Installed>,
    /// The one entry chosen for each planned name, with the requirement that
    /// chose it (`None` for the root). The plan is greedy: the first
    /// requirement on a name fixes its version, and a later one must accept it.
    chosen: BTreeMap<String, (PlanEntry, Option<Chooser>)>,
    /// Names whose requirements are fully planned.
    finished: BTreeSet<String>,
    /// The chain of names being planned, for cycles and depth.
    path: Vec<String>,
    plan: Plan,
}

impl Walk<'_> {
    fn visit(&mut self, entry: &PlanEntry) -> Result<(), PlanRefusal> {
        if self.path.len() >= MAX_PLAN_DEPTH {
            return Err(PlanRefusal::TooLarge {
                detail: format!(
                    "requirements nest deeper than {MAX_PLAN_DEPTH} at `{}`",
                    entry.name
                ),
            });
        }
        self.path.push(entry.name.clone());
        for requirement in &entry.requires {
            if let Some(held) = self.installed.get(&requirement.name) {
                self.meet_from_installed(entry, requirement, held)?;
                continue;
            }
            let next = self.resolve(entry, requirement)?;
            if self.finished.contains(&next.name) {
                continue;
            }
            if let Some(start) = self.path.iter().position(|name| *name == next.name) {
                let mut cycle = self.path[start..].to_vec();
                cycle.push(next.name.clone());
                return Err(PlanRefusal::Cycle { cycle });
            }
            self.visit(&next)?;
        }
        self.path.pop();
        self.finished.insert(entry.name.clone());
        if self.plan.fetch.len() >= MAX_PLAN_SIZE {
            return Err(PlanRefusal::TooLarge {
                detail: format!("more than {MAX_PLAN_SIZE} bundles to fetch"),
            });
        }
        self.plan.fetch.push(entry.clone());
        Ok(())
    }

    fn meet_from_installed(
        &mut self,
        entry: &PlanEntry,
        requirement: &BundleRequirement,
        held: &Installed,
    ) -> Result<(), PlanRefusal> {
        let unsatisfiable = |found: String| PlanRefusal::Unsatisfiable {
            bundle: entry.name.clone(),
            name: requirement.name.clone(),
            version: requirement.version.clone(),
            found,
        };
        match held {
            Installed::NotAdmitted { reason } => Err(unsatisfiable(format!(
                "`{}` is installed but not admitted on this node: {reason}",
                requirement.name
            ))),
            Installed::Admitted { version } if requirement.is_satisfied_by(version) => {
                self.plan
                    .met_by_installed
                    .push((requirement.clone(), version.clone()));
                Ok(())
            }
            Installed::Admitted { version } => Err(unsatisfiable(format!(
                "this node has `{}` {version} installed, and an installed bundle is not updated by a pull",
                requirement.name
            ))),
        }
    }

    /// The entry a requirement resolves to: the one already chosen for that
    /// name if it satisfies, else the highest satisfying index entry.
    fn resolve(
        &mut self,
        entry: &PlanEntry,
        requirement: &BundleRequirement,
    ) -> Result<PlanEntry, PlanRefusal> {
        let unsatisfiable = |found: String| PlanRefusal::Unsatisfiable {
            bundle: entry.name.clone(),
            name: requirement.name.clone(),
            version: requirement.version.clone(),
            found,
        };
        if let Some((chosen, chooser)) = self.chosen.get(&requirement.name) {
            if requirement.is_satisfied_by(&chosen.version) {
                return Ok(chosen.clone());
            }
            let why = match chooser {
                Some(chooser) => format!(
                    "chosen for `{}`'s requirement {} (the plan takes the highest version for the first requirement on a name)",
                    chooser.bundle, chooser.version
                ),
                None => "the bundle being pulled".to_owned(),
            };
            return Err(unsatisfiable(format!(
                "the plan already takes `{}` {}, {why}",
                chosen.name, chosen.version
            )));
        }
        let candidates: Vec<&PlanEntry> = self
            .index
            .iter()
            .filter(|candidate| candidate.name == requirement.name)
            .collect();
        if candidates.is_empty() {
            return Err(PlanRefusal::MissingDependency {
                bundle: entry.name.clone(),
                name: requirement.name.clone(),
                version: requirement.version.clone(),
            });
        }
        let best = candidates
            .iter()
            .filter(|candidate| requirement.is_satisfied_by(&candidate.version))
            .filter_map(|candidate| {
                ComparableVersion::parse(&candidate.version).map(|version| (version, *candidate))
            })
            .max_by_key(|(version, _)| *version)
            .map(|(_, candidate)| candidate.clone());
        let Some(best) = best else {
            let mut available: Vec<&str> = candidates
                .iter()
                .map(|candidate| candidate.version.as_str())
                .collect();
            available.sort_unstable();
            return Err(unsatisfiable(format!(
                "the index lists `{}` at {}",
                requirement.name,
                available.join(", ")
            )));
        };
        if best.lane != PlanLane::Publication {
            return Err(PlanRefusal::NativeEntry {
                name: best.name,
                version: best.version,
            });
        }
        self.chosen.insert(
            best.name.clone(),
            (
                best.clone(),
                Some(Chooser {
                    bundle: entry.name.clone(),
                    version: requirement.version.clone(),
                }),
            ),
        );
        Ok(best)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, version: &str, requires: &[(&str, &str)]) -> PlanEntry {
        PlanEntry {
            lane: PlanLane::Publication,
            name: name.to_owned(),
            version: version.to_owned(),
            record_hash: format!("{name}@{version}"),
            publisher: "fp:pinned".to_owned(),
            requires: requires
                .iter()
                .map(|(name, version)| BundleRequirement {
                    name: (*name).to_owned(),
                    version: (*version).to_owned(),
                })
                .collect(),
        }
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

    fn pinned(fingerprint: &str) -> bool {
        fingerprint == "fp:pinned"
    }

    fn names(plan: &Plan) -> Vec<String> {
        plan.fetch
            .iter()
            .map(|entry| format!("{}@{}", entry.name, entry.version))
            .collect()
    }

    #[test]
    fn a_three_bundle_plan_fetches_dependencies_first() {
        let root = entry("app", "1.0.0", &[("lib", "^1"), ("knowledge", "^0.5")]);
        let index = [
            entry("lib", "1.2.0", &[("base", "^2")]),
            entry("base", "2.0.1", &[]),
        ];
        let plan = plan_pull(&root, &index, &installed(), &pinned).unwrap();
        assert_eq!(names(&plan), ["base@2.0.1", "lib@1.2.0", "app@1.0.0"]);
        assert_eq!(plan.met_by_installed.len(), 1);
        assert_eq!(plan.met_by_installed[0].1, "0.5.0");
    }

    #[test]
    fn a_name_already_installed_at_a_satisfying_version_is_not_fetched() {
        let root = entry("app", "1.0.0", &[("knowledge", "^0.5")]);
        // The index also lists knowledge, newer; the installed one meets it.
        let index = [entry("knowledge", "0.9.0", &[])];
        let plan = plan_pull(&root, &index, &installed(), &pinned).unwrap();
        assert_eq!(names(&plan), ["app@1.0.0"]);
    }

    #[test]
    fn an_installed_bundle_at_another_version_is_not_updated() {
        let root = entry("app", "1.0.0", &[("knowledge", "^0.9")]);
        let index = [entry("knowledge", "0.9.0", &[])];
        let refusal = plan_pull(&root, &index, &installed(), &pinned).unwrap_err();
        assert_eq!(refusal.code(), DEPENDENCY_UNSATISFIABLE);
        assert!(refusal.to_string().contains("0.5.0 installed"), "{refusal}");
    }

    #[test]
    fn core_is_never_resolved_from_the_index() {
        let root = entry("app", "1.0.0", &[("core", "^1")]);
        let index = [entry("core", "1.0.0", &[])];
        let refusal = plan_pull(&root, &index, &installed(), &pinned).unwrap_err();
        assert_eq!(refusal.code(), DEPENDENCY_UNSATISFIABLE);
    }

    #[test]
    fn the_highest_satisfying_version_is_taken() {
        let root = entry("app", "1.0.0", &[("lib", "^1.1")]);
        let index = [
            entry("lib", "1.0.9", &[]),
            entry("lib", "1.4.0", &[]),
            entry("lib", "1.10.0", &[]),
            entry("lib", "2.0.0", &[]),
            entry("lib", "1.99.0-rc1", &[]),
        ];
        let plan = plan_pull(&root, &index, &installed(), &pinned).unwrap();
        assert_eq!(names(&plan), ["lib@1.10.0", "app@1.0.0"]);
    }

    #[test]
    fn a_name_neither_installed_nor_indexed_is_missing() {
        let root = entry("app", "1.0.0", &[("lib", "1")]);
        let refusal = plan_pull(&root, &[], &installed(), &pinned).unwrap_err();
        assert_eq!(refusal.code(), MISSING_DEPENDENCY);
    }

    #[test]
    fn no_satisfying_index_version_names_what_the_index_has() {
        let root = entry("app", "1.0.0", &[("lib", "^3")]);
        let index = [entry("lib", "2.0.0", &[]), entry("lib", "1.0.0", &[])];
        let refusal = plan_pull(&root, &index, &installed(), &pinned).unwrap_err();
        assert_eq!(refusal.code(), DEPENDENCY_UNSATISFIABLE);
        assert!(refusal.to_string().contains("1.0.0, 2.0.0"), "{refusal}");
    }

    #[test]
    fn two_requirements_on_one_name_must_agree_on_its_version() {
        let root = entry("app", "1.0.0", &[("a", "1"), ("b", "1")]);
        let index = [
            entry("a", "1.0.0", &[("lib", "^1")]),
            entry("b", "1.0.0", &[("lib", "^2")]),
            entry("lib", "1.5.0", &[]),
            entry("lib", "2.5.0", &[]),
        ];
        let refusal = plan_pull(&root, &index, &installed(), &pinned).unwrap_err();
        assert_eq!(refusal.code(), DEPENDENCY_UNSATISFIABLE);
        let text = refusal.to_string();
        // The failing requirement, the version taken, and who chose it.
        assert!(text.contains("`b` requires bundle `lib` ^2"), "{text}");
        assert!(text.contains("already takes `lib` 1.5.0"), "{text}");
        assert!(text.contains("chosen for `a`'s requirement ^1"), "{text}");
    }

    #[test]
    fn a_shared_dependency_is_fetched_once() {
        let root = entry("app", "1.0.0", &[("a", "1"), ("b", "1")]);
        let index = [
            entry("a", "1.0.0", &[("lib", "^1")]),
            entry("b", "1.0.0", &[("lib", "^1.2")]),
            entry("lib", "1.5.0", &[]),
        ];
        let plan = plan_pull(&root, &index, &installed(), &pinned).unwrap();
        assert_eq!(
            names(&plan),
            ["lib@1.5.0", "a@1.0.0", "b@1.0.0", "app@1.0.0"]
        );
    }

    #[test]
    fn a_cycle_is_refused_naming_it() {
        let root = entry("app", "1.0.0", &[("a", "1")]);
        let index = [
            entry("a", "1.0.0", &[("b", "1")]),
            entry("b", "1.0.0", &[("a", "1")]),
        ];
        let refusal = plan_pull(&root, &index, &installed(), &pinned).unwrap_err();
        assert_eq!(refusal.code(), DEPENDENCY_CYCLE);
        assert!(refusal.to_string().contains("a -> b -> a"), "{refusal}");
    }

    #[test]
    fn a_native_lane_entry_is_never_planned() {
        let root = entry("app", "1.0.0", &[("lib", "1")]);
        let mut native = entry("lib", "1.0.0", &[]);
        native.lane = PlanLane::Native;
        let refusal = plan_pull(&root, &[native], &installed(), &pinned).unwrap_err();
        assert_eq!(refusal.code(), LANE_MIXED_PLAN);
    }

    #[test]
    fn a_requirement_on_a_bundle_not_admitted_is_unsatisfiable() {
        let mut held = installed();
        held.insert(
            "lib".into(),
            Installed::NotAdmitted {
                reason: "the boot loader leaves it out: publication_lane_policy_unavailable".into(),
            },
        );
        let root = entry("app", "1.0.0", &[("lib", "1")]);
        let index = [entry("lib", "1.0.0", &[])];
        let refusal = plan_pull(&root, &index, &held, &pinned).unwrap_err();
        assert_eq!(refusal.code(), DEPENDENCY_UNSATISFIABLE);
        assert!(refusal.to_string().contains("not admitted"), "{refusal}");
    }

    #[test]
    fn every_unpinned_publisher_is_named_at_once() {
        let root = entry("app", "1.0.0", &[("a", "1"), ("b", "1")]);
        let mut a = entry("a", "1.0.0", &[]);
        a.publisher = "fp:stranger-one".into();
        let mut b = entry("b", "1.0.0", &[]);
        b.publisher = "fp:stranger-two".into();
        let refusal = plan_pull(&root, &[a, b], &installed(), &pinned).unwrap_err();
        assert_eq!(refusal.code(), PUBLISHER_UNPINNED);
        let text = refusal.to_string();
        assert!(
            text.contains("fp:stranger-one") && text.contains("fp:stranger-two"),
            "{text}"
        );
    }

    #[test]
    fn a_chain_deeper_than_the_bound_is_refused() {
        let mut index = Vec::new();
        for depth in 0..=MAX_PLAN_DEPTH {
            index.push(entry(
                &format!("b{depth:02}"),
                "1.0.0",
                &[(format!("b{:02}", depth + 1).as_str(), "1")],
            ));
        }
        index.push(entry(&format!("b{:02}", MAX_PLAN_DEPTH + 1), "1.0.0", &[]));
        let root = entry("app", "1.0.0", &[("b00", "1")]);
        let refusal = plan_pull(&root, &index, &installed(), &pinned).unwrap_err();
        assert_eq!(refusal.code(), DEPENDENCY_PLAN_TOO_LARGE);
    }

    #[test]
    fn a_plan_wider_than_the_bound_is_refused() {
        let mut index = Vec::new();
        let mut hubs = Vec::new();
        for hub in 0..3 {
            let leaves: Vec<String> = (0..32).map(|leaf| format!("l{hub}{leaf:02}")).collect();
            for leaf in &leaves {
                index.push(entry(leaf, "1.0.0", &[]));
            }
            let requires: Vec<(&str, &str)> =
                leaves.iter().map(|leaf| (leaf.as_str(), "1")).collect();
            index.push(entry(&format!("h{hub}"), "1.0.0", &requires));
            hubs.push(format!("h{hub}"));
        }
        let requires: Vec<(&str, &str)> = hubs.iter().map(|hub| (hub.as_str(), "1")).collect();
        let root = entry("app", "1.0.0", &requires);
        let refusal = plan_pull(&root, &index, &installed(), &pinned).unwrap_err();
        assert_eq!(refusal.code(), DEPENDENCY_PLAN_TOO_LARGE);
    }
}
