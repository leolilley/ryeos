//! Which project-product bindings can no longer be used.
//!
//! Read-only: nothing here grants, renews or releases a binding. A release is
//! suggested only when no path on this node can still use the binding; a fact
//! that cannot be established withholds the suggestion.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::Context as _;
use ryeos_engine::project_content::AuthoritativeProjectContent;
use ryeos_state::objects::{
    ExternalContentBinding, ExternalContentBindingState, ExternalContentConsumerAuthority,
};
use ryeos_state::project_identity::{LogicalProject, ProjectHeadKey, ProjectIdentity};
use serde::{Deserialize, Serialize};

use super::{BINDING_HEAD_NAMESPACE, require_current_binding_authorizer};
use crate::handler_context::HandlerContext;
use crate::state::AppState;

/// One active project-product binding and what is known about it without
/// reading its project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectBinding {
    pub binding_subject_id: String,
    pub manifest_hash: String,
    pub project: ProjectIdentity,
    pub other_node: bool,
    pub authorizer_current: bool,
}

/// Where this node holds a project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectStanding {
    pub live_registered: bool,
    pub published_head: Option<String>,
}

/// What a project's published head declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadDeclarations {
    /// Every item that may declare external content was read.
    Complete(BTreeSet<String>),
    /// Something could not be read, so absence proves nothing.
    Unreadable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrandedClass {
    OtherNode,
    AuthorizerNotCurrent,
    UndeclaredAtHead,
    NotJudgedLiveProject,
    NotJudgedNoHead,
    NotJudgedUnreadableItem,
}

impl StrandedClass {
    /// Whether no path on this node can still use the binding.
    pub fn offers_release(self) -> bool {
        match self {
            Self::OtherNode | Self::AuthorizerNotCurrent | Self::UndeclaredAtHead => true,
            Self::NotJudgedLiveProject | Self::NotJudgedNoHead | Self::NotJudgedUnreadableItem => {
                false
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrandedBinding {
    pub binding_subject_id: String,
    pub project_identity: String,
    pub manifest_hash: String,
    pub class: StrandedClass,
    pub detail: Option<String>,
    /// The command that releases it, only when [`StrandedClass::offers_release`].
    pub release: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrandedReport {
    /// Active project-product bindings examined.
    pub examined: usize,
    pub bindings: Vec<StrandedBinding>,
}

/// The class of one binding, or `None` when its project still declares it.
/// The first matching class decides.
pub fn classify(
    binding: &ProjectBinding,
    standing: &ProjectStanding,
    declarations: Option<&HeadDeclarations>,
) -> Option<StrandedBinding> {
    let (class, detail) = if binding.other_node {
        (StrandedClass::OtherNode, None)
    } else if !binding.authorizer_current {
        (StrandedClass::AuthorizerNotCurrent, None)
    } else if standing.live_registered {
        (
            StrandedClass::NotJudgedLiveProject,
            Some("a live project is not read; nothing here says this binding is unused".into()),
        )
    } else if standing.published_head.is_none() {
        (StrandedClass::NotJudgedNoHead, None)
    } else {
        match declarations {
            Some(HeadDeclarations::Complete(declared)) => {
                if declared.contains(&binding.manifest_hash) {
                    return None;
                }
                (StrandedClass::UndeclaredAtHead, None)
            }
            Some(HeadDeclarations::Unreadable(why)) => {
                (StrandedClass::NotJudgedUnreadableItem, Some(why.clone()))
            }
            None => (
                StrandedClass::NotJudgedUnreadableItem,
                Some("the published head was not read".into()),
            ),
        }
    };
    Some(StrandedBinding {
        release: class.offers_release().then(|| {
            format!(
                "ryeos external-content release {}",
                binding.binding_subject_id
            )
        }),
        binding_subject_id: binding.binding_subject_id.clone(),
        project_identity: binding.project.to_string(),
        manifest_hash: binding.manifest_hash.clone(),
        class,
        detail,
    })
}

/// Every active project-product binding head. Operator only.
pub fn active_project_bindings(
    state: &AppState,
    context: &HandlerContext,
) -> anyhow::Result<Vec<ProjectBinding>> {
    crate::operator_authority::require_local_configured_operator(state, context)?;
    let node = state.identity.fingerprint();
    let authority = state.state_store.pinned_state_authority()?;
    let _guard = authority.acquire_shared_guard()?;
    let cas = authority.cas_store()?;
    let heads = state
        .state_store
        .with_state_db(|db| db.list_generic_head_refs(BINDING_HEAD_NAMESPACE))?;
    let mut bindings = Vec::new();
    for head in heads {
        let value = cas.get_object(&head.target_hash)?.ok_or_else(|| {
            anyhow::anyhow!(
                "external-content binding head {} target is absent",
                head.name
            )
        })?;
        let binding = ExternalContentBinding::from_value(&value)
            .with_context(|| format!("external-content binding head {}", head.name))?;
        let ExternalContentConsumerAuthority::ProjectProduct { project } = &binding.consumer else {
            continue;
        };
        if binding.state != ExternalContentBindingState::Active {
            continue;
        }
        let other_node = binding.target_node_fingerprint != node;
        if binding.binding_subject_id != head.name || (!other_node && head.signer != node) {
            anyhow::bail!(
                "external-content binding head {} contradicts its retained binding",
                head.name
            );
        }
        bindings.push(ProjectBinding {
            binding_subject_id: binding.binding_subject_id.clone(),
            manifest_hash: binding.manifest_hash.clone(),
            project: project.clone(),
            other_node,
            authorizer_current: require_current_binding_authorizer(state, &binding).is_ok(),
        });
    }
    bindings.sort_by(|left, right| left.binding_subject_id.cmp(&right.binding_subject_id));
    Ok(bindings)
}

/// The standing of each named project. A registry or head that cannot be read
/// is an error, never an absent registration.
pub fn project_standings(
    state: &AppState,
    projects: impl IntoIterator<Item = ProjectIdentity>,
) -> anyhow::Result<BTreeMap<String, ProjectStanding>> {
    let registrations = crate::project_registry::load_registrations(
        &state.config.app_root,
        state.identity.verifying_key(),
    )?;
    let mut standings = BTreeMap::new();
    for project in projects {
        let key = ProjectHeadKey::for_project(&project);
        let published_head = state
            .state_store
            .with_state_db(|db| db.read_project_head(&key))?;
        standings.insert(
            project.to_string(),
            ProjectStanding {
                live_registered: registrations
                    .iter()
                    .any(|loaded| loaded.registration.identity == project),
                published_head,
            },
        );
    }
    Ok(standings)
}

/// Read what a materialized project generation declares, over every kind whose
/// schema carries an external-content contract. Installed bundle items are
/// read too: one whose definition depends on a project uses that project's
/// binding.
pub fn head_declarations(
    engine: &ryeos_engine::engine::Engine,
    project_root: &Path,
    content: &dyn AuthoritativeProjectContent,
    project: &ProjectIdentity,
    snapshot_hash: &str,
) -> HeadDeclarations {
    match declared_manifests(engine, project_root, content, project, snapshot_hash) {
        Ok(declared) => HeadDeclarations::Complete(declared),
        Err(error) => HeadDeclarations::Unreadable(format!("{error:#}")),
    }
}

fn declared_manifests(
    engine: &ryeos_engine::engine::Engine,
    project_root: &Path,
    content: &dyn AuthoritativeProjectContent,
    project: &ProjectIdentity,
    snapshot_hash: &str,
) -> anyhow::Result<BTreeSet<String>> {
    let logical_project = LogicalProject::Stated(project.clone());
    let roots = engine.resolution_roots(Some(project_root.to_path_buf()), logical_project.clone());
    let mut declared = BTreeSet::new();
    let mut kinds: Vec<&str> = engine.kinds.kinds().collect();
    kinds.sort_unstable();
    for kind in kinds {
        let Some(schema) = engine.kinds.get(kind) else {
            continue;
        };
        let Some(contract) = schema.external_content_contract() else {
            continue;
        };
        let refs = ryeos_engine::item_resolution::enumerate_kind_refs_under_project_authority(
            &roots,
            schema,
            kind,
            project_root,
            content,
        )
        .with_context(|| format!("list {kind} items"))?;
        for item_ref in refs {
            let name = item_ref.to_string();
            let resolution = engine
                .effective_resolution_output(ryeos_engine::engine::EffectiveItemRequest {
                    item_ref,
                    expected_kind: None,
                    project_root: Some(project_root.to_path_buf()),
                    logical_project: logical_project.clone(),
                    subject_resolution_authority:
                        ryeos_engine::contracts::SubjectResolutionAuthority::PinnedGeneration {
                            snapshot_hash: snapshot_hash.to_owned(),
                        },
                })
                .with_context(|| format!("resolve {name}"))?;
            let declarations =
                ryeos_engine::external_content::external_content_declarations_for_binding(
                    &resolution,
                    Some(contract),
                    ryeos_engine::external_content::declaring_authority(&resolution)?,
                )
                .with_context(|| format!("read the declarations of {name}"))?;
            declared.extend(
                declarations
                    .into_iter()
                    .flatten()
                    .filter_map(|declaration| declaration.digest),
            );
        }
    }
    Ok(declared)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn binding() -> ProjectBinding {
        ProjectBinding {
            binding_subject_id: "b".repeat(64),
            manifest_hash: MANIFEST.to_owned(),
            project: format!("pid:v1:fp:{}/app", "c".repeat(64))
                .parse()
                .expect("project identity"),
            other_node: false,
            authorizer_current: true,
        }
    }

    fn standing(live_registered: bool, head: bool) -> ProjectStanding {
        ProjectStanding {
            live_registered,
            published_head: head.then(|| "d".repeat(64)),
        }
    }

    fn complete(declares: bool) -> HeadDeclarations {
        HeadDeclarations::Complete(declares.then(|| MANIFEST.to_owned()).into_iter().collect())
    }

    fn class_of(
        binding: &ProjectBinding,
        standing: &ProjectStanding,
        declarations: Option<&HeadDeclarations>,
    ) -> (Option<StrandedClass>, bool) {
        let found = classify(binding, standing, declarations);
        (
            found.as_ref().map(|found| found.class),
            found.is_some_and(|found| found.release.is_some()),
        )
    }

    #[test]
    fn a_binding_for_another_node_or_a_lapsed_grant_is_releasable() {
        let mut other = binding();
        other.other_node = true;
        other.authorizer_current = false;
        assert_eq!(
            class_of(&other, &standing(true, true), None),
            (Some(StrandedClass::OtherNode), true)
        );
        let mut lapsed = binding();
        lapsed.authorizer_current = false;
        assert_eq!(
            class_of(&lapsed, &standing(true, true), None),
            (Some(StrandedClass::AuthorizerNotCurrent), true)
        );
    }

    #[test]
    fn a_live_registered_project_is_never_offered_a_release() {
        for (head, declarations) in [(false, None), (true, Some(complete(false)))] {
            assert_eq!(
                class_of(&binding(), &standing(true, head), declarations.as_ref()),
                (Some(StrandedClass::NotJudgedLiveProject), false)
            );
        }
    }

    #[test]
    fn a_project_with_no_head_is_not_judged() {
        assert_eq!(
            class_of(&binding(), &standing(false, false), None),
            (Some(StrandedClass::NotJudgedNoHead), false)
        );
    }

    #[test]
    fn only_a_complete_read_of_the_head_offers_a_release() {
        let unregistered = standing(false, true);
        assert_eq!(
            class_of(&binding(), &unregistered, Some(&complete(true))),
            (None, false)
        );
        assert_eq!(
            class_of(&binding(), &unregistered, Some(&complete(false))),
            (Some(StrandedClass::UndeclaredAtHead), true)
        );
        let unreadable = HeadDeclarations::Unreadable("resolve tool:x".to_owned());
        for declarations in [Some(&unreadable), None] {
            assert_eq!(
                class_of(&binding(), &unregistered, declarations),
                (Some(StrandedClass::NotJudgedUnreadableItem), false)
            );
        }
        let released = classify(&binding(), &unregistered, Some(&complete(false)))
            .and_then(|found| found.release)
            .expect("release command");
        assert_eq!(
            released,
            format!("ryeos external-content release {}", "b".repeat(64))
        );
    }
}
