//! The all-or-nothing check of a thread's bounded execution tree.
//!
//! Authorizing the selected thread does not authorize the ancestors,
//! siblings and descendants `execution_tree` returns with it. Every member is
//! judged by the caller's thread reader against its signed subject, every
//! edge against its signed proof, before any part of the tree is shown. One
//! member the reader may not read makes the whole tree absent: a tree is
//! never answered with a member dropped.

use std::collections::{BTreeMap, BTreeSet};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::seat_authority::ThreadReader;
use crate::state::AppState;
use crate::state_store::{AuthoritativeThreadSubject, ExecutionTreeEdgeCandidate};
use crate::thread_lifecycle::ExecutionTreeResult;

/// A selected-thread check does not authorize the ancestor/sibling/descendant
/// closure returned by `execution_tree`. Validate every bounded structural
/// member against its signed subject before any decorated tree or evidence is
/// returned. The state reader accepts at most two exact IDs per invocation.
///
/// The answer is every member's signed subject, by thread id. Any member that
/// is missing, unreadable by `reader`, or does not match its subject makes the
/// whole tree `NotFound`.
pub fn authorize_execution_tree_subjects(
    ctx: &HandlerContext,
    state: &AppState,
    reader: &ThreadReader,
    tree: &mut ExecutionTreeResult,
    selected_thread_id: &str,
    max_depth: usize,
    max_nodes: usize,
) -> Result<BTreeMap<String, AuthoritativeThreadSubject>, HandlerError> {
    let mut ids = BTreeSet::new();
    let mut roots = BTreeMap::new();
    for row in &tree.threads {
        let id = row.thread.item.thread_id.clone();
        if let Some(previous) = roots.insert(id.clone(), row.thread.item.chain_root_id.clone())
            && previous != row.thread.item.chain_root_id
        {
            return Err(HandlerError::NotFound);
        }
        ids.insert(id);
    }
    if !ids.contains(selected_thread_id)
        || tree
            .root_thread_id
            .as_deref()
            .is_none_or(|root| !ids.contains(root))
        || tree.threads.iter().any(|row| {
            row.tree
                .parent_thread_id
                .as_ref()
                .is_some_and(|parent| !ids.contains(parent))
        })
    {
        return Err(HandlerError::NotFound);
    }
    let ids_vec = ids.iter().map(String::as_str).collect::<Vec<_>>();
    let mut authorized = BTreeMap::new();
    for pair in ids_vec.chunks(2) {
        let subjects =
            crate::seat_authority::authorize_exact_thread_subjects(ctx, state, reader, pair)?;
        for subject in subjects {
            if roots.get(&subject.thread_id) != Some(&subject.chain_root_id) {
                return Err(HandlerError::NotFound);
            }
            for row in tree
                .threads
                .iter()
                .filter(|row| row.thread.item.thread_id == subject.thread_id)
            {
                if !projected_thread_matches_signed_subject(
                    &row.thread.item.kind,
                    &row.thread.item.item_ref,
                    &row.thread.item.launch_mode,
                    &row.thread.item.created_at,
                    &row.thread.item.updated_at,
                    &row.thread.item.status,
                    &row.thread.item.admitted_launch_capsule_hash,
                    &subject,
                ) {
                    return Err(HandlerError::NotFound);
                }
            }
            authorized.insert(subject.thread_id.clone(), subject);
        }
    }
    let mut unique_edges = BTreeSet::new();
    for row in &tree.threads {
        let Some(parent_id) = row.tree.parent_thread_id.as_ref() else {
            continue;
        };
        let Some(parent_root) = roots.get(parent_id) else {
            return Err(HandlerError::NotFound);
        };
        unique_edges.insert((
            parent_id.clone(),
            parent_root.clone(),
            row.thread.item.thread_id.clone(),
            row.thread.item.chain_root_id.clone(),
            row.tree.relation.clone(),
        ));
    }
    let edges = unique_edges
        .into_iter()
        .map(
            |(
                parent_thread_id,
                parent_chain_root_id,
                child_thread_id,
                child_chain_root_id,
                relation,
            )| {
                ExecutionTreeEdgeCandidate {
                    parent_thread_id,
                    parent_chain_root_id,
                    child_thread_id,
                    child_chain_root_id,
                    relation,
                }
            },
        )
        .collect::<Vec<_>>();
    state
        .state_store
        .verify_execution_tree_edges(&edges)
        .map_err(|error| {
            tracing::error!(error = %format!("{error:#}"), "signed execution tree edge proof failed");
            HandlerError::NotFound
        })?;
    // The decorated facet map is a rebuildable projection of facet events,
    // not the snapshot's terminal-cost facet map. Until the event-derived map
    // has its own signed proof, do not publish it as thread evidence.
    mask_unverified_tree_facets(tree);
    mask_unverified_tree_edges(tree, max_depth, max_nodes);
    Ok(authorized)
}

pub fn mask_unverified_tree_facets(tree: &mut ExecutionTreeResult) {
    for row in &mut tree.threads {
        row.thread.facets.clear();
    }
}

fn projected_thread_matches_signed_subject(
    kind: &str,
    item_ref: &str,
    launch_mode: &str,
    created_at: &str,
    updated_at: &str,
    status: &str,
    admitted_launch_capsule_hash: &Option<String>,
    subject: &AuthoritativeThreadSubject,
) -> bool {
    kind == subject.kind
        && item_ref == subject.item_ref
        && launch_mode == subject.launch_mode
        && created_at == subject.created_at
        && updated_at == subject.updated_at
        && status == subject.status.as_str()
        && admitted_launch_capsule_hash == &subject.admitted_launch_capsule_hash
}

/// SQL's exact has-more/has-children flags may describe an uninspected
/// foreign branch. This pure projection publishes only edges already present
/// in the signed-authorized bounded page; it is not a negative proof.
pub fn mask_unverified_tree_edges(
    tree: &mut ExecutionTreeResult,
    max_depth: usize,
    max_nodes: usize,
) {
    // Publish only edges already present in this signed-authorized bounded
    // page. A saturated request is incomplete even when the next unobserved
    // node is unknown; never erase an existing truncation signal.
    let visible_parents = tree
        .threads
        .iter()
        .filter_map(|row| row.tree.parent_thread_id.clone())
        .collect::<BTreeSet<_>>();
    tree.truncated |= tree.threads.len() >= max_nodes
        || tree.threads.iter().any(|row| row.tree.depth >= max_depth);
    for row in &mut tree.threads {
        row.tree.has_children = visible_parents.contains(&row.thread.item.thread_id);
    }
}

#[cfg(test)]
mod tests {
    use ryeos_state::objects::{
        ChildProjectAuthorityPolicy, EnvironmentAuthority, ExecutionProjectAuthority,
        PinnedProjectRealization, ThreadStatus,
    };

    use super::*;

    fn subject(
        requested_by: Option<&str>,
        project_authority: ExecutionProjectAuthority,
    ) -> AuthoritativeThreadSubject {
        AuthoritativeThreadSubject {
            thread_id: "T-subject".to_string(),
            chain_root_id: "T-subject".to_string(),
            kind: "tool".to_string(),
            item_ref: "tool:test/subject".to_string(),
            executor_ref: "native:test".to_string(),
            launch_mode: "wait".to_string(),
            current_site_id: "site:host".to_string(),
            origin_site_id: "site:host".to_string(),
            upstream_thread_id: None,
            project_root: None,
            created_at: "created".to_string(),
            updated_at: "updated".to_string(),
            started_at: None,
            finished_at: None,
            status: ThreadStatus::Running,
            requested_by: requested_by.map(str::to_string),
            owner: None,
            project_authority,
            admitted_launch_capsule_hash: None,
            result_project_snapshot_hash: None,
            result_workspace_output_capture_hash: None,
        }
    }

    fn pinned() -> ExecutionProjectAuthority {
        ExecutionProjectAuthority::PinnedGeneration {
            stable_project_identity: "project".to_string(),
            display_path: None,
            base_snapshot_hash: "a".repeat(64),
            snapshot_hash: "b".repeat(64),
            realization: PinnedProjectRealization::ReadOnly,
            workspace_outputs: None,
            environment: EnvironmentAuthority::None,
            capability_ceiling: Vec::new(),
            child_policy: ChildProjectAuthorityPolicy::Inherit,
            signer_project: ryeos_state::project_identity::LogicalProject::Absent(
                ryeos_state::project_identity::LogicalProjectAbsence::NotRegistered,
            ),
        }
    }

    #[test]
    fn projected_thread_facts_must_match_signed_subject() {
        let signed = subject(Some("fp:owner"), pinned());
        let matches = |kind: &str,
                       item_ref: &str,
                       launch_mode: &str,
                       created_at: &str,
                       updated_at: &str,
                       status: &str,
                       capsule: &Option<String>| {
            projected_thread_matches_signed_subject(
                kind,
                item_ref,
                launch_mode,
                created_at,
                updated_at,
                status,
                capsule,
                &signed,
            )
        };
        let valid = || {
            matches(
                "tool",
                "tool:test/subject",
                "wait",
                "created",
                "updated",
                signed.status.as_str(),
                &None,
            )
        };
        assert!(valid());
        assert!(!matches(
            "forged",
            "tool:test/subject",
            "wait",
            "created",
            "updated",
            signed.status.as_str(),
            &None
        ));
        assert!(!matches(
            "tool",
            "tool:forged/subject",
            "wait",
            "created",
            "updated",
            signed.status.as_str(),
            &None
        ));
        assert!(!matches(
            "tool",
            "tool:test/subject",
            "detached",
            "created",
            "updated",
            signed.status.as_str(),
            &None
        ));
        assert!(!matches(
            "tool",
            "tool:test/subject",
            "wait",
            "forged",
            "updated",
            signed.status.as_str(),
            &None
        ));
        assert!(!matches(
            "tool",
            "tool:test/subject",
            "wait",
            "created",
            "forged",
            signed.status.as_str(),
            &None
        ));
        assert!(!matches(
            "tool",
            "tool:test/subject",
            "wait",
            "created",
            "updated",
            "forged",
            &None
        ));
        assert!(!matches(
            "tool",
            "tool:test/subject",
            "wait",
            "created",
            "updated",
            signed.status.as_str(),
            &Some("forged-capsule".to_string())
        ));
    }

    /// The bounded tree read against a composed node: real signed subjects,
    /// real signed spawn events, and the tree `execution_tree` returns for
    /// them. Every test below judges one tree shape: a root launched by
    /// [`READER`], which spawns the selected thread and one more member.
    mod composed {
        use std::sync::Arc;

        use ryeos_state::objects::{
            CapturedItemTrustClass, CapturedNodeHistoryPolicyProvenance, CapturedPolicyProvenance,
            CapturedThreadHistoryPolicy, EnvironmentAuthority, ExecutionProjectAuthority,
            LiveFilesystemConfinement, LiveProjectAccess, ThreadHistoryRetention,
        };
        use ryeos_state::project_identity::{LogicalProject, ProjectIdentity, ProjectName};
        use serde_json::json;

        use super::super::*;
        use crate::state_store::{ChildLineageAppendOutcome, NewThreadRecord};

        /// Two keys with no registry record: each acts for its own solo
        /// principal.
        const READER: &str = "fp:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
        const OTHER: &str = "fp:b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
        const ROOT: &str = "T-root";
        const SELECTED: &str = "T-selected";
        const MEMBER: &str = "T-member";
        const MAX_DEPTH: usize = 8;
        const MAX_NODES: usize = 64;

        /// A kind whose profile keeps its threads out of listings.
        const UNLISTED_KIND: &str = "seat_session";

        fn principal_of(key: &str) -> ryeos_state::principal_id::PrincipalId {
            ryeos_engine::trust::SuccessionGraph::default()
                .ownership_of(key.strip_prefix("fp:").unwrap())
                .unwrap()
                .principal
        }

        /// A composed node whose trust store answers ownership (every key
        /// acts for its own solo principal) and whose kind profiles declare
        /// [`UNLISTED_KIND`] `exact_id_only`.
        fn node(
            root: &std::path::Path,
        ) -> (crate::state_store::test_native::TestStateStore, AppState) {
            let (owner, mut state) = crate::state::test_support::build(root).expect("compose");
            let engine = Arc::new((*state.engine).clone().with_trust_store(
                ryeos_engine::trust::TrustStore::empty().with_succession_chain(&[]),
            ));
            let kind_profiles = Arc::new(
                crate::kind_profiles::KindProfileRegistry::build(None).with_test_profile(
                    UNLISTED_KIND,
                    crate::kind_profiles::ThreadKindProfile {
                        root_executable: false,
                        supports_interrupt: false,
                        supports_continuation: false,
                        supports_operator_followup: false,
                        acts_from_item: false,
                        retirement_fence: false,
                        listing: ryeos_engine::kind_registry::ThreadListing::ExactIdOnly,
                    },
                ),
            );
            assert_eq!(
                kind_profiles.exact_id_only_kinds(),
                vec![UNLISTED_KIND.to_string()]
            );
            state.threads = Arc::new(
                crate::thread_lifecycle::ThreadLifecycleService::new_for_test_with_site_id(
                    state.state_store.clone(),
                    engine.clone(),
                    kind_profiles,
                    state.events.clone(),
                    state.event_streams.clone(),
                    "site:composed-test",
                )
                .expect("lifecycle with test kind profiles"),
            );
            state.engine = engine;
            (owner, state)
        }

        /// How a tree member is launched.
        struct Member<'a> {
            thread_id: &'a str,
            kind: &'a str,
            requested_by: &'a str,
            project_authority: ExecutionProjectAuthority,
        }

        fn projectless<'a>(thread_id: &'a str, requested_by: &'a str) -> Member<'a> {
            Member {
                thread_id,
                kind: "directive",
                requested_by,
                project_authority: ExecutionProjectAuthority::PROJECTLESS,
            }
        }

        /// A live-project authority over `checkout` whose sealed project is
        /// `name`, owned by `owner_key`'s principal.
        fn stated_project(
            checkout: &std::path::Path,
            owner_key: &str,
            name: &str,
        ) -> ExecutionProjectAuthority {
            std::fs::create_dir_all(checkout).expect("checkout dir");
            let checkout = checkout.canonicalize().expect("canonical checkout");
            let mut authority = ExecutionProjectAuthority::live(
                checkout.clone(),
                format!("local:{}", checkout.display()),
                LiveProjectAccess::ReadOnly,
                LiveFilesystemConfinement::standard_fixed_parents(),
                EnvironmentAuthority::None,
                Vec::new(),
            )
            .expect("live project authority");
            if let ExecutionProjectAuthority::LiveProject { signer_project, .. } = &mut authority {
                *signer_project = LogicalProject::Stated(ProjectIdentity::new(
                    principal_of(owner_key),
                    name.parse::<ProjectName>().expect("project name"),
                ));
            }
            authority
        }

        fn create(state: &AppState, member: Member<'_>) {
            let item_ref = format!("{}:test/{}", member.kind, member.thread_id);
            let hash = "a".repeat(64);
            let project_root = match &member.project_authority {
                ExecutionProjectAuthority::LiveProject { canonical_root, .. } => {
                    Some(canonical_root.clone())
                }
                _ => None,
            };
            state
                .state_store
                .create_thread_for_test(&NewThreadRecord {
                    thread_id: member.thread_id.to_string(),
                    chain_root_id: member.thread_id.to_string(),
                    kind: member.kind.to_string(),
                    item_ref: item_ref.clone(),
                    executor_ref: "native:test".to_string(),
                    launch_mode: "wait".to_string(),
                    current_site_id: "site:test".to_string(),
                    origin_site_id: "site:test".to_string(),
                    upstream_thread_id: None,
                    requested_by: Some(member.requested_by.to_string()),
                    owner: Some(principal_of(member.requested_by)),
                    backend_kind: None,
                    project_root,
                    project_authority: member.project_authority,
                    base_project_snapshot_hash: None,
                    usage_subject: None,
                    usage_subject_asserted_by: None,
                    captured_history_policy: Some(CapturedThreadHistoryPolicy {
                        retention: ThreadHistoryRetention::Durable,
                        canonical_item_ref: item_ref,
                        item_content_hash: hash.clone(),
                        item_signer_fingerprint: Some(hash.clone()),
                        item_trust_class: CapturedItemTrustClass::Trusted,
                        kind_schema_content_hash: hash,
                        resolved_from: CapturedPolicyProvenance::NodeDefault {
                            node_policy: CapturedNodeHistoryPolicyProvenance::test_policy(),
                        },
                    }),
                })
                .expect("create tree member");
            state
                .state_store
                .mark_thread_running(member.thread_id, None)
                .expect("start tree member");
        }

        /// The root's signed `child_thread_spawned` for `child`: the parent
        /// decision `verify_execution_tree_edges` proves the edge from.
        fn spawn(state: &AppState, parent: &str, child: &str) {
            assert_eq!(
                state
                    .threads
                    .append_child_thread_spawned_once(
                        parent,
                        parent,
                        child,
                        json!({
                            "child_thread_id": child,
                            "item_id": format!("directive:test/{child}"),
                            "spawn_reason": "dispatch",
                        }),
                    )
                    .expect("append spawn event"),
                ChildLineageAppendOutcome::Appended
            );
        }

        /// [`ROOT`] (launched by [`READER`], projectless) spawns [`SELECTED`]
        /// (likewise) and `member`.
        fn tree_with(state: &AppState, member: Member<'_>) {
            create(state, projectless(ROOT, READER));
            create(state, projectless(SELECTED, READER));
            let member_id = member.thread_id.to_string();
            create(state, member);
            spawn(state, ROOT, SELECTED);
            spawn(state, ROOT, &member_id);
        }

        fn read_tree(
            state: &AppState,
        ) -> (
            ExecutionTreeResult,
            Result<BTreeMap<String, AuthoritativeThreadSubject>, HandlerError>,
        ) {
            let mut tree = state
                .threads
                .execution_tree(SELECTED, MAX_DEPTH, MAX_NODES)
                .expect("execution tree");
            let ctx = HandlerContext::new(READER.to_string(), Vec::new(), true);
            let reader = ThreadReader::for_signed_key(READER);
            let answer = authorize_execution_tree_subjects(
                &ctx, state, &reader, &mut tree, SELECTED, MAX_DEPTH, MAX_NODES,
            );
            (tree, answer)
        }

        fn row_ids(tree: &ExecutionTreeResult) -> BTreeSet<String> {
            tree.threads
                .iter()
                .map(|row| row.thread.item.thread_id.clone())
                .collect()
        }

        fn all_three() -> BTreeSet<String> {
            [ROOT, SELECTED, MEMBER]
                .into_iter()
                .map(str::to_string)
                .collect()
        }

        /// The control for the refusals below: the same shape with a member
        /// the reader launched is answered whole, so a refusal is the
        /// member's, never the fixture's.
        #[test]
        fn a_tree_the_reader_may_read_whole_is_answered_whole() {
            let dir = tempfile::tempdir().expect("tempdir");
            let (_owner, state) = node(dir.path());
            tree_with(&state, projectless(MEMBER, READER));

            let (tree, answer) = read_tree(&state);

            assert_eq!(row_ids(&tree), all_three());
            let authorized = answer.expect("the whole tree is readable");
            assert_eq!(
                authorized.keys().cloned().collect::<BTreeSet<_>>(),
                all_three()
            );
        }

        /// A member another key launched with no project: the reader may read
        /// the selected thread and the root, and still gets no tree at all.
        #[test]
        fn a_projectless_member_another_key_launched_makes_the_whole_tree_absent() {
            let dir = tempfile::tempdir().expect("tempdir");
            let (_owner, state) = node(dir.path());
            tree_with(&state, projectless(MEMBER, OTHER));

            let (tree, answer) = read_tree(&state);

            // The structural page did hold the foreign member, so the refusal
            // is the check's, not a shorter tree.
            assert_eq!(row_ids(&tree), all_three());
            assert!(
                matches!(answer, Err(HandlerError::NotFound)),
                "one unreadable member refuses the tree: {answer:?}"
            );
            // The selected thread and the root alone are readable.
            let reader = ThreadReader::for_signed_key(READER);
            crate::seat_authority::authorize_thread_subjects(&state, &reader, &[ROOT, SELECTED])
                .expect("the reader may read the root and the selected thread");
        }

        /// A member of a project whose owner the reader does not speak for,
        /// even though the reader launched it: the whole tree is absent.
        #[test]
        fn a_member_of_a_project_the_reader_does_not_speak_for_makes_the_whole_tree_absent() {
            let dir = tempfile::tempdir().expect("tempdir");
            let (_owner, state) = node(dir.path());
            let authority = stated_project(&dir.path().join("other-checkout"), OTHER, "other");
            tree_with(
                &state,
                Member {
                    thread_id: MEMBER,
                    kind: "directive",
                    requested_by: READER,
                    project_authority: authority,
                },
            );

            let (tree, answer) = read_tree(&state);

            assert_eq!(row_ids(&tree), all_three());
            assert!(
                matches!(answer, Err(HandlerError::NotFound)),
                "one unreadable member refuses the tree: {answer:?}"
            );
        }

        /// A member whose kind is left out of listings stays a row of the
        /// tree when the reader may read it: the tree has no listing filter.
        #[test]
        fn an_exact_id_only_member_the_reader_may_read_stays_a_row() {
            let dir = tempfile::tempdir().expect("tempdir");
            let (_owner, state) = node(dir.path());
            tree_with(
                &state,
                Member {
                    thread_id: MEMBER,
                    kind: UNLISTED_KIND,
                    requested_by: READER,
                    project_authority: ExecutionProjectAuthority::PROJECTLESS,
                },
            );

            let (tree, answer) = read_tree(&state);

            let authorized = answer.expect("the whole tree is readable");
            assert_eq!(row_ids(&tree), all_three());
            assert_eq!(
                authorized.keys().cloned().collect::<BTreeSet<_>>(),
                all_three()
            );
            let member = tree
                .threads
                .iter()
                .find(|row| row.thread.item.thread_id == MEMBER)
                .expect("the exact-id-only member is a row");
            assert_eq!(member.thread.item.kind, UNLISTED_KIND);
            assert_eq!(member.tree.parent_thread_id.as_deref(), Some(ROOT));
        }
    }
}
