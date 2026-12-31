//! `trace/branch` bases a branch on the project snapshot its anchor thread
//! was launched from, judged against the project head's history.
//!
//! Threads, snapshots, the project head and the anchor milestone are planted
//! straight into the state store; the handler is called with the context the
//! service gate would have attached. A real daemon proves the restart read
//! (`restore_link` read back from the edge) in the daemon e2e.

use ryeos_api::test_support as test_state;

use std::collections::BTreeMap;
use std::sync::Arc;

use ryeos_api::handler_context::HandlerContext;
use ryeos_api::handlers::trace_branch::{self, Request};
use ryeos_app::state::AppState;
use ryeos_app::state_store::{
    NewThreadRecord, NodeIdentitySigner, PersistedEventRecord, StateAnchorDraft,
    StateAnchorPublishParams,
};
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use ryeos_state::caller_refusal::CallerRefusal;
use ryeos_state::objects::{
    EnvironmentAuthority, ExecutionProjectAuthority, LiveFilesystemConfinement, LiveProjectAccess,
    PinnedProjectRealization, PinnedTerminalPublication, ProjectSnapshot, ProjectTree,
    StateAnchorSubject,
};
use ryeos_state::project_identity::{
    LogicalProject, LogicalProjectAbsence, ProjectHeadKey, ProjectIdentity, ProjectName,
};
use serde_json::{Value, json};

const CAP: &str = "ryeos.execute.service.trace/branch";
const OTHER_KEY: &str = "fp:2222222222222222222222222222222222222222222222222222222222222222";
const ANCHOR_REQUESTER: &str =
    "fp:3333333333333333333333333333333333333333333333333333333333333333";

struct World {
    state: Arc<AppState>,
    key: String,
    identity: ProjectIdentity,
    snapshots: [String; 3],
    stranger: String,
    live_root: std::path::PathBuf,
    _live_dir: tempfile::TempDir,
}

fn caller(key: &str) -> HandlerContext {
    ryeos_app::test_support_grants::judged_at_scope_any(
        HandlerContext::new_with_authority(
            key.to_owned(),
            vec![CAP.to_owned()],
            true,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        ),
        CAP,
    )
}

fn authority(base: &str, project: LogicalProject) -> ExecutionProjectAuthority {
    if project == LogicalProject::Absent(LogicalProjectAbsence::Projectless) {
        return ExecutionProjectAuthority::PROJECTLESS;
    }
    ExecutionProjectAuthority::pinned(
        "d".repeat(64),
        None,
        base.to_owned(),
        PinnedProjectRealization::Cow {
            terminal_publication: PinnedTerminalPublication::RetainResult,
        },
        EnvironmentAuthority::None,
        Vec::new(),
    )
    .unwrap()
    .with_signer_project(project)
    .unwrap()
}

fn record(
    thread_id: &str,
    chain_root_id: &str,
    requested_by: &str,
    base: Option<&str>,
    authority: ExecutionProjectAuthority,
) -> NewThreadRecord {
    let hash = "a".repeat(64);
    let is_root = thread_id == chain_root_id;
    NewThreadRecord {
        thread_id: thread_id.to_owned(),
        chain_root_id: chain_root_id.to_owned(),
        kind: "tool".to_owned(),
        item_ref: "tool:test/branch".to_owned(),
        executor_ref: "native:test".to_owned(),
        launch_mode: "wait".to_owned(),
        current_site_id: "site:test".to_owned(),
        origin_site_id: "site:test".to_owned(),
        upstream_thread_id: (thread_id != chain_root_id).then(|| chain_root_id.to_owned()),
        requested_by: Some(requested_by.to_owned()),
        backend_kind: None,
        project_root: None,
        project_authority: authority,
        base_project_snapshot_hash: base.map(str::to_owned),
        usage_subject: None,
        usage_subject_asserted_by: None,
        captured_history_policy: is_root.then(|| {
            ryeos_state::objects::CapturedThreadHistoryPolicy {
                retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
                canonical_item_ref: "tool:test/branch".to_owned(),
                item_content_hash: hash.clone(),
                item_signer_fingerprint: Some(hash.clone()),
                item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
                kind_schema_content_hash: hash,
                resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                    node_policy:
                        ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(),
                },
            }
        }),
        owner: Some(ryeos_app::state_store::fixture_owner()),
    }
}

fn plant_snapshot(cas: &lillux::CasStore, tag: &str, parents: &[&str]) -> String {
    let tree = cas
        .store_object(
            &ProjectTree {
                files: BTreeMap::new(),
            }
            .to_value(),
        )
        .unwrap();
    let policy = cas.store_object(&json!({"policy": tag})).unwrap();
    let snapshot = ProjectSnapshot {
        project_tree_hash: tree,
        effective_policy_hash: policy,
        message: Some(tag.to_owned()),
        parent_hashes: parents.iter().map(|p| p.to_string()).collect(),
        created_at: "2026-12-01T00:00:00Z".to_owned(),
        source: ProjectSnapshot::SOURCE_SNAPSHOT_CREATE.to_owned(),
        restored_from: None,
    };
    cas.store_object(&snapshot.to_value()).unwrap()
}

/// A project whose history is first, second, third (the head), and one more
/// snapshot that is in no history.
fn world(state: AppState) -> World {
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let key = operator.principal_id();
    let owner = ryeos_app::project_owner::owner_principal(&state, &key).unwrap();
    let name = ProjectName::new("demo").unwrap();
    let head_key = ProjectHeadKey::owned_by(&owner, &name);
    let advancer = ryeos_app::project_owner::head_advancer(&state, &key, &owner).unwrap();
    let pin = state.state_store.pinned_state_authority().unwrap();
    let cas = pin.cas_store().unwrap();
    let guard = pin.acquire_shared_guard().unwrap();
    let first = plant_snapshot(&cas, "first", &[]);
    let second = plant_snapshot(&cas, "second", &[&first]);
    let third = plant_snapshot(&cas, "third", &[&second]);
    let stranger = plant_snapshot(&cas, "elsewhere", &[]);
    state
        .state_store
        .write_project_head_ref(
            &head_key,
            &third,
            &advancer,
            &NodeIdentitySigner::from_identity(&state.identity),
            &guard,
        )
        .unwrap();
    drop(guard);
    let live_dir = tempfile::tempdir().unwrap();
    let live_root = live_dir.path().canonicalize().unwrap();
    World {
        live_root,
        _live_dir: live_dir,
        state: Arc::new(state),
        key,
        identity: ProjectIdentity::new(owner, name),
        snapshots: [first, second, third],
        stranger,
    }
}

fn publish_anchor(state: &AppState, thread_id: &str) -> PersistedEventRecord {
    let restore = json!({"contract": "domain.restore.v1"});
    let restore_digest = format!(
        "sha256:{}",
        lillux::sha256_hex(lillux::canonical_json(&restore).unwrap().as_bytes())
    );
    state
        .state_store
        .publish_state_anchor(&StateAnchorPublishParams {
            thread_id: thread_id.to_owned(),
            subject: StateAnchorSubject::Graph {
                graph_run_id: "G-test".to_owned(),
                definition_ref: "graph:test/solve".to_owned(),
                effective_definition_digest: "d".repeat(64),
                node: "solve".to_owned(),
                step: 1,
            },
            contract: "domain.restore.v1".to_owned(),
            restore,
            restore_digest,
            objects: Vec::new(),
            anchor: StateAnchorDraft {
                label: "checkpoint".to_owned(),
                runtime: json!({}),
                metadata: json!({}),
            },
        })
        .unwrap()
        .event
}

/// A root thread on the project at its head, and a child in the same chain
/// launched from `anchor_base`, with a state anchor milestone on the child.
/// `tag` keeps the thread ids of separate chains apart. Returns the parent's
/// first event and the milestone.
fn chain(
    w: &World,
    tag: &str,
    anchor_base: Option<&str>,
    anchor_project: LogicalProject,
) -> (PersistedEventRecord, PersistedEventRecord) {
    chain_under(w, tag, anchor_base, anchor_project, Parent::Pinned)
}

/// How the parent thread holds the project.
#[derive(Clone, Copy)]
enum Parent {
    /// Pinned at the head, keeping its result.
    Pinned,
    /// Pinned at the head, publishing its result as the project's next head.
    PinnedAdvancing,
    /// A live checkout of the project.
    Live,
}

fn chain_under(
    w: &World,
    tag: &str,
    anchor_base: Option<&str>,
    anchor_project: LogicalProject,
    parent_kind: Parent,
) -> (PersistedEventRecord, PersistedEventRecord) {
    let store = &w.state.state_store;
    let parent = format!("T-parent-{tag}");
    let head = &w.snapshots[2];
    let (parent_authority, parent_base, parent_root) = match parent_kind {
        Parent::Pinned => (
            authority(head, LogicalProject::Stated(w.identity.clone())),
            Some(head.as_str()),
            None,
        ),
        Parent::PinnedAdvancing => (
            ExecutionProjectAuthority::pinned(
                "d".repeat(64),
                None,
                head.clone(),
                PinnedProjectRealization::Cow {
                    terminal_publication: PinnedTerminalPublication::AdvanceHead {
                        head_ref: "refs/projects/demo".to_owned(),
                        expected_hash: head.clone(),
                    },
                },
                EnvironmentAuthority::None,
                Vec::new(),
            )
            .unwrap()
            .with_signer_project(LogicalProject::Stated(w.identity.clone()))
            .unwrap(),
            Some(head.as_str()),
            None,
        ),
        Parent::Live => (
            ExecutionProjectAuthority::live(
                w.live_root.clone(),
                "local:fixture".to_owned(),
                LiveProjectAccess::ReadOnly,
                LiveFilesystemConfinement::standard_fixed_parents(),
                EnvironmentAuthority::None,
                Vec::new(),
            )
            .unwrap()
            .with_signer_project(LogicalProject::Stated(w.identity.clone()))
            .unwrap(),
            None,
            Some(w.live_root.clone()),
        ),
    };
    let mut parent_record = record(&parent, &parent, &w.key, parent_base, parent_authority);
    parent_record.project_root = parent_root;
    let parent_events = store
        .create_root_thread_with_events(&parent_record, Vec::new())
        .unwrap();
    let anchor = format!("T-anchor-{tag}");
    let live = anchor_base.is_none()
        && anchor_project != LogicalProject::Absent(LogicalProjectAbsence::Projectless);
    // A projectless thread records no base.
    let anchor_base =
        if anchor_project == LogicalProject::Absent(LogicalProjectAbsence::Projectless) {
            None
        } else {
            anchor_base
        };
    // A thread that recorded no base was launched from a live checkout.
    let (anchor_authority, anchor_root) = if live {
        let authority = ExecutionProjectAuthority::live(
            w.live_root.clone(),
            "local:fixture".to_owned(),
            LiveProjectAccess::ReadOnly,
            LiveFilesystemConfinement::standard_fixed_parents(),
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap()
        .with_signer_project(anchor_project)
        .unwrap();
        (authority, Some(w.live_root.clone()))
    } else {
        (
            authority(anchor_base.unwrap_or(&w.snapshots[0]), anchor_project),
            None,
        )
    };
    let mut anchor_record = record(
        &anchor,
        &parent,
        ANCHOR_REQUESTER,
        anchor_base,
        anchor_authority,
    );
    anchor_record.project_root = anchor_root;
    store.create_thread_for_test(&anchor_record).unwrap();
    store.mark_thread_running(&anchor, anchor_base).unwrap();
    let milestone = publish_anchor(&w.state, &anchor);
    (parent_events.into_iter().next().unwrap(), milestone)
}

fn event_ref(event: &PersistedEventRecord) -> Value {
    json!({
        "chain_root_id": event.chain_root_id,
        "thread_id": event.thread_id,
        "chain_seq": event.chain_seq,
        "thread_seq": event.thread_seq,
        "event_hash": event.event_hash,
        "event_type": event.event_type,
    })
}

async fn branch(
    w: &World,
    as_key: &str,
    parent: &PersistedEventRecord,
    milestone: &Value,
    child: &str,
) -> anyhow::Result<Value> {
    let request: Request = serde_json::from_value(json!({
        "parent_event_ref": event_ref(parent),
        "state_anchor_ref": milestone,
        "child_thread_id": child,
    }))
    .unwrap();
    trace_branch::handle(request, caller(as_key), w.state.clone()).await
}

fn code(error: &anyhow::Error) -> &'static str {
    CallerRefusal::in_chain(error)
        .unwrap_or_else(|| panic!("a typed refusal, got {error:#}"))
        .code
}

fn stated(w: &World) -> LogicalProject {
    LogicalProject::Stated(w.identity.clone())
}

fn base_of(w: &World, thread: &str) -> Option<String> {
    w.state
        .state_store
        .authoritative_project_generation(thread)
        .unwrap()
        .and_then(|generation| generation.0)
}

fn edge_of(answer: &Value) -> &Value {
    answer["branch_events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["event_type"] == "edge_recorded")
        .expect("the branch edge")
}

#[tokio::test]
async fn a_branch_starts_from_the_snapshot_its_anchor_ran_on() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let w = world(state);
    let first = w.snapshots[0].clone();
    let (parent, milestone) = chain(&w, "a", Some(&first), stated(&w));
    let answer = branch(&w, &w.key, &parent, &event_ref(&milestone), "T-child-1")
        .await
        .unwrap();
    assert_eq!(base_of(&w, "T-child-1").as_deref(), Some(first.as_str()));
    assert_eq!(
        edge_of(&answer)["payload"]["restore_link"],
        json!({
            "base_project_snapshot_hash": first,
            "anchor_thread_id": milestone.thread_id,
            "head_publication_cleared": false,
        })
    );
}

#[tokio::test]
async fn a_base_outside_the_project_history_is_refused() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let w = world(state);
    let stranger = w.stranger.clone();
    let (parent, milestone) = chain(&w, "b", Some(&stranger), stated(&w));
    let error = branch(&w, &w.key, &parent, &event_ref(&milestone), "T-child-2")
        .await
        .unwrap_err();
    assert_eq!(code(&error), "branch_base_not_in_history");
    assert!(
        w.state
            .state_store
            .get_thread("T-child-2")
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn an_anchor_that_recorded_no_base_is_refused_without_a_fallback() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let w = world(state);
    let (parent, milestone) = chain(&w, "c", None, stated(&w));
    let error = branch(&w, &w.key, &parent, &event_ref(&milestone), "T-child-3")
        .await
        .unwrap_err();
    assert_eq!(code(&error), "branch_anchor_no_base");
    assert!(
        w.state
            .state_store
            .get_thread("T-child-3")
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn every_unusable_anchor_gets_the_same_answer() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let w = world(state);
    let first = w.snapshots[0].clone();
    let other_project = LogicalProject::Stated(ProjectIdentity::new(
        w.identity.owner().clone(),
        ProjectName::new("other").unwrap(),
    ));
    let pinned = LogicalProject::Absent(LogicalProjectAbsence::NotStated);
    let projectless = LogicalProject::Absent(LogicalProjectAbsence::Projectless);
    let mut answers = Vec::new();
    for (index, project) in [other_project, pinned, projectless].into_iter().enumerate() {
        let (parent, milestone) = chain(&w, &format!("u{index}"), Some(&first), project);
        let error = branch(
            &w,
            &w.key,
            &parent,
            &event_ref(&milestone),
            &format!("T-unusable-{index}"),
        )
        .await
        .unwrap_err();
        assert_eq!(code(&error), "branch_anchor_unavailable");
        answers.push(format!(
            "{:?} {error:#}",
            CallerRefusal::in_chain(&error).unwrap()
        ));
    }
    // An anchor thread with no record: the milestone of a real chain, named
    // under a thread id that does not exist.
    let (parent, milestone) = chain(&w, "missing", Some(&first), stated(&w));
    let mut missing = event_ref(&milestone);
    missing["thread_id"] = json!("T-no-such-thread");
    let error = branch(&w, &w.key, &parent, &missing, "T-unusable-missing")
        .await
        .unwrap_err();
    assert_eq!(code(&error), "branch_anchor_unavailable");
    answers.push(format!(
        "{:?} {error:#}",
        CallerRefusal::in_chain(&error).unwrap()
    ));
    // A thread of another chain, named under this chain's id.
    let (_other_parent, other_milestone) = chain(&w, "elsewhere", Some(&first), stated(&w));
    let mut other_chain = event_ref(&other_milestone);
    other_chain["chain_root_id"] = json!(parent.chain_root_id);
    let error = branch(&w, &w.key, &parent, &other_chain, "T-unusable-chain")
        .await
        .unwrap_err();
    assert_eq!(code(&error), "branch_anchor_unavailable");
    answers.push(format!(
        "{:?} {error:#}",
        CallerRefusal::in_chain(&error).unwrap()
    ));
    assert!(
        answers.windows(2).all(|pair| pair[0] == pair[1]),
        "the answers differ: {answers:#?}"
    );
}

#[tokio::test]
async fn a_key_that_does_not_act_for_the_projects_owner_is_refused_first() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let w = world(state);
    let first = w.snapshots[0].clone();
    let (parent, milestone) = chain(&w, "d", Some(&first), stated(&w));
    let error = branch(&w, OTHER_KEY, &parent, &event_ref(&milestone), "T-child-4")
        .await
        .unwrap_err();
    assert_eq!(code(&error), "branch_not_project_owner");
    assert!(
        w.state
            .state_store
            .get_thread("T-child-4")
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn the_branch_holds_the_branchers_grant_and_nothing_of_the_anchors() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let w = world(state);
    let first = w.snapshots[0].clone();
    let (parent, milestone) = chain(&w, "e", Some(&first), stated(&w));
    branch(&w, &w.key, &parent, &event_ref(&milestone), "T-child-5")
        .await
        .unwrap();
    let child = w
        .state
        .state_store
        .get_thread("T-child-5")
        .unwrap()
        .unwrap();
    assert_eq!(child.requested_by.as_deref(), Some(w.key.as_str()));
    assert_ne!(child.requested_by.as_deref(), Some(ANCHOR_REQUESTER));
}

#[tokio::test]
async fn two_projectless_threads_branch_with_no_link() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let w = world(state);
    let store = &w.state.state_store;
    let parent_events = store
        .create_root_thread_with_events(
            &record(
                "T-plain",
                "T-plain",
                &w.key,
                None,
                ExecutionProjectAuthority::PROJECTLESS,
            ),
            Vec::new(),
        )
        .unwrap();
    store
        .create_thread_for_test(&record(
            "T-plain-anchor",
            "T-plain",
            &w.key,
            None,
            ExecutionProjectAuthority::PROJECTLESS,
        ))
        .unwrap();
    store.mark_thread_running("T-plain-anchor", None).unwrap();
    let milestone = publish_anchor(&w.state, "T-plain-anchor");
    let answer = branch(
        &w,
        &w.key,
        &parent_events[0],
        &event_ref(&milestone),
        "T-plain-child",
    )
    .await
    .unwrap();
    assert_eq!(edge_of(&answer)["payload"]["restore_link"], Value::Null);
}

#[tokio::test]
async fn a_branch_from_an_old_base_never_inherits_head_publishing() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let w = world(state);
    let first = w.snapshots[0].clone();
    let (parent, milestone) =
        chain_under(&w, "adv", Some(&first), stated(&w), Parent::PinnedAdvancing);
    let answer = branch(&w, &w.key, &parent, &event_ref(&milestone), "T-child-adv")
        .await
        .unwrap();
    assert_eq!(answer["head_publication_cleared"], json!(true));
    assert_eq!(
        edge_of(&answer)["payload"]["restore_link"]["head_publication_cleared"],
        json!(true)
    );
    let child = w
        .state
        .state_store
        .get_thread("T-child-adv")
        .unwrap()
        .unwrap();
    let ExecutionProjectAuthority::PinnedGeneration { realization, .. } =
        child.project_authority.expect("a sealed project authority")
    else {
        panic!("the branch is a pinned generation");
    };
    assert_eq!(
        realization,
        PinnedProjectRealization::Cow {
            terminal_publication: PinnedTerminalPublication::RetainResult
        }
    );
}

#[tokio::test]
async fn a_live_parent_cannot_branch_from_an_earlier_version() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let w = world(state);
    let first = w.snapshots[0].clone();
    let (parent, milestone) = chain_under(&w, "live", Some(&first), stated(&w), Parent::Live);
    let error = branch(&w, &w.key, &parent, &event_ref(&milestone), "T-child-live")
        .await
        .unwrap_err();
    assert_eq!(code(&error), "branch_anchor_unavailable");
    assert!(
        w.state
            .state_store
            .get_thread("T-child-live")
            .unwrap()
            .is_none()
    );
}
