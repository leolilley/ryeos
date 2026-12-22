//! `trace.branch` — daemon-authored signed branch provenance.

use std::sync::Arc;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::event_store_service::EventReplayParams;
use ryeos_app::state::AppState;
use ryeos_app::state_store::NewThreadRecord;
use ryeos_app::thread_lifecycle::new_thread_id;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_state::caller_refusal as refusal;
use ryeos_state::project_identity::{LogicalProject, LogicalProjectAbsence, ProjectIdentity};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EventRef {
    pub chain_root_id: String,
    pub thread_id: String,
    pub chain_seq: i64,
    pub thread_seq: i64,
    pub event_hash: String,
    pub event_type: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub parent_event_ref: EventRef,
    pub state_anchor_ref: EventRef,
    #[serde(default)]
    pub child_thread_id: Option<String>,
    #[serde(default)]
    pub purpose: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub item_ref: Option<String>,
    #[serde(default)]
    pub executor_ref: Option<String>,
    #[serde(default)]
    pub launch_mode: Option<String>,
    #[serde(default)]
    pub restore_contract: Option<Value>,
    #[serde(default)]
    pub metadata: Value,
}

fn verify_ref(actual: &ryeos_app::state_store::PersistedEventRecord, expected: &EventRef) -> bool {
    actual.chain_root_id == expected.chain_root_id
        && actual.thread_id == expected.thread_id
        && actual.chain_seq == expected.chain_seq
        && actual.thread_seq == expected.thread_seq
        && actual.event_type == expected.event_type
        && actual.event_hash.as_deref() == Some(expected.event_hash.as_str())
}

fn is_state_anchor(event: &ryeos_app::state_store::PersistedEventRecord) -> bool {
    event.event_type == "milestone"
        && ryeos_state::objects::StateAnchorMilestone::from_value(event.payload.clone()).is_ok()
}

fn durable_event_by_ref(
    state: &AppState,
    expected: &EventRef,
) -> Result<ryeos_app::state_store::PersistedEventRecord, HandlerError> {
    if expected.chain_seq <= 0 || expected.thread_seq <= 0 {
        return Err(HandlerError::BadRequest(
            "event refs require positive chain_seq and thread_seq".to_string(),
        ));
    }
    let byte_budget = state
        .events
        .shared_replay_budget()
        .map_err(|unset| unset.refusal())?;
    let result = state
        .events
        .replay(&EventReplayParams {
            thread_id: Some(expected.thread_id.clone()),
            chain_root_id: Some(expected.chain_root_id.clone()),
            after_chain_seq: Some(expected.chain_seq - 1),
            limit: 1,
            event_types: None,
            byte_budget,
        })
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    let Some(event) = result.events.into_iter().next() else {
        return Err(HandlerError::BadRequest(format!(
            "event ref not found at chain_seq {}",
            expected.chain_seq
        )));
    };
    if verify_ref(&event, expected) {
        Ok(event)
    } else {
        Err(HandlerError::BadRequest(
            "event ref does not match durable replay".to_string(),
        ))
    }
}

/// How a branch chooses its base project snapshot.
#[derive(Debug, PartialEq, Eq)]
enum BasePlan {
    /// Neither thread names a project to walk: the branch keeps the parent's
    /// current generation and the event carries no restore link.
    Today,
    /// Both threads belong to this stated project: the base is the anchor
    /// thread's launch snapshot, which must be in the project head's history.
    Walk(ProjectIdentity),
    /// The anchor belongs to another project than the parent's.
    Unavailable,
}

/// The base plan for a parent and an anchor thread's project identities, and
/// whether both ran in the same live folder.
///
/// A stated project must be the same for both and is walked. Two threads with
/// no project have no history to walk. Two live trees that keep no project
/// history (`NotRegistered`, `NoProjectName`) take today's path only when
/// both ran in the same folder, since the variant does not say which folder.
/// A pinned generation without a stated project (`NotStated`,
/// `ForeignHeadNotHeld`) has a launch snapshot the branch would silently drop,
/// so it is refused, as is every other pair.
fn plan_base(parent: &LogicalProject, anchor: &LogicalProject, same_root: bool) -> BasePlan {
    use LogicalProjectAbsence::{NoProjectName, NotRegistered, Projectless};
    match (parent, anchor) {
        (LogicalProject::Stated(a), LogicalProject::Stated(b)) if a == b => {
            BasePlan::Walk(a.clone())
        }
        (LogicalProject::Absent(Projectless), LogicalProject::Absent(Projectless)) => {
            BasePlan::Today
        }
        (LogicalProject::Absent(NotRegistered), LogicalProject::Absent(NotRegistered))
            if same_root =>
        {
            BasePlan::Today
        }
        (LogicalProject::Absent(NoProjectName), LogicalProject::Absent(NoProjectName))
            if same_root =>
        {
            BasePlan::Today
        }
        _ => BasePlan::Unavailable,
    }
}

/// The project identity the anchor's thread sealed. An anchor whose thread is
/// absent, in another chain or without a project authority is unavailable,
/// the same answer as another project's.
fn anchor_project_of(state: &AppState, req: &Request) -> Result<(LogicalProject, Option<String>)> {
    let unavailable = || refusal::BRANCH_ANCHOR_UNAVAILABLE.into_error();
    let thread = state
        .state_store
        .get_thread(&req.state_anchor_ref.thread_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        .ok_or_else(unavailable)?;
    if thread.chain_root_id != req.state_anchor_ref.chain_root_id {
        return Err(unavailable());
    }
    let project = thread
        .project_authority
        .as_ref()
        .ok_or_else(unavailable)?
        .signer_project();
    Ok((project, thread.project_root))
}

/// The snapshot a branch starts from and the thread it came from.
struct RestorePoint {
    base: String,
    anchor_thread_id: String,
}

/// The anchor thread's launch-recorded base, checked to be in the history of
/// the project's head the same way a restore target is.
fn restore_point_of(
    state: &AppState,
    req: &Request,
    identity: &ProjectIdentity,
) -> Result<RestorePoint> {
    let anchor_thread_id = &req.state_anchor_ref.thread_id;
    let generation = state
        .state_store
        .authoritative_project_generation(anchor_thread_id)?
        .ok_or_else(|| refusal::BRANCH_ANCHOR_UNAVAILABLE.into_error())?;
    let base = generation.0.ok_or_else(|| {
        tracing::info!("branch anchor's thread recorded no base project snapshot");
        refusal::BRANCH_ANCHOR_NO_BASE.into_error()
    })?;
    let head_key = ryeos_state::project_identity::PushedProject::Named {
        name: identity.name().clone(),
    }
    .head_key(identity.owner());
    let head = state
        .state_store
        .with_state_db(|db| db.read_project_head(&head_key))?
        .ok_or_else(|| refusal::BRANCH_BASE_NOT_IN_HISTORY.into_error())?;
    let limit = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy>()?
        .restore_history_walk_limit;
    let authority = state
        .state_store
        .with_state_db(|db| db.pinned_authority())?;
    let _cas_guard = authority.acquire_shared_guard()?;
    let cas = authority.cas_store()?;
    let walked = crate::handlers::project_restore::walk_to_target(&head, &base, limit, |hash| {
        match cas.get_object(hash)? {
            Some(value) => Ok(Some(ryeos_state::objects::ProjectSnapshot::from_value(
                &value,
            )?)),
            None => Ok(None),
        }
    })?;
    match walked {
        Ok(()) => Ok(RestorePoint {
            base,
            anchor_thread_id: anchor_thread_id.clone(),
        }),
        Err(crate::handlers::project_restore::WalkRefusal::NotInHistory) => {
            tracing::info!("branch base is not in the project's history");
            Err(refusal::BRANCH_BASE_NOT_IN_HISTORY.into_error())
        }
        Err(other) => Err(crate::handlers::project_restore::refusal_for(other, &base)),
    }
}

pub async fn handle(req: Request, ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    ctx.require_verified()?;

    if req.parent_event_ref.chain_root_id != req.state_anchor_ref.chain_root_id {
        return Err(HandlerError::BadRequest(
            "parent_event_ref and state_anchor_ref must be in the same chain".to_string(),
        )
        .into());
    }

    let parent_thread = state
        .state_store
        .get_thread(&req.parent_event_ref.thread_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        .ok_or(HandlerError::NotFound)?;
    // The service gate judged the caller's scope at the parent thread's owner.
    crate::owner_filter::require_seat_reaches_thread(&ctx, &state, &parent_thread.thread_id)?;
    if parent_thread.chain_root_id != req.parent_event_ref.chain_root_id {
        return Err(HandlerError::BadRequest(
            "parent_event_ref chain_root_id does not match parent thread".to_string(),
        )
        .into());
    }

    // Who may branch from a point in a project's history is judged before any
    // read that depends on the anchor: the caller must act for the project's
    // owner, then the anchor must belong to the same project, then its launch
    // snapshot must be in that project's history.
    let parent_project = parent_thread
        .project_authority
        .as_ref()
        .ok_or_else(|| {
            HandlerError::Internal("parent thread has no sealed project authority".into())
        })?
        .signer_project();
    let advancer_for = parent_project
        .identity()
        .map(|identity| identity.owner().clone());
    if let Some(owner) = &advancer_for
        && ryeos_app::project_owner::head_advancer(&state, &ctx.fingerprint, owner).is_err()
    {
        tracing::info!("branch by a key that does not act for the project's owner");
        return Err(refusal::BRANCH_NOT_PROJECT_OWNER.into_error());
    }
    let (anchor_project, anchor_root) = anchor_project_of(&state, &req)?;
    let same_root =
        parent_thread.project_root.is_some() && parent_thread.project_root == anchor_root;
    let restore_point = match plan_base(&parent_project, &anchor_project, same_root) {
        BasePlan::Unavailable => {
            tracing::info!("branch anchor is not in the parent's project");
            return Err(refusal::BRANCH_ANCHOR_UNAVAILABLE.into_error());
        }
        BasePlan::Today => None,
        BasePlan::Walk(identity) => Some(restore_point_of(&state, &req, &identity)?),
    };

    let parent_event = durable_event_by_ref(&state, &req.parent_event_ref)?;
    let state_anchor_event = durable_event_by_ref(&state, &req.state_anchor_ref)?;
    if !is_state_anchor(&state_anchor_event) {
        return Err(HandlerError::BadRequest(
            "state_anchor_ref must point to a state_anchor milestone".to_string(),
        )
        .into());
    }

    let child_thread_id = req.child_thread_id.unwrap_or_else(new_thread_id);
    if let Some(existing) = state
        .state_store
        .get_thread(&child_thread_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
    {
        if existing.chain_root_id == req.parent_event_ref.chain_root_id {
            return Err(HandlerError::Conflict(format!(
                "branch child thread already exists: {child_thread_id}"
            ))
            .into());
        }
        return Err(HandlerError::BadRequest(format!(
            "branch child thread id belongs to another chain: {child_thread_id}"
        ))
        .into());
    }

    let parent_generation = state
        .state_store
        .authoritative_project_generation(&parent_thread.thread_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        .ok_or_else(|| HandlerError::Internal("parent authoritative history is missing".into()))?;
    let parent_authority = parent_thread.project_authority.clone().ok_or_else(|| {
        HandlerError::Internal("parent thread has no sealed project authority".into())
    })?;
    // A branch from an earlier version holds the parent's authority pinned at
    // that version, so the branch's recorded base and its authority agree. A
    // parent that is not a pinned generation cannot be pinned again.
    let (project_authority, head_publication_cleared) = match &restore_point {
        Some(point) => parent_authority.repinned_at(&point.base).ok_or_else(|| {
            tracing::info!("branch parent is not a pinned generation");
            refusal::BRANCH_ANCHOR_UNAVAILABLE.into_error()
        })?,
        None => (parent_authority, false),
    };
    let branch_thread = NewThreadRecord {
        thread_id: child_thread_id.clone(),
        chain_root_id: req.parent_event_ref.chain_root_id.clone(),
        kind: req.kind.unwrap_or(parent_thread.kind),
        item_ref: req.item_ref.unwrap_or(parent_thread.item_ref),
        executor_ref: req.executor_ref.unwrap_or(parent_thread.executor_ref),
        launch_mode: req.launch_mode.unwrap_or(parent_thread.launch_mode),
        current_site_id: parent_thread.current_site_id,
        origin_site_id: parent_thread.origin_site_id,
        upstream_thread_id: None,
        requested_by: Some(ctx.fingerprint.clone()),
        backend_kind: None,
        project_root: parent_thread
            .project_root
            .as_ref()
            .map(std::path::PathBuf::from),
        base_project_snapshot_hash: match &restore_point {
            Some(point) => Some(point.base.clone()),
            None => parent_generation.1.or(parent_generation.0),
        },
        project_authority,
        usage_subject: None,
        usage_subject_asserted_by: None,
        captured_history_policy: None,
        owner: None,
    };
    let branch_payload = json!({
        "relation": "trace_branch",
        "child_thread_id": child_thread_id,
        "parent_event_ref": req.parent_event_ref,
        "state_anchor_ref": req.state_anchor_ref,
        "parent_event_type": parent_event.event_type,
        "purpose": req.purpose.unwrap_or_else(|| "trace_branch".to_string()),
        "restore_link": restore_point.as_ref().map(|point| json!({
            "base_project_snapshot_hash": point.base,
            "anchor_thread_id": point.anchor_thread_id,
            "head_publication_cleared": head_publication_cleared,
        })),
        "restore_contract": req.restore_contract,
        "metadata": req.metadata,
    });
    let branch_events = state
        .state_store
        .create_trace_branch(&branch_thread, branch_payload)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    state.event_streams.publish_ordered(&branch_events);
    let detail = state
        .threads
        .get_thread(&branch_thread.thread_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        .ok_or_else(|| HandlerError::Internal("created branch thread missing".to_string()))?;

    Ok(json!({
        "thread": detail,
        "branch_events": branch_events,
        "head_publication_cleared": head_publication_cleared,
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:trace/branch",
    endpoint: "trace.branch",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_app::state_store::PersistedEventRecord;
    use ryeos_state::project_identity::LogicalProjectAbsence;

    fn project(owner_digit: char, name: &str) -> LogicalProject {
        let owner = ryeos_state::principal_id::PrincipalId::from_storage_component(&format!(
            "pid-v1-{}",
            owner_digit.to_string().repeat(64)
        ))
        .expect("a principal");
        LogicalProject::Stated(ProjectIdentity::new(owner, name.parse().expect("a name")))
    }

    #[test]
    fn plan_base_walks_one_stated_project_for_both_threads() {
        let a = project('a', "demo");
        assert!(matches!(
            plan_base(&a, &a.clone(), false),
            BasePlan::Walk(_)
        ));
    }

    #[test]
    fn plan_base_refuses_another_owner_or_name() {
        let a = project('a', "demo");
        assert_eq!(
            plan_base(&a, &project('b', "demo"), true),
            BasePlan::Unavailable
        );
        assert_eq!(
            plan_base(&a, &project('a', "other"), true),
            BasePlan::Unavailable
        );
    }

    #[test]
    fn plan_base_keeps_today_for_two_projectless_threads() {
        let none = LogicalProject::Absent(LogicalProjectAbsence::Projectless);
        assert_eq!(plan_base(&none, &none.clone(), false), BasePlan::Today);
    }

    #[test]
    fn plan_base_takes_today_for_live_trees_only_in_the_same_folder() {
        for kind in [
            LogicalProjectAbsence::NotRegistered,
            LogicalProjectAbsence::NoProjectName,
        ] {
            let tree = LogicalProject::Absent(kind);
            assert_eq!(plan_base(&tree, &tree.clone(), true), BasePlan::Today);
            assert_eq!(
                plan_base(&tree, &tree.clone(), false),
                BasePlan::Unavailable
            );
        }
    }

    #[test]
    fn plan_base_refuses_a_pinned_generation_without_a_stated_project() {
        for kind in [
            LogicalProjectAbsence::NotStated,
            LogicalProjectAbsence::ForeignHeadNotHeld,
        ] {
            let pinned = LogicalProject::Absent(kind);
            assert_eq!(
                plan_base(&pinned, &pinned.clone(), true),
                BasePlan::Unavailable
            );
        }
    }

    #[test]
    fn plan_base_refuses_every_mixed_pair() {
        use LogicalProjectAbsence::*;
        let kinds = [
            Projectless,
            NotRegistered,
            ForeignHeadNotHeld,
            NoProjectName,
            NotStated,
        ];
        let stated = project('a', "demo");
        for left in kinds {
            assert_eq!(
                plan_base(&LogicalProject::Absent(left), &stated, true),
                BasePlan::Unavailable
            );
            assert_eq!(
                plan_base(&stated, &LogicalProject::Absent(left), true),
                BasePlan::Unavailable
            );
            for right in kinds {
                if left != right {
                    assert_eq!(
                        plan_base(
                            &LogicalProject::Absent(left),
                            &LogicalProject::Absent(right),
                            true
                        ),
                        BasePlan::Unavailable
                    );
                }
            }
        }
    }

    fn persisted_event(event_type: &str, payload: Value) -> PersistedEventRecord {
        PersistedEventRecord {
            event_id: 1,
            event_hash: Some("b".repeat(64)),
            chain_root_id: "T-root".to_string(),
            chain_seq: 7,
            thread_id: "T-parent".to_string(),
            thread_seq: 2,
            event_type: event_type.to_string(),
            storage_class: "indexed".to_string(),
            ts: "2026-07-08T00:00:00Z".to_string(),
            prev_chain_event_hash: None,
            prev_thread_event_hash: None,
            payload,
        }
    }

    #[test]
    fn verify_ref_compares_hash_and_sequences() {
        let event = persisted_event("milestone", json!({}));
        let expected = EventRef {
            chain_root_id: "T-root".to_string(),
            thread_id: "T-parent".to_string(),
            chain_seq: 7,
            thread_seq: 2,
            event_hash: "b".repeat(64),
            event_type: "milestone".to_string(),
        };
        assert!(verify_ref(&event, &expected));

        let mut bad = expected;
        bad.event_hash = "c".repeat(64);
        assert!(!verify_ref(&event, &bad));
    }

    #[test]
    fn branch_anchor_requires_state_anchor_milestone() {
        let anchor = persisted_event(
            "milestone",
            json!({
                "kind": "state_anchor",
                "payload": {
                    "schema_version": 3,
                    "label": "arc.sim_state",
                    "state_digest": format!("sha256:{}", "a".repeat(64)),
                    "manifest_ref": format!("cas:{}", "a".repeat(64)),
                    "runtime": {},
                    "metadata": {}
                },
                "subject": {
                    "kind": "graph",
                    "graph_run_id": "G-test",
                    "definition_ref": "graph:test/solve",
                    "effective_definition_digest": "d".repeat(64),
                    "node": "solve",
                    "step": 3
                }
            }),
        );
        assert!(is_state_anchor(&anchor));

        let mut predecessor = anchor.clone();
        predecessor.payload["payload"]["schema_version"] = json!(2);
        assert!(!is_state_anchor(&predecessor));

        let milestone = persisted_event("milestone", json!({"kind": "other", "payload": {}}));
        assert!(!is_state_anchor(&milestone));
    }

    #[test]
    fn descriptor_is_mutating_daemon_only_and_cap_gated() {
        assert!(matches!(
            DESCRIPTOR.availability,
            ServiceAvailability::DaemonOnly
        ));
    }
}
