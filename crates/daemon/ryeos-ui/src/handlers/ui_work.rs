//! Principal-scoped logical-work projection for ryeos UI.
//!
//! This is a bounded read adapter over existing thread and chain authority.
//! It groups continuation placements by `chain_root_id`; it neither stores a
//! second work state nor guesses approval, candidate, readiness, or action
//! state from unrelated records.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;

use ryeos_api::registry::ServiceDescriptor;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 500;
const MAX_SOURCE_THREADS: usize = 2_000;
const MAX_CANDIDATE_CHANGES: usize = 2_000;
const MAX_CANDIDATE_CHANGE_BYTES: usize = 160 * 1024;

fn unavailable_candidate(state: &'static str, reason: &'static str) -> Value {
    serde_json::json!({
        "schema_version":"ryeos.ui.work_candidate.v1",
        "availability":[{"state":state,"reason":reason}],
        "candidates":[],
        "change_summary":[],
        "changes":[],
    })
}

#[derive(Debug, Serialize)]
struct WorkCoordinate {
    chain_root_id: String,
}

#[derive(Debug, Serialize)]
struct WorkPlacement {
    thread_id: String,
    origin_site_id: String,
    current_site_id: String,
}

#[derive(Debug, Serialize)]
struct WorkPhase {
    /// Presentation category the attention config assigns to the retained
    /// thread status. `state_code` below always preserves the original domain
    /// value.
    category: String,
    state_code: String,
}

#[derive(Debug, Serialize)]
struct WorkSummary {
    schema_version: &'static str,
    coordinate: WorkCoordinate,
    owner_principal_id: String,
    project: Option<ryeos_app::thread_lifecycle::ProjectSummary>,
    item_ref: String,
    kind: String,
    placement: WorkPlacement,
    phase: WorkPhase,
    observed_at: String,
    placement_count: usize,
    attention: Vec<String>,
    attention_count: usize,
}

pub async fn handle(params: Value, ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    let caller = crate::seat_auth::require_seat_caller(&ctx, &state)?;
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .map(|value| value as usize)
        .unwrap_or(DEFAULT_LIMIT)
        .clamp(1, MAX_LIMIT);
    let project_root = match params.get("project").and_then(Value::as_str) {
        Some("current") => caller.project_query_identity()?,
        _ => None,
    };
    let identity = caller.require_identity(&state)?;
    let list_owner = caller.list_owner(&state)?;
    let filter = ryeos_app::thread_lifecycle::ThreadListFilter {
        owner: list_owner.clone(),
        project_roots: project_root.clone().map(|root| vec![root]),
        // A seat is the UI's own session thread, not work.
        exclude_kinds: vec![crate::handlers::ui_seat::seat_kind(&state)?],
        ..Default::default()
    };
    let threads = state.threads.list_thread_views_query(
        MAX_SOURCE_THREADS,
        &filter,
        ryeos_app::thread_lifecycle::ThreadSort::Newest,
    )?;
    let config = crate::handlers::ui_attention::load_config(&state)?;
    let mut attention_by_chain = BTreeMap::<String, BTreeSet<String>>::new();
    for item in crate::handlers::ui_attention::collect(
        &state,
        &config,
        &identity,
        None,
        MAX_SOURCE_THREADS,
    )? {
        if let (Some(chain_root_id), Some(kind)) = (
            item["subject"]["chain_root_id"].as_str(),
            item["kind"].as_str(),
        ) {
            attention_by_chain
                .entry(chain_root_id.to_owned())
                .or_default()
                .insert(kind.to_owned());
        }
    }

    let chain_roots = threads
        .into_iter()
        .map(|thread| thread.item.chain_root_id)
        .collect::<BTreeSet<_>>();
    let mut work = Vec::new();
    for chain_root_id in chain_roots {
        let placements = state.threads.continuation_lineage(&chain_root_id)?;
        let head = placements
            .last()
            .context("continuation lineage unexpectedly has no head")?;
        // A list across every owner names each chain's own owner, read from
        // its signed subject; a chain owned by no identity is in no list.
        let owner_principal_id = match &list_owner {
            Some(owner) => owner.to_string(),
            None => match state
                .state_store
                .authoritative_thread_subjects(&[chain_root_id.as_str()])?
                .pop()
                .flatten()
                .and_then(|subject| subject.owner)
            {
                Some(owner) => owner.to_string(),
                None => continue,
            },
        };
        if let Some(project_root) = project_root.as_ref()
            && !placements
                .iter()
                .any(|placement| placement.thread.project_root.as_deref() == project_root.to_str())
        {
            continue;
        }
        let attention = attention_by_chain
            .remove(&chain_root_id)
            .unwrap_or_default()
            .into_iter()
            .collect::<Vec<_>>();
        let attention_count = attention.len();
        work.push(WorkSummary {
            schema_version: "ryeos.ui.work_summary.v1",
            coordinate: WorkCoordinate { chain_root_id },
            owner_principal_id,
            project: head.project.clone(),
            item_ref: head.thread.item_ref.clone(),
            kind: head.thread.kind.clone(),
            placement: WorkPlacement {
                thread_id: head.thread.thread_id.clone(),
                origin_site_id: head.thread.origin_site_id.clone(),
                current_site_id: head.thread.current_site_id.clone(),
            },
            phase: WorkPhase {
                category: config.phase_category(&head.thread.status).to_owned(),
                state_code: head.thread.status.clone(),
            },
            observed_at: head.thread.updated_at.clone(),
            placement_count: placements.len(),
            attention,
            attention_count,
        });
    }
    work.sort_by(|left, right| {
        right.observed_at.cmp(&left.observed_at).then_with(|| {
            left.coordinate
                .chain_root_id
                .cmp(&right.coordinate.chain_root_id)
        })
    });
    work.truncate(limit);

    Ok(serde_json::json!({
        "schema_version": "ryeos.ui.work_list.v1",
        "work": work,
        "next_cursor": null,
    }))
}

/// The principal's attention queue: one list of items with one shape, drawn
/// from the sources the signed attention config selects.
pub async fn handle_attention(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let caller = crate::seat_auth::require_seat_caller(&ctx, &state)?;
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .map(|value| value as usize)
        .unwrap_or(DEFAULT_LIMIT)
        .clamp(1, MAX_LIMIT);
    let project_root = match params.get("project").and_then(Value::as_str) {
        Some("current") => caller.project_query_identity()?,
        _ => None,
    };
    let identity = caller.require_identity(&state)?;
    let config = crate::handlers::ui_attention::load_config(&state)?;
    // Count the whole queue, then return only a page of it, so the bars and
    // the list can never disagree about what is raised.
    let raised = crate::handlers::ui_attention::collect_unacknowledged(
        &state,
        &config,
        &identity,
        project_root.as_deref(),
        MAX_LIMIT,
    )?;
    let truncated = raised.truncated;
    let mut attention = raised.items;
    let counts = crate::handlers::ui_attention::counts(&config, &attention);
    attention.truncate(limit);
    let running = crate::handlers::ui_attention::running(
        &state,
        &config,
        &identity,
        project_root.as_deref(),
        limit,
    )?;
    Ok(serde_json::json!({
        "schema_version":"ryeos.ui.attention.v3",
        "attention":attention,
        "counts":counts,
        "running":running,
        "truncated":truncated,
        "next_cursor":null,
    }))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AcknowledgeRequest {
    /// The attention item's id. The service finds the item in the caller's own
    /// queue; a caller names no chain, thread or principal.
    item_id: String,
}

/// Acknowledge one attention item: hide it from the principal's queue until it
/// has new activity. A triage act, not a decision about the underlying work.
pub async fn handle_acknowledge(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let caller = crate::seat_auth::require_seat_caller(&ctx, &state)?;
    let request: AcknowledgeRequest = ryeos_app::handler_error::parse_request(params)?;
    if request.item_id.is_empty() || request.item_id.len() > 512 {
        return Err(ryeos_app::handler_error::HandlerError::BadRequest(
            "item_id is required".into(),
        )
        .into());
    }
    // The acknowledgement is recorded for the identity; a node that cannot
    // resolve owners answers 503 before anything is appended.
    let identity = caller.require_identity(&state)?;
    let config = crate::handlers::ui_attention::load_config(&state)?;
    Ok(crate::handlers::ui_attention::acknowledge(
        &state,
        &config,
        &identity,
        &request.item_id,
    )?)
}

pub async fn handle_approval_history(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let caller = crate::seat_auth::require_seat_caller(&ctx, &state)?;
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .map(|value| value as usize)
        .unwrap_or(DEFAULT_LIMIT)
        .clamp(1, MAX_LIMIT);
    let project_root = match params.get("project").and_then(Value::as_str) {
        Some("current") => caller.project_query_identity()?,
        _ => None,
    };
    // The history store reads one owner's page: the caller's own identity,
    // whatever scope admitted the call.
    let identity = caller.require_identity(&state)?;
    let cursor = match params.get("cursor") {
        None | Some(Value::Null) => ryeos_app::state_store::ApprovalHistoryCursor::default(),
        Some(Value::String(text)) => serde_json::from_str(text).map_err(|_| {
            ryeos_app::handler_error::HandlerError::BadRequest(
                "cursor is not a history cursor".into(),
            )
        })?,
        Some(_) => {
            return Err(ryeos_app::handler_error::HandlerError::BadRequest(
                "cursor is not a history cursor".into(),
            )
            .into());
        }
    };
    // The caller's own threads, newest first; a page of them is read per call.
    let scope = ryeos_app::thread_lifecycle::ThreadListFilter {
        owner: Some(identity),
        project_roots: project_root.map(|root| vec![root]),
        exclude_kinds: vec![crate::handlers::ui_seat::seat_kind(&state)?],
        ..Default::default()
    };
    let (page, next_cursor) = state
        .state_store
        .dedicated_session_approval_history(&scope, limit, &cursor)
        .map_err(|error| {
            if error
                .downcast_ref::<ryeos_app::state_store::InvalidApprovalHistoryCursor>()
                .is_some()
            {
                anyhow::Error::from(ryeos_app::handler_error::HandlerError::BadRequest(
                    "cursor is not a history cursor".into(),
                ))
            } else {
                error
            }
        })?;
    let history = page
        .into_iter()
        .map(|entry| {
            let mut public = ryeos_app::dedicated_session_service::public_approval_authority(
                &entry.requested_authority,
            );
            if !ryeos_app::dedicated_session_service::approval_accept_ceiling(
                &state,
                &entry.placement_thread_id,
                &entry.operation_class,
                &entry.requested_authority,
            ) {
                public["accept_allowed"] = serde_json::Value::Bool(false);
            }
            serde_json::json!({
                "schema_version":"ryeos.ui.approval_history_item.v1",
                "kind":"worker_approval",
                "chain_root_id":entry.chain_root_id,
                "placement_thread_id":entry.placement_thread_id,
                "approval_id":entry.approval_id,
                "worker_boot_epoch":entry.worker_boot_epoch,
                "request_digest":entry.request_digest,
                "option_set_digest":entry.option_set_digest,
                "operation_class":entry.operation_class,
                "requested_authority":public,
                "state":entry.state,
                "decision":entry.decision,
                "decision_principal":entry.decision_principal,
                "created_at_ms":entry.created_at_ms,
                "resolved_at_ms":entry.resolved_at_ms,
                "delivery_settled_at_ms":entry.delivery_settled_at_ms,
            })
        })
        .collect::<Vec<_>>();
    Ok(serde_json::json!({
        "schema_version":"ryeos.ui.approval_history.v1",
        "history":history,
        "next_cursor":next_cursor.map(|next| serde_json::to_string(&next)).transpose()?,
    }))
}

/// Read-only candidate evidence for one exact hosted-work placement. This is
/// a projection of the dedicated-session owner; it neither decides readiness
/// nor turns a completed model turn into a successful candidate.
pub async fn handle_candidate(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let caller = crate::seat_auth::require_seat_caller(&ctx, &state)?;
    let placement_thread_id = params
        .get("thread_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ryeos_app::handler_error::HandlerError::BadRequest("thread_id is required".into())
        })?;
    let subjects = crate::thread_authorization::authorize_exact_thread_subjects(
        &ctx,
        &state,
        &caller,
        &[placement_thread_id],
    )?;
    let authorized_base_snapshot_hash = match &subjects[0].project_authority {
        ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            base_snapshot_hash,
            ..
        } => Some(base_snapshot_hash.as_str()),
        _ => None,
    };
    let Some(session) = state.state_store.dedicated_session(placement_thread_id)? else {
        return Ok(unavailable_candidate(
            "unavailable",
            "not_dedicated_session",
        ));
    };
    let Some(candidate_snapshot_hash) = session.candidate_snapshot_hash.as_deref() else {
        return Ok(unavailable_candidate("pending", "candidate_not_captured"));
    };
    let workspace = state
        .state_store
        .execution_workspace(&session.workspace_id)?
        .context("retained candidate workspace journal is missing")?;
    if authorized_base_snapshot_hash != Some(workspace.base_snapshot.as_str()) {
        anyhow::bail!("retained candidate workspace base contradicts thread authority");
    }
    let base_snapshot_hash = workspace.base_snapshot.as_str();
    let evaluation = session.candidate_evaluation.as_ref();
    let changes = candidate_changes(
        &state,
        base_snapshot_hash,
        candidate_snapshot_hash,
        MAX_CANDIDATE_CHANGES,
    )?;
    let change_files = changes
        .get("files")
        .cloned()
        .unwrap_or_else(|| serde_json::json!([]));
    let mut change_summary = changes;
    if let Some(summary) = change_summary.as_object_mut() {
        summary.remove("files");
    }
    let completion = session.completion_fence.as_ref().map(|fence| {
        serde_json::json!({
            "placement_thread_id":fence.placement_thread_id,
            "worker_boot_epoch":fence.worker_boot_epoch,
            "turn_id":fence.turn_id,
            "command_sequence":fence.command_sequence,
            "request_digest":fence.request_digest,
            "completion_operation_id":fence.completion_operation_id,
        })
    });
    let candidate = serde_json::json!({
        "schema_version":"ryeos.ui.work_candidate_item.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "state":session.state,
        "candidate_disposition":session.candidate_disposition.as_str(),
        "candidate_snapshot_hash":candidate_snapshot_hash,
        "base_snapshot_hash":base_snapshot_hash,
        "candidate_validation_hash":session.candidate_validation_hash,
        "candidate_evaluation_hash":session.candidate_evaluation_hash,
        "evaluation_accepted":evaluation.and_then(|value| value.pointer("/result/accepted")),
        "evaluator_item_ref":evaluation.and_then(|value| value.pointer("/evaluator/item_ref")),
        "evaluator_definition_digest":evaluation.and_then(|value| value.pointer("/evaluator/effective_definition_digest")),
        "evaluator_result_digest":evaluation.and_then(|value| value.pointer("/result/result_digest")),
        "evaluator_evidence_scope":evaluation.and_then(|value| value.pointer("/result/evidence_scope")),
        "publication_result":session.publication_result,
        "terminal_reason":session.terminal_reason,
        "completion":completion,
    });
    Ok(serde_json::json!({
        "schema_version":"ryeos.ui.work_candidate.v1",
        "availability":[{"state":"available","reason":"candidate_retained"}],
        "candidates":[candidate],
        "change_summary":change_summary,
        "changes":change_files,
    }))
}

fn candidate_changes(
    state: &AppState,
    base_snapshot_hash: &str,
    candidate_snapshot_hash: &str,
    limit: usize,
) -> Result<Value> {
    let cas_read = state.acquire_cas_read()?;
    let base = ryeos_state::project_materialization::load_project_snapshot_bounded(
        cas_read.cas(),
        base_snapshot_hash,
    )?
    .context("retained candidate base snapshot is missing")?;
    let candidate = ryeos_state::project_materialization::load_project_snapshot_bounded(
        cas_read.cas(),
        candidate_snapshot_hash,
    )?
    .context("retained candidate snapshot is missing")?;
    let base_tree = ryeos_state::project_materialization::load_project_tree_bounded(
        cas_read.cas(),
        &base.project_tree_hash,
    )?
    .context("retained candidate base tree is missing")?;
    let candidate_tree = ryeos_state::project_materialization::load_project_tree_bounded(
        cas_read.cas(),
        &candidate.project_tree_hash,
    )?
    .context("retained candidate tree is missing")?;

    candidate_tree_changes(&base_tree, &candidate_tree, limit)
}

fn candidate_tree_changes(
    base_tree: &ryeos_state::objects::ProjectTree,
    candidate_tree: &ryeos_state::objects::ProjectTree,
    limit: usize,
) -> Result<Value> {
    let paths = base_tree
        .files
        .keys()
        .chain(candidate_tree.files.keys())
        .collect::<BTreeSet<_>>();
    let mut total = 0usize;
    let mut files = Vec::new();
    let mut retained_bytes = 0usize;
    for path in paths {
        let base_file_hash = base_tree.files.get(path);
        let candidate_file_hash = candidate_tree.files.get(path);
        let change = match (base_file_hash, candidate_file_hash) {
            (None, Some(_)) => "added",
            (Some(_), None) => "deleted",
            (Some(base), Some(candidate)) if base != candidate => "modified",
            _ => continue,
        };
        total += 1;
        let entry = serde_json::json!({
            "path":path,
            "change":change,
            "base_file_hash":base_file_hash,
            "candidate_file_hash":candidate_file_hash,
        });
        let entry_bytes = lillux::canonical_json(&entry)?.len();
        if files.len() < limit
            && retained_bytes.saturating_add(entry_bytes) <= MAX_CANDIDATE_CHANGE_BYTES
        {
            retained_bytes += entry_bytes;
            files.push(entry);
        }
    }
    Ok(serde_json::json!({
        "schema_version":"ryeos.ui.candidate_changes.v1",
        "state":"available",
        "total":total,
        "truncated":total > files.len(),
        "files":files,
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:ui/ryeos-ui/work/list",
    endpoint: "ui.ryeos.work.list",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, proof, state| {
        Box::pin(async move {
            super::own_records::require_reaches_caller(&ctx, &proof, &state)?;
            handle(params, ctx, state).await
        })
    },
};

pub const ATTENTION_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:ui/ryeos-ui/work/attention",
    endpoint: "ui.ryeos.work.attention",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, proof, state| {
        Box::pin(async move {
            super::own_records::require_reaches_caller(&ctx, &proof, &state)?;
            handle_attention(params, ctx, state).await
        })
    },
};

pub const ACKNOWLEDGE_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:ui/ryeos-ui/work/acknowledge",
    endpoint: "ui.ryeos.work.acknowledge",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, proof, state| {
        Box::pin(async move {
            super::own_records::require_reaches_caller(&ctx, &proof, &state)?;
            handle_acknowledge(params, ctx, state).await
        })
    },
};

pub const APPROVAL_HISTORY_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:ui/ryeos-ui/work/approval-history",
    endpoint: "ui.ryeos.work.approval-history",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, proof, state| {
        Box::pin(async move {
            super::own_records::require_reaches_caller(&ctx, &proof, &state)?;
            handle_approval_history(params, ctx, state).await
        })
    },
};

pub const CANDIDATE_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:ui/ryeos-ui/work/candidate",
    endpoint: "ui.ryeos.work.candidate",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move { handle_candidate(params, ctx, state).await })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_candidate_states_are_explicit_and_empty() {
        let unavailable = unavailable_candidate("unavailable", "not_dedicated_session");
        assert_eq!(unavailable["availability"][0]["state"], "unavailable");
        assert_eq!(
            unavailable["availability"][0]["reason"],
            "not_dedicated_session"
        );
        assert_eq!(unavailable["candidates"], serde_json::json!([]));

        let pending = unavailable_candidate("pending", "candidate_not_captured");
        assert_eq!(pending["availability"][0]["state"], "pending");
        assert_eq!(
            pending["availability"][0]["reason"],
            "candidate_not_captured"
        );
    }

    #[test]
    fn candidate_tree_changes_are_sorted_bounded_and_exact() {
        let base_tree = ryeos_state::objects::ProjectTree {
            files: BTreeMap::from([
                ("deleted.txt".to_owned(), "1".repeat(64)),
                ("modified.txt".to_owned(), "2".repeat(64)),
                ("same.txt".to_owned(), "3".repeat(64)),
            ]),
        };
        let candidate_tree = ryeos_state::objects::ProjectTree {
            files: BTreeMap::from([
                ("added.txt".to_owned(), "4".repeat(64)),
                ("modified.txt".to_owned(), "5".repeat(64)),
                ("same.txt".to_owned(), "3".repeat(64)),
            ]),
        };

        let changes = candidate_tree_changes(&base_tree, &candidate_tree, 2).unwrap();
        assert_eq!(changes["state"], "available");
        assert_eq!(changes["total"], 3);
        assert_eq!(changes["truncated"], true);
        assert_eq!(changes["files"][0]["path"], "added.txt");
        assert_eq!(changes["files"][0]["change"], "added");
        assert_eq!(changes["files"][1]["path"], "deleted.txt");
        assert_eq!(changes["files"][1]["change"], "deleted");
    }
}
