//! Meaning-blind owner-authorized access to one attached exclusive session.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, Weak};

use anyhow::Result;
use base64::Engine as _;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::dedicated_session_service::{
    CANDIDATE_PUBLICATION_SUPERSEDED_EVENT, CandidatePublicationAuthority,
    candidate_publication_operation_id, candidate_publication_reservation_payload,
    candidate_publication_result_payload, candidate_publication_superseded_payload,
    verify_candidate_publication_reservation, verify_candidate_publication_result,
    verify_candidate_publication_superseded,
};
use ryeos_app::persistent_session::ExclusiveRetirementOutcome;
use ryeos_app::state::AppState;
use ryeos_app::worker_handoff::WORKER_SESSION_HANDOFF_PEER_CALL_TIMEOUT;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_state::refs::ProjectHeadAdvanceRefusal;

const MAX_HANDOFF_TERMINAL_ATTESTATION_BYTES: usize = 512 * 1024;

fn disposition_operation_lock(placement_thread_id: &str) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<std::sync::Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>> =
        OnceLock::new();
    let mut locks = LOCKS
        .get_or_init(Default::default)
        .lock()
        .expect("candidate disposition lock poisoned");
    locks.retain(|_, lock| lock.strong_count() != 0);
    if let Some(lock) = locks.get(placement_thread_id).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(placement_thread_id.to_owned(), Arc::downgrade(&lock));
    lock
}

fn approval_delivery_lock(placement_thread_id: &str) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<std::sync::Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>> =
        OnceLock::new();
    let mut locks = LOCKS
        .get_or_init(Default::default)
        .lock()
        .expect("approval delivery lock map poisoned");
    locks.retain(|_, lock| lock.strong_count() != 0);
    if let Some(lock) = locks.get(placement_thread_id).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(placement_thread_id.to_owned(), Arc::downgrade(&lock));
    lock
}

struct CandidateEvaluationLaunchGuard {
    state: AppState,
    reserved_thread_id: String,
    armed: bool,
}

impl Drop for CandidateEvaluationLaunchGuard {
    fn drop(&mut self) {
        if self.armed
            && let Err(error) = self
                .state
                .state_store
                .settle_launch_planning_admission_exit(&self.reserved_thread_id)
        {
            tracing::error!(
                thread_id = %self.reserved_thread_id,
                error = %error,
                "failed to settle candidate-evaluator launch admission"
            );
        }
    }
}

fn exact_reaped_source_worker_authority(
    source_placement_thread_id: &str,
    retained_boot_epoch: Option<u64>,
    worker_placement_thread_id: &str,
    worker_boot_epoch: u64,
    worker_state: ryeos_app::runtime_db::WorkerProcessState,
    cleanup_state: &str,
) -> bool {
    retained_boot_epoch.is_some_and(|retained| retained == worker_boot_epoch)
        && worker_placement_thread_id == source_placement_thread_id
        && worker_state == ryeos_app::runtime_db::WorkerProcessState::Dead
        && cleanup_state == "reaped"
}

fn find_authoritative_approval_delivery_settlement(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    approval: &ryeos_app::runtime_db::DedicatedSessionApprovalRecord,
    reservation_token: &str,
    decision_digest: &str,
) -> Result<Option<String>, HandlerError> {
    let operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_approval_delivery_fact.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "approval_id":approval.approval_id,
        "reservation_token":reservation_token,
        "stage":"delivery_settled",
    }))
    .map_err(internal)?;
    let fact = ryeos_app::authoritative_root_fact::lookup(
        state,
        &session.placement_thread_id,
        "hosted_approval.delivery_settled",
        &operation_id,
    )
    .map_err(internal)?;
    if fact.count > 1 {
        return Err(internal(
            "approval settlement operation is duplicated in the root chain",
        ));
    }
    let Some(payload) = fact.payload else {
        return if fact.count == 0 {
            Ok(None)
        } else {
            Err(internal(
                "approval settlement testimony exceeds the bounded replay cache payload",
            ))
        };
    };
    let exact = payload.get("schema").and_then(Value::as_u64) == Some(1)
        && payload.get("operation_id").and_then(Value::as_str) == Some(operation_id.as_str())
        && payload.get("chain_root_id").and_then(Value::as_str)
            == Some(session.chain_root_id.as_str())
        && payload.get("placement_thread_id").and_then(Value::as_str)
            == Some(session.placement_thread_id.as_str())
        && payload.get("approval_id").and_then(Value::as_str)
            == Some(approval.approval_id.as_str())
        && payload.get("worker_boot_epoch").and_then(Value::as_u64)
            == Some(approval.worker_boot_epoch)
        && payload.get("request_digest").and_then(Value::as_str)
            == Some(approval.request_digest.as_str())
        && payload.get("reservation_token").and_then(Value::as_str) == Some(reservation_token)
        && payload.get("decision_digest").and_then(Value::as_str) == Some(decision_digest);
    if !exact {
        return Err(internal(
            "approval settlement operation id is bound to contradictory root testimony",
        ));
    }
    payload
        .get("delivery_digest")
        .and_then(Value::as_str)
        .filter(|digest| lillux::valid_hash(digest))
        .map(str::to_owned)
        .map(Some)
        .ok_or_else(|| internal("approval settlement fact has no valid delivery digest"))
}

fn owned_session(
    state: &AppState,
    ctx: &HandlerContext,
    chain_root_id: &str,
) -> Result<ryeos_app::state_store::DedicatedSessionRecord, HandlerError> {
    // Initial hosted execution is deliberately a single configured-operator
    // trust domain. Enforce that predicate before lookup so discovery and
    // timing do not turn owner rows into an accidental multi-tenant boundary.
    ryeos_app::operator_authority::require_admitted_operator(state, ctx)
        .map_err(|_| HandlerError::Forbidden("admitted operator required".into()))?;
    let placement_thread_id = state
        .state_store
        .current_chain_placement_thread_id(chain_root_id)
        .map_err(internal)?
        .ok_or(HandlerError::NotFound)?;
    let session = state
        .state_store
        .dedicated_session(&placement_thread_id)
        .map_err(internal)?
        .ok_or(HandlerError::NotFound)?;
    if session.chain_root_id != chain_root_id {
        return Err(internal(
            "hosted execution projection contradicts its authoritative chain",
        ));
    }
    ctx.require_owner(Some(&session.owner_principal))?;
    Ok(session)
}

fn owned_session_placement(
    state: &AppState,
    ctx: &HandlerContext,
    chain_root_id: &str,
    placement_thread_id: &str,
) -> Result<ryeos_app::state_store::DedicatedSessionRecord, HandlerError> {
    ryeos_app::operator_authority::require_admitted_operator(state, ctx)
        .map_err(|_| HandlerError::Forbidden("admitted operator required".into()))?;
    let thread = state
        .state_store
        .get_thread(placement_thread_id)
        .map_err(internal)?
        .ok_or(HandlerError::NotFound)?;
    let session = state
        .state_store
        .dedicated_session(placement_thread_id)
        .map_err(internal)?
        .ok_or(HandlerError::NotFound)?;
    if thread.chain_root_id != chain_root_id
        || session.chain_root_id != chain_root_id
        || session.placement_thread_id != placement_thread_id
    {
        return Err(HandlerError::NotFound);
    }
    ctx.require_owner(Some(&session.owner_principal))?;
    Ok(session)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusRequest {
    chain_root_id: String,
}

async fn status(
    req: StatusRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    ryeos_app::operator_authority::require_admitted_operator(&state, &ctx)
        .map_err(|_| HandlerError::Forbidden("admitted operator required".into()))?;
    let session = state
        .state_store
        .current_chain_placement_thread_id(&req.chain_root_id)
        .map_err(internal)?
        .map(|placement_thread_id| {
            state
                .state_store
                .dedicated_session(&placement_thread_id)
                .map_err(internal)
        })
        .transpose()?
        .flatten();
    if let Some(session) = &session {
        if session.chain_root_id != req.chain_root_id {
            return Err(internal(
                "hosted execution projection contradicts its authoritative chain",
            ));
        }
        ctx.require_owner(Some(&session.owner_principal))?;
    }
    let handoff = state
        .state_store
        .with_state_db(|db| latest_handoff_job_for_chain(db, &req.chain_root_id))
        .map_err(internal)?;
    if let Some((_job, operation)) = &handoff {
        ctx.require_owner(Some(&operation.owner_principal))?;
    }
    if session.is_none() && handoff.is_none() {
        return Err(HandlerError::NotFound);
    }

    // Preserve the established attached-session projection shape. During the
    // post-cut/pre-attachment interval there is deliberately no session row;
    // expose that absence alongside the durable handoff operation instead of
    // returning a false 404 or synthesizing session state.
    let mut result = match session {
        Some(session) => serde_json::to_value(session).map_err(internal)?,
        None => json!({
            "chain_root_id":req.chain_root_id,
            "session_projection":Value::Null,
        }),
    };
    result["handoff"] = match handoff {
        Some((job, operation)) => {
            handoff_status_value(Some(&state), job, operation).map_err(internal)?
        }
        None => Value::Null,
    };
    Ok(result)
}

/// The owner's head of a pinned source, keyed by the name its base generation
/// declares. A pinned source's checkout is a session workspace that is gone
/// by integration and publication, and the base is exactly what it held. The
/// owner is the principal the node resolves the session owner's key to.
fn owner_base_head_key(
    state: &AppState,
    owner_key: &str,
    base_snapshot_hash: &str,
) -> Result<ryeos_state::project_identity::ProjectHeadKey, HandlerError> {
    let authority = state
        .state_store
        .pinned_state_authority()
        .map_err(internal)?;
    let _guard = authority.acquire_shared_guard().map_err(internal)?;
    let cas = authority.cas_store().map_err(internal)?;
    let snapshot = cas
        .get_object(base_snapshot_hash)
        .map_err(internal)?
        .ok_or_else(|| internal(format!("base snapshot {base_snapshot_hash} is missing")))?;
    let snapshot =
        ryeos_state::objects::ProjectSnapshot::from_value(&snapshot).map_err(internal)?;
    let tree = cas
        .get_object(&snapshot.project_tree_hash)
        .map_err(internal)?
        .ok_or_else(|| {
            internal(format!(
                "project tree {} is missing",
                snapshot.project_tree_hash
            ))
        })?;
    let tree = ryeos_state::objects::ProjectTree::from_value(&tree).map_err(internal)?;
    let name = ryeos_state::project_identity::ProjectDeclaration::declared_name_in_tree(&cas, &tree)
        .map_err(internal)?
        .ok_or_else(|| {
            HandlerError::BadRequest(format!(
                "project_manifest_missing: base {base_snapshot_hash} has no {}; a project's name is the `name:` of its manifest",
                ryeos_state::project_identity::PROJECT_DECLARATION_PATH
            ))
        })?;
    let owner = ryeos_app::project_owner::owner_principal(state, owner_key).map_err(internal)?;
    Ok(ryeos_state::project_identity::ProjectHeadKey::owned_by(
        &owner, &name,
    ))
}

/// Refusal code for an evaluator whose launch ancestry reaches the session
/// whose candidate it judges. Qualification, integration and publication
/// (which re-prove the retained evaluator every time) all refuse with it.
const EVALUATOR_LINEAGE_REACHES_SOURCE_SESSION: &str = "evaluator_lineage_reaches_source_session";

/// Refuse an evaluator that was launched from inside the session it judges, at
/// any depth: its origin chain is read from its sealed capsule (never from a
/// runtime claim) and walked up the dispatch links; reaching the source
/// session's chain refuses. An ancestry that cannot be resolved refuses too.
fn require_evaluator_outside_session_lineage(
    state: &AppState,
    evaluator_capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
    source_chain_root_id: &str,
) -> Result<(), HandlerError> {
    match state
        .state_store
        .sealed_origin_reaches_chain(evaluator_capsule, source_chain_root_id)
    {
        Ok(false) => Ok(()),
        Ok(true) => Err(HandlerError::Conflict(format!(
            "{EVALUATOR_LINEAGE_REACHES_SOURCE_SESSION}: the evaluator was launched from inside the session whose candidate it judges"
        ))),
        Err(error) => Err(HandlerError::Conflict(format!(
            "{EVALUATOR_LINEAGE_REACHES_SOURCE_SESSION}: the evaluator's launch ancestry could not be resolved: {error:#}"
        ))),
    }
}

/// A pinned generation that sealed an owner+name identity at admission must
/// name exactly the head integration and publication target. `Absent` seals
/// nothing and is allowed: the head comes from the base and the fresh owner.
fn require_sealed_identity_matches(
    signer_project: &ryeos_state::project_identity::LogicalProject,
    head: &ryeos_state::project_identity::ProjectHeadKey,
) -> Result<(), HandlerError> {
    let Some(sealed) = signer_project.identity() else {
        return Ok(());
    };
    if ryeos_state::project_identity::ProjectHeadKey::for_project(sealed) == *head {
        return Ok(());
    }
    Err(HandlerError::Conflict(format!(
        "candidate_project_identity_mismatch: the generation sealed project {sealed}, which is not the owner's head this candidate targets"
    )))
}

/// Whether a hosted session's pinned terminal publication is consistent with
/// its recorded disposition. A pin that carries a HEAD destination must name
/// the owner, the target project and the base snapshot exactly, whichever
/// disposition the session has: the destination is admitted authority, and a
/// bounded (review) session may carry one because launch admits it, even though
/// it never publishes through it. An interactive session needs the destination
/// to be publishable at all, so it cannot carry a bare retained result.
fn candidate_publication_pairing_matches(
    disposition: &ryeos_app::runtime_db::DedicatedCandidateDisposition,
    terminal_publication: &ryeos_state::objects::PinnedTerminalPublication,
    expected_head: &ryeos_state::project_identity::ProjectHeadKey,
    base_snapshot_hash: &str,
) -> anyhow::Result<bool> {
    use ryeos_app::runtime_db::DedicatedCandidateDisposition::{OwnerDecision, RetainedForReview};
    use ryeos_state::objects::PinnedTerminalPublication::{RetainCurrentHead, RetainResult};
    Ok(match (disposition, terminal_publication) {
        (
            OwnerDecision | RetainedForReview,
            RetainCurrentHead {
                owner_component: principal_key,
                project_hash,
                expected_hash,
            },
        ) => {
            *principal_key == expected_head.owner_component()
                && project_hash.as_str() == expected_head.name_hash()
                && expected_hash == base_snapshot_hash
        }
        (RetainedForReview, RetainResult) => true,
        _ => false,
    })
}

async fn candidate_result(
    req: ryeos_app::hosted_candidate_result::HostedCandidateResultRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    req.validate()
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    ryeos_node_runtime::identity::validate_forwarding_origin_assertion(
        Some(&req.source_site_id),
        ctx.authorized_key_class,
        ctx.authenticated_origin_site_id.as_deref(),
    )
    .map_err(|error| HandlerError::Forbidden(format!("{error:#}")))?;
    let initial = owned_session(&state, &ctx, &req.chain_root_id)?;
    let placement_thread_id = initial.placement_thread_id.clone();
    let operation_lock = disposition_operation_lock(&placement_thread_id);
    let _operation_guard = operation_lock.lock_owned().await;
    let session = owned_session(&state, &ctx, &req.chain_root_id)?;
    if session.placement_thread_id != placement_thread_id {
        return Err(HandlerError::BadRequest(
            "hosted candidate placement changed while result testimony was reserved".into(),
        ));
    }
    let expected_root_status = candidate_result_root_status(
        &session.candidate_disposition,
        &session.state,
        session.terminal_reason.as_deref(),
        session.publication_result.as_deref(),
    )?;
    // The interactive root is still waiting for owner disposition. A bounded
    // worker root is already completed: inspect its immutable testimony, never
    // reopen it or append a synthetic qualification/publication event.
    let _root_operation = if expected_root_status == ryeos_state::objects::ThreadStatus::Running {
        Some(
            ryeos_app::hosted_operation::begin_hosted_root_operation_async(
                &state.state_store,
                &session.placement_thread_id,
            )
            .await
            .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?,
        )
    } else {
        None
    };
    if !session.candidate_required {
        return Err(HandlerError::BadRequest(
            "hosted execution has no retained terminal candidate".into(),
        ));
    }
    let candidate = session
        .candidate_snapshot_hash
        .clone()
        .ok_or_else(|| internal("frozen hosted execution has no candidate"))?;
    let validation = session
        .candidate_validation_hash
        .clone()
        .ok_or_else(|| internal("frozen hosted execution has no validation identity"))?;
    let (thread, last_event, chain_head_hash) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(
            &session.chain_root_id,
            &session.placement_thread_id,
        )
        .map_err(internal)?
        .ok_or_else(|| internal("hosted candidate authoritative placement disappeared"))?;
    let last_event_hash = last_event
        .and_then(|event| event.event_hash)
        .ok_or_else(|| internal("hosted candidate placement has no authoritative last event"))?;
    let signed_head = state
        .state_store
        .with_state_db(|db| db.read_generic_head_ref("chains", &session.chain_root_id))
        .map_err(internal)?
        .ok_or_else(|| internal("hosted candidate chain has no signed current head"))?;
    if signed_head.signer != state.identity.fingerprint()
        || signed_head.target_hash != chain_head_hash
        || thread.thread_id != session.placement_thread_id
        || thread.chain_root_id != session.chain_root_id
        || thread.status != expected_root_status
        || thread.current_site_id != state.threads.site_id()
        || thread.origin_site_id != req.source_site_id
        || thread.requested_by.as_deref() != Some(session.owner_principal.as_str())
    {
        return Err(internal(
            "hosted candidate placement contradicts its authoritative chain head",
        ));
    }
    let admitted_launch_capsule_hash = candidate_result_launch_capsule(&state, &session, &thread)?;
    let ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
        stable_project_identity,
        display_path: Some(target_project_path),
        base_snapshot_hash,
        realization:
            ryeos_state::objects::PinnedProjectRealization::Cow {
                terminal_publication,
            },
        ..
    } = &thread.project_authority
    else {
        return Err(HandlerError::BadRequest(
            "hosted candidate has no retained pinned project authority".into(),
        ));
    };
    let target_project_path = target_project_path
        .to_str()
        .ok_or_else(|| internal("hosted candidate target project path is not UTF-8"))?;
    let expected_identity = ryeos_app::launch_metadata::StableProjectIdentity::from_path(
        std::path::Path::new(target_project_path),
        state.threads.site_id(),
    )
    .map_err(internal)?;
    // The owner's head of the target checkout on this node, by the name the
    // target tree declares now; nothing from the source node names it.
    let expected_head = ryeos_state::project_identity::ProjectDeclaration::declared_name(
        std::path::Path::new(target_project_path),
    )
    .map_err(internal)?
    .map(|name| {
        ryeos_app::project_owner::owner_principal(&state, &session.owner_principal)
            .map(|owner| ryeos_state::project_identity::ProjectHeadKey::owned_by(&owner, &name))
    })
    .transpose()
    .map_err(internal)?
    .ok_or_else(|| internal("hosted candidate target project declares no project name"))?;
    let publication_authority_matches = candidate_publication_pairing_matches(
        &session.candidate_disposition,
        terminal_publication,
        &expected_head,
        base_snapshot_hash,
    )
    .map_err(internal)?;
    if stable_project_identity != &expected_identity.normalized_logical_key
        || !publication_authority_matches
    {
        return Err(internal(
            "hosted candidate project destination contradicts admitted authority",
        ));
    }

    let completion_fence = session.completion_fence.clone().ok_or_else(|| {
        HandlerError::BadRequest("hosted candidate has no reserved exact command completion".into())
    })?;
    let command = ryeos_app::dedicated_session_service::command_observation(
        &state,
        &session.placement_thread_id,
        completion_fence.command_sequence,
    )
    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let observed_fence = command
        .get("completion_fence")
        .cloned()
        .ok_or_else(|| {
            HandlerError::BadRequest(
                "hosted candidate owner-route command has no completed turn".into(),
            )
        })
        .and_then(|value| {
            serde_json::from_value::<
                ryeos_app::dedicated_session_service::HostedCommandCompletionFence,
            >(value)
            .map_err(|error| internal(format!("decode hosted completion fence: {error}")))
        })?;
    if observed_fence != completion_fence {
        return Err(internal(
            "hosted candidate completion differs from its exact reservation",
        ));
    }
    let command_response_digest = command
        .get("response_digest")
        .and_then(Value::as_str)
        .filter(|digest| {
            lillux::valid_hash(digest) && !digest.bytes().any(|byte| byte.is_ascii_uppercase())
        })
        .ok_or_else(|| {
            HandlerError::BadRequest(
                "hosted candidate owner-route command has no settled response digest".into(),
            )
        })?
        .to_owned();
    state
        .state_store
        .require_dedicated_session_route_frontier(
            &session.placement_thread_id,
            completion_fence.command_sequence,
        )
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;

    let capture_operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_candidate_capture_operation.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "candidate_snapshot_hash":candidate,
    }))
    .map_err(internal)?;
    let capture = exact_root_fact_payload(
        &state,
        &session,
        "hosted_candidate.captured",
        &capture_operation_id,
    )?;
    if capture.get("schema").and_then(Value::as_u64) != Some(1)
        || capture.get("origin").and_then(Value::as_str) != Some("filesystem_verified")
        || capture.get("chain_root_id").and_then(Value::as_str)
            != Some(session.chain_root_id.as_str())
        || capture.get("placement_thread_id").and_then(Value::as_str)
            != Some(session.placement_thread_id.as_str())
        || capture.get("workspace_id").and_then(Value::as_str)
            != Some(session.workspace_id.as_str())
        || capture
            .get("candidate_snapshot_hash")
            .and_then(Value::as_str)
            != Some(candidate.as_str())
        || capture.get("base_snapshot_hash").and_then(Value::as_str)
            != Some(base_snapshot_hash.as_str())
        || capture.get("admitted_capsule_hash").and_then(Value::as_str)
            != Some(session.admitted_capsule_hash.as_str())
    {
        return Err(internal(
            "hosted candidate capture testimony contradicts current authority",
        ));
    }

    if expected_root_status == ryeos_state::objects::ThreadStatus::Completed {
        verify_completed_bounded_candidate_result(
            &state,
            &session,
            &thread,
            base_snapshot_hash,
            &candidate,
            &completion_fence,
        )?;
    }
    let (verified_base, closure_evidence) =
        frozen_candidate_closure_evidence(&state, &session, &candidate, &validation)?;
    if verified_base != *base_snapshot_hash {
        return Err(internal(
            "hosted candidate base changed during result verification",
        ));
    }
    let closure_validation: ryeos_app::hosted_candidate_result::HostedCandidateClosureValidation =
        serde_json::from_value(closure_evidence).map_err(internal)?;
    let closure_validation_hash = closure_validation.content_hash().map_err(internal)?;

    let evidence = ryeos_app::hosted_candidate_result::HostedCandidateResultEvidence {
        schema: ryeos_app::hosted_candidate_result::HOSTED_CANDIDATE_RESULT_SCHEMA.to_owned(),
        owner_principal: session.owner_principal,
        source_site_id: req.source_site_id.clone(),
        target_site_id: state.threads.site_id().to_owned(),
        chain_root_id: session.chain_root_id,
        placement_thread_id: session.placement_thread_id,
        chain_head_hash,
        last_event_hash,
        admitted_launch_capsule_hash,
        admitted_session_capsule_hash: session.admitted_capsule_hash,
        stable_project_identity: stable_project_identity.clone(),
        target_project_path: target_project_path.to_owned(),
        base_snapshot_hash: base_snapshot_hash.clone(),
        candidate_snapshot_hash: candidate,
        candidate_validation_hash: validation,
        completion_fence,
        command_response_digest,
        candidate_capture_operation_id: capture_operation_id,
        closure_validation,
        closure_validation_hash,
        candidate_state: ryeos_app::hosted_candidate_result::HostedCandidateState::Frozen,
        disposition: ryeos_app::hosted_candidate_result::HostedCandidateDisposition::Retained,
    };
    let signer = ryeos_app::state_store::NodeIdentitySigner::from_identity(&state.identity);
    let response =
        ryeos_app::hosted_candidate_result::HostedCandidateResultResponse::new(evidence, &signer)
            .map_err(internal)?;
    response
        .validate_against(
            &req,
            &ctx.fingerprint,
            state.threads.site_id(),
            state.identity.verifying_key(),
        )
        .map_err(internal)?;
    serde_json::to_value(response).map_err(internal)
}

fn candidate_result_root_status(
    disposition: &ryeos_app::runtime_db::DedicatedCandidateDisposition,
    session_state: &str,
    terminal_reason: Option<&str>,
    publication_result: Option<&str>,
) -> Result<ryeos_state::objects::ThreadStatus, HandlerError> {
    use ryeos_app::runtime_db::DedicatedCandidateDisposition;
    use ryeos_state::objects::ThreadStatus;
    if terminal_reason == Some("completed") {
        match disposition {
            DedicatedCandidateDisposition::OwnerDecision
                if matches!(session_state, "frozen" | "publish_ready")
                    && publication_result == Some("retained") =>
            {
                return Ok(ThreadStatus::Running);
            }
            DedicatedCandidateDisposition::RetainedForReview
                if matches!(session_state, "terminal" | "publish_ready")
                    && publication_result == Some("retained_for_review") =>
            {
                return Ok(ThreadStatus::Completed);
            }
            _ => {}
        }
    }
    Err(HandlerError::BadRequest(
        "hosted execution has no frozen retained completed candidate".into(),
    ))
}

fn candidate_result_launch_capsule(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    thread: &ryeos_state::objects::ThreadSnapshot,
) -> Result<String, HandlerError> {
    let launch_hash = thread
        .admitted_launch_capsule_hash
        .as_deref()
        .ok_or_else(|| internal("hosted candidate root has no admitted launch capsule"))?;
    let launch = state
        .state_store
        .admitted_launch_capsule(&thread.thread_id)
        .map_err(internal)?
        .ok_or_else(|| internal("hosted candidate root lost its admitted launch capsule"))?;
    if launch.content_hash().map_err(internal)? != launch_hash
        || !launch
            .admitted_persistent_session_capsules()
            .map_err(internal)?
            .values()
            .any(|hash| hash == &session.admitted_capsule_hash)
    {
        return Err(internal(
            "hosted candidate session capsule is not sealed by its launch",
        ));
    }
    let ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
        prepared_runtime_launch,
        ..
    } = &launch.execution_closure
    else {
        return Err(internal("hosted candidate has no managed worker launch"));
    };
    let expected_mode = match session.candidate_disposition {
        ryeos_app::runtime_db::DedicatedCandidateDisposition::OwnerDecision => "session",
        ryeos_app::runtime_db::DedicatedCandidateDisposition::RetainedForReview => "bounded_turn",
    };
    if prepared_runtime_launch
        .pointer("/runtime_data/worker_execution/mode/kind")
        .and_then(Value::as_str)
        != Some(expected_mode)
    {
        return Err(internal(
            "hosted candidate disposition contradicts its sealed worker mode",
        ));
    }
    let cas_read = state.acquire_cas_read().map_err(internal)?;
    let value = cas_read
        .cas()
        .get_object_bounded(
            &session.admitted_capsule_hash,
            ryeos_state::objects::MAX_PERSISTENT_SESSION_CAPSULE_BYTES as u64,
        )
        .map_err(internal)?
        .ok_or_else(|| internal("hosted candidate session capsule disappeared"))?;
    let capsule =
        ryeos_state::objects::AdmittedPersistentSessionCapsule::from_current_value(&value)
            .map_err(internal)?;
    if capsule.content_hash().map_err(internal)? != session.admitted_capsule_hash {
        return Err(internal("hosted candidate session capsule hash changed"));
    }
    Ok(launch_hash.to_owned())
}

fn verify_completed_bounded_candidate_result(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    thread: &ryeos_state::objects::ThreadSnapshot,
    base: &str,
    candidate: &str,
    completion_fence: &ryeos_app::dedicated_session_service::HostedCommandCompletionFence,
) -> Result<(), HandlerError> {
    let outcome = session
        .bounded_outcome
        .as_ref()
        .ok_or_else(|| internal("completed bounded candidate has no durable outcome"))?;
    if outcome.kind != ryeos_runtime::callback::DedicatedSessionBoundedOutcomeKind::Completed
        || outcome.dimension.is_some()
        || outcome.approval.is_some()
    {
        return Err(internal(
            "bounded candidate has no successful bounded outcome",
        ));
    }
    require_bounded_candidate_result_terminal(thread, candidate)?;
    let terminal = thread
        .result
        .as_ref()
        .and_then(|value| value.get("session"))
        .ok_or_else(|| internal("bounded candidate root lost its canonical terminal session"))?;
    let operation_id = terminal
        .get("bounded_outcome_testimony_operation_id")
        .and_then(Value::as_str)
        .ok_or_else(|| internal("bounded candidate root has no terminal outcome testimony"))?;
    let testimony = exact_root_fact_payload(
        state,
        session,
        "hosted_bounded_execution.terminal_outcome",
        operation_id,
    )?;
    verify_candidate_result_terminal_fact_digest(&testimony, operation_id)?;
    if testimony.get("schema").and_then(Value::as_str) != Some("ryeos.bounded_worker_outcome.v1")
        || testimony.get("chain_root_id").and_then(Value::as_str)
            != Some(session.chain_root_id.as_str())
        || testimony.get("placement_thread_id").and_then(Value::as_str)
            != Some(session.placement_thread_id.as_str())
        || testimony
            .get("admitted_capsule_hash")
            .and_then(Value::as_str)
            != Some(session.admitted_capsule_hash.as_str())
        || testimony.get("workspace")
            != Some(&json!({
                "workspace_id":session.workspace_id,
                "base_snapshot_hash":base,
                "candidate_snapshot_hash":candidate,
            }))
        || testimony.get("outcome") != Some(&serde_json::to_value(outcome).map_err(internal)?)
        || testimony.get("terminal_reason").and_then(Value::as_str) != Some("completed")
        || testimony.get("completion_fence")
            != Some(&serde_json::to_value(completion_fence).map_err(internal)?)
        || testimony.get("execution").is_none()
        || terminal.get("bounded_execution") != testimony.get("execution")
        || terminal.get("bounded_outcome") != testimony.get("outcome")
        || terminal.get("completion_fence") != testimony.get("completion_fence")
        || terminal
            .get("candidate_snapshot_hash")
            .and_then(Value::as_str)
            != Some(candidate)
        || terminal.get("publication_result").and_then(Value::as_str) != Some("retained_for_review")
    {
        return Err(internal(
            "bounded candidate contradicts its exact terminal outcome testimony",
        ));
    }
    Ok(())
}

/// Use the lifecycle owner's typed terminal classification, as retained-result
/// import and product qualification do. Outcome labels belong to the admitted
/// execution (for example `exit:0` for a subprocess), not to this generic
/// candidate authority. Completion does not imply evaluator acceptance.
fn candidate_execution_succeeded(thread: &ryeos_state::objects::ThreadSnapshot) -> bool {
    thread.status == ryeos_state::objects::ThreadStatus::Completed && thread.error.is_none()
}

fn require_bounded_candidate_result_terminal(
    thread: &ryeos_state::objects::ThreadSnapshot,
    candidate: &str,
) -> Result<(), HandlerError> {
    if !candidate_execution_succeeded(thread)
        || thread.result_project_snapshot_hash.as_deref() != Some(candidate)
    {
        return Err(internal(
            "bounded candidate has no authoritative successful terminal result",
        ));
    }
    Ok(())
}

fn verify_candidate_result_terminal_fact_digest(
    testimony: &Value,
    operation_id: &str,
) -> Result<(), HandlerError> {
    let mut payload = testimony.clone();
    let recorded = payload
        .as_object_mut()
        .and_then(|object| object.remove("operation_id"));
    if recorded.as_ref().and_then(Value::as_str) != Some(operation_id)
        || ryeos_state::objects::canonical_value_digest(&payload).map_err(internal)? != operation_id
    {
        return Err(internal(
            "bounded candidate terminal testimony digest changed",
        ));
    }
    Ok(())
}

fn exact_root_fact_payload(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    event_type: &str,
    operation_id: &str,
) -> Result<Value, HandlerError> {
    let fact = ryeos_app::authoritative_root_fact::lookup(
        state,
        &session.placement_thread_id,
        event_type,
        operation_id,
    )
    .map_err(internal)?;
    if fact.count != 1 {
        return Err(internal(format!(
            "hosted candidate root fact `{event_type}` is absent or duplicated"
        )));
    }
    fact.payload.ok_or_else(|| {
        internal(format!(
            "hosted candidate root fact `{event_type}` has no replayable payload"
        ))
    })
}

fn handoff_status_value(
    state: Option<&AppState>,
    job: ryeos_state::SyncJobRecord,
    operation: ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
) -> Result<Value> {
    if operation.role == ryeos_app::worker_handoff::WorkerHandoffJobRole::Source {
        validate_source_handoff_job_coordinates(&job, &operation)?;
    }
    let (progress, terminal_result) = match job.state {
        ryeos_state::SyncJobState::Completed => {
            let result = match operation.role {
                ryeos_app::worker_handoff::WorkerHandoffJobRole::Source => {
                    let state = state.ok_or_else(|| {
                        anyhow::anyhow!("source handoff status requires chain authority")
                    })?;
                    match validate_source_handoff_terminal(state, &job, &operation)? {
                        ValidatedSourceHandoffTerminal::Completed(receipt) => {
                            serde_json::to_value(receipt)?
                        }
                        ValidatedSourceHandoffTerminal::TargetCompleted(completion) => {
                            serde_json::to_value(completion)?
                        }
                        _ => anyhow::bail!(
                            "completed source handoff validated as a non-success terminal"
                        ),
                    }
                }
                ryeos_app::worker_handoff::WorkerHandoffJobRole::Target => {
                    let state = state.ok_or_else(|| {
                        anyhow::anyhow!("target handoff status requires terminal authority")
                    })?;
                    if job.phase == "target_completed_before_attachment" {
                        let permanent = state
                            .state_store
                            .worker_handoff_terminal_completion(&operation.operation_id)?
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "target-completed handoff has no signed completion receipt"
                                )
                            })?;
                        if permanent.target_operation != operation
                            || job.heads.as_slice()
                                != [permanent.completion.target_chain_head_hash.as_str()]
                        {
                            anyhow::bail!(
                                "target-completed handoff contradicts its signed completion receipt"
                            );
                        }
                        let branch_hash = state
                            .state_store
                            .worker_handoff_target_branch_hash(&operation.operation_id)?
                            .ok_or_else(|| {
                                anyhow::anyhow!("target-completed handoff branch head is absent")
                            })?;
                        if !job.roots.iter().any(|root| root == &branch_hash) {
                            anyhow::bail!(
                                "target-completed handoff did not retain its signed receipt"
                            );
                        }
                        let authority = state.state_store.pinned_state_authority()?;
                        let guard = authority.acquire_shared_guard()?;
                        let cas = authority.cas_store()?;
                        ryeos_state::sync::verify_chain_closure_anchored_pinned(
                            &cas,
                            &operation.chain_root_id,
                            &permanent.completion.target_chain_head_hash,
                            &permanent.request.target_chain_head_hash,
                        )?;
                        validate_source_handoff_terminal_successor(
                            &cas,
                            &operation,
                            &permanent.completion.target_chain_head_hash,
                            &permanent.completion.terminal_status,
                        )?;
                        drop(guard);
                        drop(authority);
                        serde_json::to_value(permanent.completion)?
                    } else {
                        let result = job.result.clone().ok_or_else(|| {
                            anyhow::anyhow!("completed handoff has no adoption receipt")
                        })?;
                        let receipt: ryeos_app::worker_handoff::WorkerPlacementAdoptResponse =
                            serde_json::from_value(result.clone())?;
                        if receipt.operation_id != operation.operation_id
                            || receipt.chain_root_id != operation.chain_root_id
                            || receipt.placement_thread_id
                                != operation.successor_placement_thread_id
                            || receipt.delivery != "attached"
                        {
                            anyhow::bail!(
                                "completed handoff receipt contradicts its durable operation"
                            );
                        }
                        ryeos_state::objects::thread_snapshot::validate_canonical_hash(
                            "completed handoff target head",
                            &receipt.target_chain_head_hash,
                        )?;
                        let permanent = state
                            .state_store
                            .worker_handoff_adoption_receipt(&operation.operation_id)?
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "completed target handoff has no signed adoption receipt"
                                )
                            })?;
                        if permanent.target_operation != operation || permanent.response != receipt
                        {
                            anyhow::bail!(
                                "completed target handoff job contradicts its signed adoption receipt"
                            );
                        }
                        result
                    }
                }
            };
            (None, Some(result))
        }
        ryeos_state::SyncJobState::Cancelled => {
            let result = match operation.role {
                ryeos_app::worker_handoff::WorkerHandoffJobRole::Source => {
                    let state = state.ok_or_else(|| {
                        anyhow::anyhow!("source handoff status requires chain authority")
                    })?;
                    let ValidatedSourceHandoffTerminal::Cancelled(receipt) =
                        validate_source_handoff_terminal(state, &job, &operation)?
                    else {
                        anyhow::bail!("cancelled source handoff validated as another terminal");
                    };
                    serde_json::to_value(receipt)?
                }
                ryeos_app::worker_handoff::WorkerHandoffJobRole::Target => {
                    let state = state.ok_or_else(|| {
                        anyhow::anyhow!("target handoff status requires terminal authority")
                    })?;
                    let result = job
                        .result
                        .clone()
                        .ok_or_else(|| anyhow::anyhow!("cancelled handoff has no abort receipt"))?;
                    let receipt: ryeos_app::worker_handoff::WorkerPlacementAbortResponse =
                        serde_json::from_value(result.clone())?;
                    if receipt.operation_id != operation.operation_id
                        || receipt.chain_root_id != operation.chain_root_id
                        || !matches!(
                            receipt.disposition.as_str(),
                            "reservation_released" | "target_absent"
                        )
                    {
                        anyhow::bail!(
                            "cancelled handoff receipt contradicts its durable operation"
                        );
                    }
                    let fence = state
                        .state_store
                        .worker_handoff_abort_fence(&operation.operation_id)?
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "cancelled target handoff has no signed terminal abort receipt"
                            )
                        })?;
                    if fence.target_operation != operation
                        || fence.terminal_disposition.as_deref()
                            != Some(receipt.disposition.as_str())
                        || job.heads.as_slice() != [fence.abort_chain_head_hash.as_str()]
                    {
                        anyhow::bail!(
                            "cancelled target handoff job contradicts its signed abort receipt"
                        );
                    }
                    result
                }
            };
            (None, Some(result))
        }
        ryeos_state::SyncJobState::Failed => {
            if job.phase != "target_terminal_before_attachment" {
                anyhow::bail!("failed handoff job has another terminal phase");
            }
            let failure = match operation.role {
                ryeos_app::worker_handoff::WorkerHandoffJobRole::Source => {
                    let state = state.ok_or_else(|| {
                        anyhow::anyhow!("source handoff status requires chain authority")
                    })?;
                    let ValidatedSourceHandoffTerminal::Failed(failure) =
                        validate_source_handoff_terminal(state, &job, &operation)?
                    else {
                        anyhow::bail!("failed source handoff validated as another terminal");
                    };
                    failure
                }
                ryeos_app::worker_handoff::WorkerHandoffJobRole::Target => {
                    let state = state.ok_or_else(|| {
                        anyhow::anyhow!("target handoff status requires terminal authority")
                    })?;
                    let permanent = state
                        .state_store
                        .worker_handoff_terminal_failure(&operation.operation_id)?
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "failed target handoff has no signed terminal failure receipt"
                            )
                        })?;
                    if permanent.target_operation != operation
                        || job.heads.as_slice()
                            != [permanent.failure.target_chain_head_hash.as_str()]
                    {
                        anyhow::bail!(
                            "failed target handoff job contradicts its signed failure receipt"
                        );
                    }
                    let branch_hash = state
                        .state_store
                        .worker_handoff_target_branch_hash(&operation.operation_id)?
                        .ok_or_else(|| {
                            anyhow::anyhow!("failed target handoff branch head is absent")
                        })?;
                    if !job.roots.iter().any(|root| root == &branch_hash) {
                        anyhow::bail!("failed target handoff did not retain its signed receipt");
                    }
                    let authority = state.state_store.pinned_state_authority()?;
                    let guard = authority.acquire_shared_guard()?;
                    let cas = authority.cas_store()?;
                    ryeos_state::sync::verify_chain_closure_anchored_pinned(
                        &cas,
                        &operation.chain_root_id,
                        &permanent.failure.target_chain_head_hash,
                        &permanent.request.target_chain_head_hash,
                    )?;
                    validate_source_handoff_terminal_successor(
                        &cas,
                        &operation,
                        &permanent.failure.target_chain_head_hash,
                        &permanent.failure.terminal_status,
                    )?;
                    drop(guard);
                    drop(authority);
                    permanent.failure
                }
            };
            (None, Some(serde_json::to_value(failure)?))
        }
        _ => {
            let progress = job
                .result
                .clone()
                .map(ryeos_app::worker_handoff::WorkerSessionHandoffProgress::from_value)
                .transpose()?;
            if let Some(progress) = &progress
                && progress.operation_id != operation.operation_id
            {
                anyhow::bail!("handoff progress belongs to another operation");
            }
            (progress, None)
        }
    };
    let recovery_required = matches!(
        job.state,
        ryeos_state::SyncJobState::Planned
            | ryeos_state::SyncJobState::Running
            | ryeos_state::SyncJobState::Retryable
    );
    let operator_action = match job.state {
        ryeos_state::SyncJobState::Retryable => "retry_exact_operation",
        ryeos_state::SyncJobState::Failed => "inspect_terminal_failure",
        _ => "none",
    };
    Ok(json!({
        "schema":"ryeos.worker_handoff_status.v1",
        "operation_id":operation.operation_id,
        "role":operation.role,
        "source_placement_thread_id":operation.source_placement_thread_id,
        "successor_placement_thread_id":operation.successor_placement_thread_id,
        "source_site_id":operation.source_site_id,
        "target_site_id":operation.target_site_id,
        "state":job.state.as_str(),
        "phase":job.phase,
        "durable_progress":progress,
        "terminal_result":terminal_result,
        "attempt_count":job.attempt_count,
        "max_attempts":job.max_attempts,
        "last_error":job.last_error,
        "recovery_required":recovery_required,
        "operator_action":operator_action,
        "terminal_disposition":match job.state {
            ryeos_state::SyncJobState::Completed => Some("completed"),
            ryeos_state::SyncJobState::Cancelled => Some("aborted"),
            ryeos_state::SyncJobState::Failed => Some("failed"),
            _ => None,
        },
    }))
}

const HANDOFF_STATUS_SCAN_PAGE: usize = 128;

/// Find the newest durable handoff operation for one stable chain without a
/// global-history cap. Rows are narrowed by the existing operation-type index
/// and traversed through immutable reverse keyset coordinates.
fn latest_handoff_job_for_chain(
    db: &ryeos_state::StateDb,
    chain_root_id: &str,
) -> Result<
    Option<(
        ryeos_state::SyncJobRecord,
        ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
    )>,
> {
    let mut before: Option<(String, String)> = None;
    loop {
        let page = db.list_sync_jobs_by_operation_type_before(
            ryeos_app::worker_handoff::WORKER_SESSION_HANDOFF_OPERATION,
            before
                .as_ref()
                .map(|(created_at, job_id)| (created_at.as_str(), job_id.as_str())),
            HANDOFF_STATUS_SCAN_PAGE,
        )?;
        let Some(last) = page.last() else {
            return Ok(None);
        };
        let next_before = (last.created_at.clone(), last.job_id.clone());
        for job in page {
            let operation =
                ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation::from_value(
                    job.operation.clone(),
                )?;
            if operation.chain_root_id == chain_root_id {
                return Ok(Some((job, operation)));
            }
        }
        before = Some(next_before);
    }
}

fn source_handoff_job_for_request(
    db: &ryeos_state::StateDb,
    req: &HandoffRequest,
) -> Result<
    Option<(
        ryeos_state::SyncJobRecord,
        ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
    )>,
> {
    let mut matched = None;
    let mut before: Option<(String, String)> = None;
    loop {
        let page = db.list_sync_jobs_by_operation_type_before(
            ryeos_app::worker_handoff::WORKER_SESSION_HANDOFF_OPERATION,
            before
                .as_ref()
                .map(|(created_at, job_id)| (created_at.as_str(), job_id.as_str())),
            HANDOFF_STATUS_SCAN_PAGE,
        )?;
        let Some(last) = page.last() else {
            return Ok(matched);
        };
        let next_before = (last.created_at.clone(), last.job_id.clone());
        for job in page {
            let operation =
                ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation::from_value(
                    job.operation.clone(),
                )?;
            if operation.role == ryeos_app::worker_handoff::WorkerHandoffJobRole::Source {
                validate_source_handoff_job_coordinates(&job, &operation)?;
            }
            if operation.role != ryeos_app::worker_handoff::WorkerHandoffJobRole::Source
                || operation.chain_root_id != req.chain_root_id
                || operation.peer_remote_name != req.remote
                || operation.preflight_id != req.preflight_id
                || operation.target_credential_profile_id != req.target_credential_profile_id
                || format!("cas:{}", operation.checkpoint_manifest_hash) != req.manifest_ref
            {
                continue;
            }
            if matched.is_some() {
                anyhow::bail!("multiple durable handoffs match one exact operator request");
            }
            matched = Some((job, operation));
        }
        before = Some(next_before);
    }
}

fn validate_source_handoff_job_coordinates(
    job: &ryeos_state::SyncJobRecord,
    operation: &ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
) -> Result<()> {
    operation.validate()?;
    let expected_job_id = format!("worker-handoff-source:{}", operation.operation_id);
    if operation.role != ryeos_app::worker_handoff::WorkerHandoffJobRole::Source
        || job.job_id != expected_job_id
        || job.operation_type != ryeos_app::worker_handoff::WORKER_SESSION_HANDOFF_OPERATION
        || job.peer.as_deref() != Some(operation.peer_remote_name.as_str())
        || job.operation != operation.to_value()?
        || job.max_attempts != ryeos_app::worker_handoff::WORKER_SESSION_HANDOFF_MAX_ATTEMPTS
        || !job.attempt_count_is_valid()
    {
        anyhow::bail!("source handoff job is not the canonical operation coordinate");
    }
    Ok(())
}

fn any_rooted_target_handoff_terminal_attestation(
    cas: &lillux::CasStore,
    job: &ryeos_state::SyncJobRecord,
) -> Result<Option<ryeos_state::objects::Attestation>> {
    let mut terminal = None;
    for root in &job.roots {
        let Some(value) = cas.get_object(root)? else {
            continue;
        };
        let policy = value.get("policy").and_then(Value::as_str);
        if !matches!(
            policy,
            Some(ryeos_app::worker_handoff::WORKER_HANDOFF_ADOPTION_RECEIPT_POLICY)
                | Some(ryeos_app::worker_handoff::WORKER_HANDOFF_ABORT_FENCE_POLICY)
                | Some(ryeos_app::worker_handoff::WORKER_HANDOFF_TERMINAL_COMPLETION_POLICY)
                | Some(ryeos_app::worker_handoff::WORKER_HANDOFF_TERMINAL_FAILURE_POLICY)
        ) {
            continue;
        }
        if terminal.is_some() {
            anyhow::bail!("source handoff roots retain multiple target terminal attestations");
        }
        if ryeos_state::objects::canonical_value_digest(&value)? != *root {
            anyhow::bail!("source handoff target terminal attestation changed its CAS digest");
        }
        let attestation = ryeos_state::objects::Attestation::from_value(&value)?;
        terminal = Some(attestation);
    }
    Ok(terminal)
}

fn rooted_target_handoff_terminal_attestation(
    cas: &lillux::CasStore,
    job: &ryeos_state::SyncJobRecord,
    target: &crate::remote::config::RemoteConfig,
    expected_policy: &str,
    expected_claim: &str,
) -> Result<ryeos_state::objects::Attestation> {
    let attestation =
        any_rooted_target_handoff_terminal_attestation(cas, job)?.ok_or_else(|| {
            anyhow::anyhow!("source handoff has no rooted target terminal attestation")
        })?;
    if attestation.policy != expected_policy
        || attestation.claim != expected_claim
        || attestation.issuer != target.principal_id
        || attestation.expires_at.is_some()
    {
        anyhow::bail!("source handoff retained another target terminal authority");
    }
    attestation.verify_with_key(&target.pinned_signing_key()?)?;
    Ok(attestation)
}

fn retained_preflight_target_signer_fingerprint(
    cas: &lillux::CasStore,
    operation: &ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
    target: &crate::remote::config::RemoteConfig,
) -> Result<String> {
    let value = cas
        .get_object(&operation.preflight_attestation_hash)?
        .ok_or_else(|| {
            anyhow::anyhow!("source handoff retained preflight attestation is absent")
        })?;
    if ryeos_state::objects::canonical_value_digest(&value)? != operation.preflight_attestation_hash
    {
        anyhow::bail!("source handoff retained preflight attestation changed digest");
    }
    let attestation = ryeos_state::objects::Attestation::from_value(&value)?;
    let target_key = target.pinned_signing_key()?;
    let target_fingerprint = lillux::crypto::fingerprint(&target_key);
    if attestation.issuer != target.principal_id
        || attestation.issuer_fingerprint()? != target_fingerprint
        || attestation.expires_at.is_some()
    {
        anyhow::bail!("source handoff target signer changed since its retained preflight");
    }
    attestation.verify_with_key(&target_key)?;
    let evidence = ryeos_app::worker_handoff::WorkerPlacementPreflightEvidence::from_attestation(
        &attestation,
    )?;
    if evidence.preflight_id != operation.preflight_id
        || evidence.owner_principal != operation.owner_principal
        || evidence.chain_root_id != operation.chain_root_id
        || evidence.origin_site_id != operation.origin_site_id
        || evidence.source_site_id != operation.source_site_id
        || evidence.target_site_id != operation.target_site_id
        || evidence.source_placement_thread_id != operation.source_placement_thread_id
        || evidence.successor_placement_thread_id != operation.successor_placement_thread_id
        || evidence.source_chain_head_hash != operation.source_chain_head_hash
        || evidence.source_last_event_hash != operation.source_last_event_hash
        || evidence.target_project_path != operation.target_project_path
        || evidence.project_route_digest != operation.project_route_digest
        || evidence.target_credential_profile_id != operation.target_credential_profile_id
        || evidence.follow_delivery_reservation_attestation_hash
            != operation.follow_delivery_reservation_attestation_hash
    {
        anyhow::bail!("source handoff operation differs from its retained signed preflight");
    }
    Ok(target_fingerprint)
}

enum ValidatedSourceHandoffTerminal {
    Completed(ryeos_app::worker_handoff::WorkerPlacementAdoptResponse),
    TargetCompleted(ryeos_app::worker_handoff::WorkerPlacementCompletionResponse),
    Cancelled(ryeos_app::worker_handoff::WorkerPlacementAbortResponse),
    Failed(ryeos_app::worker_handoff::WorkerPlacementFailureResponse),
}

/// Settle an active source job from target-signed testimony that is already
/// rooted in its local CAS closure. This path deliberately creates no retry
/// attempt and performs no network contact: once the exact terminal receipt
/// is durable locally, attempt budget and target availability are no longer
/// authority for completing the source projection.
fn fold_rooted_source_handoff_terminal(
    state: &AppState,
    job: &ryeos_state::SyncJobRecord,
    operation: &ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
) -> Result<Option<ValidatedSourceHandoffTerminal>> {
    validate_source_handoff_job_coordinates(job, operation)?;
    if matches!(
        job.state,
        ryeos_state::SyncJobState::Completed
            | ryeos_state::SyncJobState::Failed
            | ryeos_state::SyncJobState::Cancelled
    ) {
        return validate_source_handoff_terminal(state, job, operation).map(Some);
    }

    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    let terminal = any_rooted_target_handoff_terminal_attestation(&authority.cas_store()?, job)?;
    drop(guard);
    drop(authority);
    let Some(terminal) = terminal else {
        return Ok(None);
    };

    let report = crate::remote::config::load_remotes_report(&state.config.app_root)?;
    let target =
        crate::remote::config::get_loaded_remote(&report.remotes, &operation.peer_remote_name)?;
    if target.config.site_id != operation.target_site_id {
        anyhow::bail!("rooted source terminal configured target site changed");
    }
    let target_key = target.config.pinned_signing_key()?;

    let mut terminal_job = job.clone();
    terminal_job.last_error = None;
    match terminal.policy.as_str() {
        ryeos_app::worker_handoff::WORKER_HANDOFF_ADOPTION_RECEIPT_POLICY => {
            let receipt =
                ryeos_app::worker_handoff::WorkerHandoffAdoptionReceiptEvidence::from_attestation(
                    &terminal,
                    &target_key,
                )?;
            terminal_job.state = ryeos_state::SyncJobState::Completed;
            terminal_job.phase = "completed".to_owned();
            terminal_job.result = Some(serde_json::to_value(receipt.response)?);
        }
        ryeos_app::worker_handoff::WORKER_HANDOFF_ABORT_FENCE_POLICY => {
            let receipt =
                ryeos_app::worker_handoff::WorkerHandoffAbortFenceEvidence::from_attestation(
                    &terminal,
                    &target_key,
                )?;
            let disposition = receipt.terminal_disposition.ok_or_else(|| {
                anyhow::anyhow!("rooted target abort fence is not terminal testimony")
            })?;
            terminal_job.state = ryeos_state::SyncJobState::Cancelled;
            terminal_job.phase = "aborted".to_owned();
            terminal_job.result = Some(serde_json::to_value(
                ryeos_app::worker_handoff::WorkerPlacementAbortResponse {
                    operation_id: operation.operation_id.clone(),
                    chain_root_id: operation.chain_root_id.clone(),
                    disposition,
                },
            )?);
        }
        ryeos_app::worker_handoff::WORKER_HANDOFF_TERMINAL_FAILURE_POLICY => {
            let receipt =
                ryeos_app::worker_handoff::WorkerHandoffTerminalFailureEvidence::from_attestation(
                    &terminal,
                    &target_key,
                )?;
            terminal_job.state = ryeos_state::SyncJobState::Failed;
            terminal_job.phase = "target_terminal_before_attachment".to_owned();
            terminal_job.heads = vec![receipt.failure.target_chain_head_hash.clone()];
            terminal_job.last_error = Some(format!(
                "target placement terminalized {} before worker attachment",
                receipt.failure.terminal_status
            ));
            terminal_job.result = Some(serde_json::to_value(receipt.failure)?);
        }
        ryeos_app::worker_handoff::WORKER_HANDOFF_TERMINAL_COMPLETION_POLICY => {
            let receipt = ryeos_app::worker_handoff::WorkerHandoffTerminalCompletionEvidence::from_attestation(
                &terminal,
                &target_key,
            )?;
            terminal_job.state = ryeos_state::SyncJobState::Completed;
            terminal_job.phase = "target_completed_before_attachment".to_owned();
            terminal_job.heads = vec![receipt.completion.target_chain_head_hash.clone()];
            terminal_job.result = Some(serde_json::to_value(receipt.completion)?);
        }
        _ => anyhow::bail!("source handoff retained an unknown terminal receipt policy"),
    }

    // Validate the prospective terminal row against the complete signed
    // chain/receipt braid before allowing the mutable operational row to
    // reflect it.
    let prospective = validate_source_handoff_terminal(state, &terminal_job, operation)?;
    state.state_store.with_state_db(|db| {
        let current = db
            .get_sync_job(&job.job_id)?
            .ok_or_else(|| anyhow::anyhow!("source handoff job disappeared during receipt fold"))?;
        if current != *job {
            anyhow::bail!("source handoff job changed during terminal receipt fold");
        }
        db.update_sync_job(
            &job.job_id,
            &ryeos_state::SyncJobUpdate {
                state: terminal_job.state,
                phase: terminal_job.phase.clone(),
                roots: None,
                heads: Some(terminal_job.heads.clone()),
                uploaded_hashes: terminal_job.uploaded_hashes.clone(),
                fetched_hashes: terminal_job.fetched_hashes.clone(),
                last_error: terminal_job.last_error.clone(),
                result: terminal_job.result.clone(),
            },
        )
    })?;
    Ok(Some(prospective))
}

fn validate_source_handoff_terminal(
    state: &AppState,
    job: &ryeos_state::SyncJobRecord,
    operation: &ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
) -> Result<ValidatedSourceHandoffTerminal> {
    validate_source_handoff_job_coordinates(job, operation)?;
    let report = crate::remote::config::load_remotes_report(&state.config.app_root)?;
    let target =
        crate::remote::config::get_loaded_remote(&report.remotes, &operation.peer_remote_name)?;
    if target.config.site_id != operation.target_site_id {
        anyhow::bail!("terminal source handoff configured target site changed");
    }
    let [terminal_head] = job.heads.as_slice() else {
        anyhow::bail!("terminal source handoff job must retain one exact chain head");
    };
    let current_head = state
        .state_store
        .with_state_db(|db| db.read_generic_head_ref("chains", &operation.chain_root_id))?
        .ok_or_else(|| anyhow::anyhow!("terminal source handoff chain head is absent"))?;
    if current_head.signer != state.identity.fingerprint() {
        anyhow::bail!("terminal source handoff chain head is not locally signed");
    }
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    let cas = authority.cas_store()?;
    ryeos_state::sync::verify_chain_closure_anchored_pinned(
        &cas,
        &operation.chain_root_id,
        terminal_head,
        &current_head.target_hash,
    )?;

    let terminal = match job.state {
        ryeos_state::SyncJobState::Completed => {
            if job.phase == "target_completed_before_attachment" {
                let completion: ryeos_app::worker_handoff::WorkerPlacementCompletionResponse =
                    serde_json::from_value(job.result.clone().ok_or_else(|| {
                        anyhow::anyhow!("target-completed source handoff has no result")
                    })?)?;
                if completion.operation_id != operation.operation_id
                    || completion.chain_root_id != operation.chain_root_id
                    || completion.placement_thread_id != operation.successor_placement_thread_id
                    || completion.target_chain_head_hash != *terminal_head
                    || completion.terminal_status != "completed"
                {
                    anyhow::bail!(
                        "target-completed source handoff contradicts its operation or head"
                    );
                }
                let continuation = validate_source_handoff_continuation_head(
                    &cas,
                    operation,
                    &current_head.target_hash,
                )?;
                let current_target_fingerprint =
                    lillux::crypto::fingerprint(&target.config.pinned_signing_key()?);
                if continuation.target_node_signer_fingerprint != current_target_fingerprint {
                    anyhow::bail!("target-completed handoff signer changed since writer transfer");
                }
                validate_source_handoff_terminal_successor(
                    &cas,
                    operation,
                    terminal_head,
                    &completion.terminal_status,
                )?;
                let attestation = rooted_target_handoff_terminal_attestation(
                    &cas,
                    job,
                    &target.config,
                    ryeos_app::worker_handoff::WORKER_HANDOFF_TERMINAL_COMPLETION_POLICY,
                    ryeos_app::worker_handoff::WORKER_HANDOFF_TERMINAL_COMPLETION_CLAIM,
                )?;
                if attestation.issuer_fingerprint()? != continuation.target_node_signer_fingerprint
                {
                    anyhow::bail!(
                        "target completion receipt signer differs from the signed continuation"
                    );
                }
                let receipt = ryeos_app::worker_handoff::WorkerHandoffTerminalCompletionEvidence::from_attestation(
                    &attestation,
                    &target.config.pinned_signing_key()?,
                )?;
                receipt
                    .target_operation
                    .validate_target_projection_of(operation)?;
                let expected_request = ryeos_app::worker_handoff::WorkerPlacementAdoptRequest {
                    operation_id: operation.operation_id.clone(),
                    chain_root_id: operation.chain_root_id.clone(),
                    target_chain_head_hash: current_head.target_hash.clone(),
                    placement_attestation_hash: continuation.target_placement_attestation_hash,
                    writer_grant_hash: continuation.chain_writer_grant_hash,
                };
                if receipt.request != expected_request || receipt.completion != completion {
                    anyhow::bail!(
                        "target-completed handoff contradicts its signed terminal receipt"
                    );
                }
                ValidatedSourceHandoffTerminal::TargetCompleted(completion)
            } else {
                if job.phase != "completed" {
                    anyhow::bail!("completed source handoff job has another terminal phase");
                }
                let adopted: ryeos_app::worker_handoff::WorkerPlacementAdoptResponse =
                    serde_json::from_value(job.result.clone().ok_or_else(|| {
                        anyhow::anyhow!("completed source handoff has no result")
                    })?)?;
                if adopted.operation_id != operation.operation_id
                    || adopted.chain_root_id != operation.chain_root_id
                    || adopted.placement_thread_id != operation.successor_placement_thread_id
                    || adopted.target_chain_head_hash != *terminal_head
                    || adopted.delivery != "attached"
                {
                    anyhow::bail!(
                        "completed source handoff result contradicts its exact operation or head"
                    );
                }
                let continuation =
                    validate_source_handoff_continuation_head(&cas, operation, terminal_head)?;
                let current_target_fingerprint =
                    lillux::crypto::fingerprint(&target.config.pinned_signing_key()?);
                if continuation.target_node_signer_fingerprint != current_target_fingerprint {
                    anyhow::bail!(
                        "completed source handoff target signer changed since writer transfer"
                    );
                }
                let attestation = rooted_target_handoff_terminal_attestation(
                    &cas,
                    job,
                    &target.config,
                    ryeos_app::worker_handoff::WORKER_HANDOFF_ADOPTION_RECEIPT_POLICY,
                    ryeos_app::worker_handoff::WORKER_HANDOFF_ADOPTION_RECEIPT_CLAIM,
                )?;
                if attestation.issuer_fingerprint()? != continuation.target_node_signer_fingerprint
                {
                    anyhow::bail!(
                        "target adoption receipt signer differs from the signed continuation"
                    );
                }
                let receipt =
                ryeos_app::worker_handoff::WorkerHandoffAdoptionReceiptEvidence::from_attestation(
                    &attestation,
                    &target.config.pinned_signing_key()?,
                )?;
                receipt
                    .target_operation
                    .validate_target_projection_of(operation)?;
                let expected_request = ryeos_app::worker_handoff::WorkerPlacementAdoptRequest {
                    operation_id: operation.operation_id.clone(),
                    chain_root_id: operation.chain_root_id.clone(),
                    target_chain_head_hash: terminal_head.clone(),
                    placement_attestation_hash: continuation.target_placement_attestation_hash,
                    writer_grant_hash: continuation.chain_writer_grant_hash,
                };
                if receipt.request != expected_request || receipt.response != adopted {
                    anyhow::bail!(
                        "completed source handoff contradicts its target-signed terminal receipt"
                    );
                }
                ValidatedSourceHandoffTerminal::Completed(adopted)
            }
        }
        ryeos_state::SyncJobState::Cancelled => {
            if job.phase != "aborted" {
                anyhow::bail!("cancelled source handoff job has another terminal phase");
            }
            let aborted: ryeos_app::worker_handoff::WorkerPlacementAbortResponse =
                serde_json::from_value(
                    job.result
                        .clone()
                        .ok_or_else(|| anyhow::anyhow!("cancelled source handoff has no result"))?,
                )?;
            let request = ryeos_app::worker_handoff::WorkerPlacementAbortRequest {
                operation: operation.clone(),
                abort_chain_head_hash: terminal_head.clone(),
            };
            aborted.validate_against(&request)?;
            ryeos_app::worker_handoff::validate_handoff_abort_authority(
                &cas,
                operation,
                terminal_head,
            )?;
            let preflight_target_fingerprint =
                retained_preflight_target_signer_fingerprint(&cas, operation, &target.config)?;
            let attestation = rooted_target_handoff_terminal_attestation(
                &cas,
                job,
                &target.config,
                ryeos_app::worker_handoff::WORKER_HANDOFF_ABORT_FENCE_POLICY,
                ryeos_app::worker_handoff::WORKER_HANDOFF_ABORT_FENCE_CLAIM,
            )?;
            if attestation.issuer_fingerprint()? != preflight_target_fingerprint {
                anyhow::bail!("target abort receipt signer differs from the retained preflight");
            }
            let receipt =
                ryeos_app::worker_handoff::WorkerHandoffAbortFenceEvidence::from_attestation(
                    &attestation,
                    &target.config.pinned_signing_key()?,
                )?;
            receipt
                .target_operation
                .validate_target_projection_of(operation)?;
            if receipt.abort_chain_head_hash != *terminal_head
                || receipt.terminal_disposition.as_deref() != Some(aborted.disposition.as_str())
            {
                anyhow::bail!(
                    "cancelled source handoff contradicts its target-signed terminal receipt"
                );
            }
            ValidatedSourceHandoffTerminal::Cancelled(aborted)
        }
        ryeos_state::SyncJobState::Failed => {
            if job.phase != "target_terminal_before_attachment" {
                anyhow::bail!("failed source handoff job has another terminal phase");
            }
            let failed: ryeos_app::worker_handoff::WorkerPlacementFailureResponse =
                serde_json::from_value(
                    job.result
                        .clone()
                        .ok_or_else(|| anyhow::anyhow!("failed source handoff has no result"))?,
                )?;
            if failed.operation_id != operation.operation_id
                || failed.chain_root_id != operation.chain_root_id
                || failed.placement_thread_id != operation.successor_placement_thread_id
                || failed.target_chain_head_hash != *terminal_head
            {
                anyhow::bail!(
                    "failed source handoff result contradicts its exact operation or head"
                );
            }
            let continuation = validate_source_handoff_continuation_head(
                &cas,
                operation,
                &current_head.target_hash,
            )?;
            let current_target_fingerprint =
                lillux::crypto::fingerprint(&target.config.pinned_signing_key()?);
            if continuation.target_node_signer_fingerprint != current_target_fingerprint {
                anyhow::bail!("failed source handoff target signer changed since writer transfer");
            }
            validate_source_handoff_terminal_successor(
                &cas,
                operation,
                terminal_head,
                &failed.terminal_status,
            )?;
            let attestation = rooted_target_handoff_terminal_attestation(
                &cas,
                job,
                &target.config,
                ryeos_app::worker_handoff::WORKER_HANDOFF_TERMINAL_FAILURE_POLICY,
                ryeos_app::worker_handoff::WORKER_HANDOFF_TERMINAL_FAILURE_CLAIM,
            )?;
            if attestation.issuer_fingerprint()? != continuation.target_node_signer_fingerprint {
                anyhow::bail!("target failure receipt signer differs from the signed continuation");
            }
            let receipt =
                ryeos_app::worker_handoff::WorkerHandoffTerminalFailureEvidence::from_attestation(
                    &attestation,
                    &target.config.pinned_signing_key()?,
                )?;
            receipt
                .target_operation
                .validate_target_projection_of(operation)?;
            let expected_request = ryeos_app::worker_handoff::WorkerPlacementAdoptRequest {
                operation_id: operation.operation_id.clone(),
                chain_root_id: operation.chain_root_id.clone(),
                target_chain_head_hash: current_head.target_hash.clone(),
                placement_attestation_hash: continuation.target_placement_attestation_hash,
                writer_grant_hash: continuation.chain_writer_grant_hash,
            };
            if receipt.request != expected_request || receipt.failure != failed {
                anyhow::bail!(
                    "failed source handoff contradicts its target-signed terminal receipt"
                );
            }
            ValidatedSourceHandoffTerminal::Failed(failed)
        }
        _ => anyhow::bail!("source handoff job is not terminal"),
    };
    drop(guard);
    Ok(terminal)
}

fn validate_source_handoff_terminal_successor(
    cas: &lillux::CasStore,
    operation: &ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
    head_hash: &str,
    terminal_status: &str,
) -> Result<()> {
    use ryeos_state::objects::{ChainState, ThreadEvent, ThreadSnapshot, ThreadStatus};

    let status = ThreadStatus::from_str_lossy(terminal_status)
        .filter(|status| status.is_terminal() && *status != ThreadStatus::Continued)
        .ok_or_else(|| anyhow::anyhow!("target terminal receipt names an unsupported status"))?;
    let head: ChainState = serde_json::from_value(
        cas.get_object(head_hash)?
            .ok_or_else(|| anyhow::anyhow!("target terminal chain head is absent"))?,
    )?;
    head.validate()?;
    if head.chain_root_id != operation.chain_root_id {
        anyhow::bail!("target terminal chain belongs to another execution");
    }
    let successor = head
        .threads
        .get(&operation.successor_placement_thread_id)
        .ok_or_else(|| anyhow::anyhow!("target terminal chain lost its successor placement"))?;
    if successor.status != status {
        anyhow::bail!("target terminal chain status contradicts its signed receipt");
    }
    let snapshot: ThreadSnapshot = serde_json::from_value(
        cas.get_object(&successor.snapshot_hash)?
            .ok_or_else(|| anyhow::anyhow!("target terminal successor snapshot is absent"))?,
    )?;
    snapshot.validate()?;
    if snapshot.thread_id != operation.successor_placement_thread_id
        || snapshot.chain_root_id != operation.chain_root_id
        || snapshot.upstream_thread_id.as_deref()
            != Some(operation.source_placement_thread_id.as_str())
        || snapshot.current_site_id != operation.target_site_id
        || snapshot.status != status
        || snapshot.finished_at.is_none()
        || snapshot.last_event_hash != successor.last_event_hash
    {
        anyhow::bail!("target terminal successor snapshot contradicts its signed receipt");
    }
    let event_hash = successor
        .last_event_hash
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("target successor has no terminal event"))?;
    let event: ThreadEvent = serde_json::from_value(
        cas.get_object(event_hash)?
            .ok_or_else(|| anyhow::anyhow!("target terminal event is absent"))?,
    )?;
    event.validate()?;
    let expected_event_type = match status {
        ThreadStatus::Completed => ryeos_state::event_types::THREAD_COMPLETED,
        ThreadStatus::Failed => ryeos_state::event_types::THREAD_FAILED,
        ThreadStatus::Cancelled => ryeos_state::event_types::THREAD_CANCELLED,
        ThreadStatus::Killed => ryeos_state::event_types::THREAD_KILLED,
        ThreadStatus::TimedOut => ryeos_state::event_types::THREAD_TIMED_OUT,
        _ => anyhow::bail!("target receipt carries an unsupported terminal status"),
    };
    if event.chain_root_id != operation.chain_root_id
        || event.thread_id != operation.successor_placement_thread_id
        || event.event_type != expected_event_type
        || event.chain_seq != snapshot.last_chain_seq
        || event.thread_seq != snapshot.last_thread_seq
    {
        anyhow::bail!("target terminal event contradicts its signed receipt");
    }
    Ok(())
}

fn validate_source_handoff_continuation_head(
    cas: &lillux::CasStore,
    operation: &ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
    head_hash: &str,
) -> Result<ryeos_state::objects::RemoteContinuationAuthority> {
    use ryeos_state::objects::{
        ChainState, RemoteContinuationAuthority, ThreadEvent, ThreadSnapshot, ThreadStatus,
    };

    let head: ChainState = serde_json::from_value(
        cas.get_object(head_hash)?
            .ok_or_else(|| anyhow::anyhow!("source handoff continuation head is absent"))?,
    )?;
    head.validate()?;
    if head.chain_root_id != operation.chain_root_id
        || head.prev_chain_state_hash.as_deref() != Some(operation.source_chain_head_hash.as_str())
    {
        anyhow::bail!("source handoff continuation is not the immediate source-head successor");
    }
    let source = head
        .threads
        .get(&operation.source_placement_thread_id)
        .ok_or_else(|| anyhow::anyhow!("source handoff continuation lost its source placement"))?;
    if source.status != ThreadStatus::Continued {
        anyhow::bail!("source handoff continuation did not terminalize its source placement");
    }
    let continuation_hash = source
        .last_event_hash
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("source handoff continuation has no edge"))?;
    let continuation: ThreadEvent = serde_json::from_value(
        cas.get_object(continuation_hash)?
            .ok_or_else(|| anyhow::anyhow!("source handoff continuation edge is absent"))?,
    )?;
    continuation.validate()?;
    if continuation.event_type != "thread_continued"
        || continuation.chain_root_id != operation.chain_root_id
        || continuation.thread_id != operation.source_placement_thread_id
        || continuation.prev_thread_event_hash.as_deref()
            != Some(operation.source_last_event_hash.as_str())
        || continuation
            .payload
            .get("successor_thread_id")
            .and_then(Value::as_str)
            != Some(operation.successor_placement_thread_id.as_str())
        || continuation.payload.get("reason").and_then(Value::as_str) != Some("remote_adoption")
    {
        anyhow::bail!("source handoff continuation edge differs from its operation");
    }
    let remote: RemoteContinuationAuthority = serde_json::from_value(
        continuation
            .payload
            .get("remote_adoption")
            .cloned()
            .ok_or_else(|| {
                anyhow::anyhow!("source handoff continuation has no remote authority")
            })?,
    )?;
    remote.validate()?;
    if remote.operation_id != operation.operation_id
        || remote.preflight_id != operation.preflight_id
        || remote.preflight_attestation_hash != operation.preflight_attestation_hash
        || remote.follow_delivery_reservation_attestation_hash
            != operation.follow_delivery_reservation_attestation_hash
        || remote.source_chain_head_hash != operation.source_chain_head_hash
        || remote.source_last_event_hash != operation.source_last_event_hash
        || remote.checkpoint_manifest_hash != operation.checkpoint_manifest_hash
        || remote.source_site_id != operation.source_site_id
        || remote.target_site_id != operation.target_site_id
        || remote.successor_thread_id != operation.successor_placement_thread_id
    {
        anyhow::bail!("source handoff continuation authority differs from its operation");
    }
    let successor = head
        .threads
        .get(&operation.successor_placement_thread_id)
        .ok_or_else(|| anyhow::anyhow!("source handoff continuation lost its successor"))?;
    let successor_snapshot: ThreadSnapshot = serde_json::from_value(
        cas.get_object(&successor.snapshot_hash)?
            .ok_or_else(|| anyhow::anyhow!("source handoff successor snapshot is absent"))?,
    )?;
    successor_snapshot.validate()?;
    if successor_snapshot.thread_id != operation.successor_placement_thread_id
        || successor_snapshot.chain_root_id != operation.chain_root_id
        || successor_snapshot.upstream_thread_id.as_deref()
            != Some(operation.source_placement_thread_id.as_str())
        || successor_snapshot.origin_site_id != operation.origin_site_id
        || successor_snapshot.current_site_id != operation.target_site_id
        || successor_snapshot.requested_by.as_deref() != Some(operation.owner_principal.as_str())
        || successor_snapshot.admitted_launch_capsule_hash.as_deref()
            != Some(remote.target_launch_capsule_hash.as_str())
    {
        anyhow::bail!("source handoff successor snapshot differs from its signed continuation");
    }
    Ok(remote)
}

fn load_persistent_session_capsule(
    state: &AppState,
    capsule_hash: &str,
) -> Result<ryeos_state::objects::AdmittedPersistentSessionCapsule> {
    if !lillux::valid_hash(capsule_hash) {
        anyhow::bail!("persistent-session capsule hash is not canonical");
    }
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let value = authority
        .cas_store()?
        .get_object_bounded(
            capsule_hash,
            ryeos_state::objects::MAX_PERSISTENT_SESSION_CAPSULE_BYTES as u64,
        )?
        .ok_or_else(|| anyhow::anyhow!("persistent-session capsule is absent from CAS"))?;
    let capsule =
        ryeos_state::objects::AdmittedPersistentSessionCapsule::from_current_value(&value)?;
    if capsule.content_hash()? != capsule_hash {
        anyhow::bail!("persistent-session capsule content hash changed");
    }
    Ok(capsule)
}

fn load_worker_checkpoint_predecessor(
    state: &AppState,
    chain_root_id: &str,
) -> Result<Option<(String, String)>> {
    let Some((_event_hash, anchor)) = state
        .state_store
        .latest_verified_chain_state_anchor(chain_root_id)?
    else {
        return Ok(None);
    };
    let ryeos_state::objects::StateAnchorSubject::Execution {
        chain_root_id: anchor_chain,
        ..
    } = &anchor.subject
    else {
        anyhow::bail!("worker execution chain contains a non-execution state anchor");
    };
    if anchor_chain != chain_root_id {
        anyhow::bail!("state-anchor execution subject escaped its chain");
    }
    let manifest_hash = anchor
        .payload
        .manifest_ref
        .strip_prefix("cas:")
        .ok_or_else(|| anyhow::anyhow!("state-anchor manifest ref is not canonical"))?
        .to_owned();
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let cas = authority.cas_store()?;
    let manifest_value = cas
        .get_object(&manifest_hash)?
        .ok_or_else(|| anyhow::anyhow!("state-anchor manifest is absent from CAS"))?;
    let manifest = ryeos_state::objects::StateManifest::from_current_value(manifest_value)?;
    if manifest.contract != ryeos_state::objects::WORKER_SESSION_RESTORE_CONTRACT
        || manifest.publisher_chain_root_id != chain_root_id
    {
        anyhow::bail!("latest execution state anchor is not a worker-session checkpoint");
    }
    let restore_bytes = cas
        .get_blob(&manifest.restore.blob_hash)?
        .ok_or_else(|| anyhow::anyhow!("worker-session restore document is absent from CAS"))?;
    if lillux::sha256_hex(&restore_bytes) != manifest.restore.blob_hash {
        anyhow::bail!("worker-session restore document digest mismatch");
    }
    let restore_value: Value = serde_json::from_slice(&restore_bytes)?;
    let restore = ryeos_state::objects::WorkerSessionRestore::from_current_value(restore_value)?;
    if restore.source_position.chain_root_id != chain_root_id {
        anyhow::bail!("worker-session restore belongs to another chain");
    }
    Ok(Some((
        manifest_hash,
        restore.portable_state.incoming_tree_hash,
    )))
}

struct LoadedWorkerCheckpoint {
    manifest_hash: String,
    restore: ryeos_state::objects::WorkerSessionRestore,
    tree: ryeos_state::objects::PortableStateTree,
}

fn load_worker_checkpoint(
    state: &AppState,
    chain_root_id: &str,
    manifest_ref: &str,
) -> Result<LoadedWorkerCheckpoint> {
    let manifest_hash = manifest_ref
        .strip_prefix("cas:")
        .filter(|hash| lillux::valid_hash(hash))
        .ok_or_else(|| anyhow::anyhow!("checkpoint manifest_ref must be cas:<sha256>"))?
        .to_owned();
    let Some((_event_hash, latest_anchor)) = state
        .state_store
        .latest_verified_chain_state_anchor(chain_root_id)?
    else {
        anyhow::bail!("worker execution chain has no checkpoint anchor");
    };
    if latest_anchor.payload.manifest_ref != manifest_ref {
        anyhow::bail!("checkpoint is not the authoritative latest chain anchor");
    }
    let ryeos_state::objects::StateAnchorSubject::Execution {
        chain_root_id: anchor_chain,
        placement_thread_id: anchor_placement,
        exact_program_hash: anchor_program,
        launch_capsule_hash: anchor_capsule,
        source_chain_seq,
        source_event_hash,
        ..
    } = &latest_anchor.subject
    else {
        anyhow::bail!("worker checkpoint anchor has a non-execution subject");
    };
    if anchor_chain != chain_root_id {
        anyhow::bail!("worker checkpoint anchor belongs to another chain");
    }

    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let cas = authority.cas_store()?;
    let manifest_value = cas
        .get_object(&manifest_hash)?
        .ok_or_else(|| anyhow::anyhow!("worker checkpoint manifest is absent from CAS"))?;
    if lillux::sha256_hex(lillux::canonical_json(&manifest_value)?.as_bytes()) != manifest_hash {
        anyhow::bail!("worker checkpoint manifest content hash changed");
    }
    let manifest = ryeos_state::objects::StateManifest::from_current_value(manifest_value)?;
    if manifest.contract != ryeos_state::objects::WORKER_SESSION_RESTORE_CONTRACT
        || manifest.publisher_chain_root_id != chain_root_id
        || manifest.publisher_thread_id != *anchor_placement
    {
        anyhow::bail!("worker checkpoint manifest contradicts its anchor subject");
    }
    let restore_bytes = cas
        .get_blob(&manifest.restore.blob_hash)?
        .ok_or_else(|| anyhow::anyhow!("worker checkpoint restore document is absent"))?;
    if lillux::sha256_hex(&restore_bytes) != manifest.restore.blob_hash {
        anyhow::bail!("worker checkpoint restore document digest mismatch");
    }
    let restore_value: Value = serde_json::from_slice(&restore_bytes)?;
    if lillux::canonical_json(&restore_value)?.as_bytes() != restore_bytes {
        anyhow::bail!("worker checkpoint restore document is not canonical JSON");
    }
    let restore = ryeos_state::objects::WorkerSessionRestore::from_current_value(restore_value)?;
    if restore.source_position.chain_root_id != chain_root_id
        || restore.source_position.placement_thread_id != *anchor_placement
        || restore.source_position.chain_seq != *source_chain_seq
        || restore.source_position.event_hash != *source_event_hash
        || restore.outer_exact_program_hash != *anchor_program
        || restore.source_launch_capsule_hash != *anchor_capsule
    {
        anyhow::bail!("worker checkpoint restore document contradicts its anchor position");
    }
    let tree_entry = manifest
        .objects
        .iter()
        .find(|object| object.name == restore.portable_state.attachment_name)
        .ok_or_else(|| anyhow::anyhow!("worker checkpoint has no portable-state attachment"))?;
    if tree_entry.media_type != ryeos_state::objects::PORTABLE_STATE_TREE_MEDIA_TYPE
        || tree_entry.blob_hash != restore.portable_state.incoming_tree_hash
    {
        anyhow::bail!("worker checkpoint portable-state attachment identity changed");
    }
    let tree_bytes = cas
        .get_blob(&tree_entry.blob_hash)?
        .ok_or_else(|| anyhow::anyhow!("worker checkpoint portable-state attachment is absent"))?;
    if lillux::sha256_hex(&tree_bytes) != tree_entry.blob_hash
        || u64::try_from(tree_bytes.len())? != tree_entry.size_bytes
    {
        anyhow::bail!("worker checkpoint portable-state attachment digest changed");
    }
    let tree = ryeos_state::objects::PortableStateTree::from_canonical_bytes(
        &tree_bytes,
        &restore.portable_state.selector_contract,
        &restore.upstream_session_id,
    )?;
    Ok(LoadedWorkerCheckpoint {
        manifest_hash,
        restore,
        tree,
    })
}

fn load_worker_checkpoint_predecessor_tree(
    state: &AppState,
    restore: &ryeos_state::objects::WorkerSessionRestore,
) -> Result<Option<ryeos_state::objects::PortableStateTree>> {
    let (Some(manifest_hash), Some(tree_hash)) = (
        restore
            .portable_state
            .expected_predecessor_manifest_hash
            .as_deref(),
        restore
            .portable_state
            .expected_predecessor_tree_hash
            .as_deref(),
    ) else {
        return Ok(None);
    };
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let cas = authority.cas_store()?;
    let manifest_value = cas
        .get_object(manifest_hash)?
        .ok_or_else(|| anyhow::anyhow!("predecessor checkpoint manifest is absent from CAS"))?;
    if lillux::sha256_hex(lillux::canonical_json(&manifest_value)?.as_bytes()) != manifest_hash {
        anyhow::bail!("predecessor checkpoint manifest content hash changed");
    }
    let manifest = ryeos_state::objects::StateManifest::from_current_value(manifest_value)?;
    if manifest.contract != ryeos_state::objects::WORKER_SESSION_RESTORE_CONTRACT
        || manifest.publisher_chain_root_id != restore.source_position.chain_root_id
    {
        anyhow::bail!("predecessor checkpoint manifest belongs to another contract or chain");
    }
    let attachment = manifest
        .objects
        .iter()
        .find(|object| object.name == restore.portable_state.attachment_name)
        .ok_or_else(|| {
            anyhow::anyhow!("predecessor checkpoint has no portable-state attachment")
        })?;
    if attachment.media_type != ryeos_state::objects::PORTABLE_STATE_TREE_MEDIA_TYPE
        || attachment.blob_hash != tree_hash
    {
        anyhow::bail!("predecessor portable-state attachment identity changed");
    }
    let bytes = cas
        .get_blob(tree_hash)?
        .ok_or_else(|| anyhow::anyhow!("predecessor portable-state tree is absent from CAS"))?;
    if lillux::sha256_hex(&bytes) != tree_hash
        || u64::try_from(bytes.len())? != attachment.size_bytes
    {
        anyhow::bail!("predecessor portable-state tree digest changed");
    }
    Ok(Some(
        ryeos_state::objects::PortableStateTree::from_canonical_bytes(
            &bytes,
            &restore.portable_state.selector_contract,
            &restore.upstream_session_id,
        )?,
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointRequest {
    chain_root_id: String,
}

async fn checkpoint(
    req: CheckpointRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let initial = owned_session(&state, &ctx, &req.chain_root_id)?;
    let placement_thread_id = initial.placement_thread_id.clone();
    let _disposition = disposition_operation_lock(&placement_thread_id)
        .lock_owned()
        .await;
    let session = owned_session(&state, &ctx, &req.chain_root_id)?;
    if session.placement_thread_id != placement_thread_id {
        return Err(HandlerError::BadRequest(
            "worker placement changed while checkpoint was reserved".into(),
        ));
    }
    let _root_operation = ryeos_app::hosted_operation::begin_hosted_root_operation_async(
        &state.state_store,
        &session.placement_thread_id,
    )
    .await
    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let _profile_operation = ryeos_app::hosted_operation::acquire_credential_profile_operation(
        &session.credential_profile_id,
    )
    .await
    .map_err(internal)?;

    let session = state
        .state_store
        .dedicated_session(&placement_thread_id)
        .map_err(internal)?
        .ok_or_else(|| internal("worker session disappeared during checkpoint"))?;
    if session.state != "frozen"
        || session.current_turn_id.is_some()
        || session.send_boundary != "settled"
    {
        return Err(HandlerError::BadRequest(
            "checkpoint requires a frozen session with no unsettled contact".into(),
        ));
    }
    let worker_instance_id = session
        .worker_instance_id
        .as_deref()
        .ok_or_else(|| internal("frozen session has no retained worker identity"))?;
    let worker_boot_epoch = session
        .worker_boot_epoch
        .ok_or_else(|| internal("frozen session has no retained worker epoch"))?;
    let worker = state
        .state_store
        .worker_process(worker_instance_id)
        .map_err(internal)?
        .ok_or_else(|| internal("frozen session worker record disappeared"))?;
    if worker.placement_thread_id != placement_thread_id
        || worker.boot_epoch != worker_boot_epoch
        || worker.state != ryeos_app::runtime_db::WorkerProcessState::Dead
        || worker.cleanup_state != "reaped"
    {
        return Err(HandlerError::BadRequest(
            "checkpoint requires proof that the exact worker process was reaped".into(),
        ));
    }
    let profile = state
        .state_store
        .credential_profile(&session.credential_profile_id)
        .map_err(internal)?
        .ok_or_else(|| internal("worker credential profile disappeared"))?;
    if profile.owner_principal != session.owner_principal
        || profile.state != "active"
        || profile.credential_generation != session.credential_generation
        || profile.lock_owner.is_some()
    {
        return Err(HandlerError::BadRequest(
            "checkpoint credential profile is not active, unlocked, and generation-exact".into(),
        ));
    }
    let sanitized_account = profile
        .sanitized_account
        .as_ref()
        .ok_or_else(|| internal("active credential profile has no sanitized account"))?;
    let upstream_session_id = session.remote_thread_id.as_deref().ok_or_else(|| {
        HandlerError::BadRequest("worker has no resumable upstream session".into())
    })?;

    let inner_capsule = load_persistent_session_capsule(&state, &session.admitted_capsule_hash)
        .map_err(internal)?;
    let structured = inner_capsule
        .structured_session_profile
        .as_ref()
        .ok_or_else(|| internal("worker capsule has no structured-session contract"))?;
    let portable_contract = structured
        .portable_state_contract()
        .map_err(internal)?
        .ok_or_else(|| HandlerError::BadRequest("worker profile is not portable".into()))?;
    let credential_contract = structured
        .credential_subject_contract()
        .map_err(internal)?
        .ok_or_else(|| {
            HandlerError::BadRequest("worker profile has no credential subject".into())
        })?;
    let credential_subject_digest = credential_contract
        .derive_subject_digest(sanitized_account)
        .map_err(internal)?;
    let credential_subject_contract_digest =
        credential_contract.contract_digest().map_err(internal)?;

    let settlement_digest = state
        .state_store
        .dedicated_session_checkpoint_settlement_digest(&placement_thread_id)
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    if let Some(accounting) = &state.accounting {
        if accounting
            .nonterminal_reservations()
            .map_err(internal)?
            .iter()
            .any(|(_, thread_id, _, _)| thread_id == &placement_thread_id)
        {
            return Err(HandlerError::BadRequest(
                "checkpoint has an unsettled provider attempt".into(),
            ));
        }
        if accounting
            .unpublished_outbox_for_thread(&placement_thread_id)
            .map_err(internal)?
            != 0
        {
            return Err(HandlerError::BadRequest(
                "checkpoint provider-attempt testimony is not durably published".into(),
            ));
        }
    }

    let (source_snapshot, source_event, _) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(
            &session.chain_root_id,
            &placement_thread_id,
        )
        .map_err(internal)?
        .ok_or_else(|| internal("authoritative worker placement disappeared"))?;
    let source_event = source_event.ok_or_else(|| internal("worker placement has no event"))?;
    let source_event_hash = source_event
        .event_hash
        .clone()
        .ok_or_else(|| internal("authoritative worker event has no CAS hash"))?;
    let launch_capsule_hash = source_snapshot
        .admitted_launch_capsule_hash
        .clone()
        .ok_or_else(|| internal("worker placement has no launch capsule"))?;
    let outer_capsule = state
        .state_store
        .admitted_launch_capsule(&placement_thread_id)
        .map_err(internal)?
        .ok_or_else(|| internal("worker launch capsule disappeared"))?;
    if outer_capsule.content_hash().map_err(internal)? != launch_capsule_hash {
        return Err(internal("worker launch capsule content hash changed"));
    }
    let ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
        prepared_runtime_launch,
        ..
    } = &outer_capsule.execution_closure
    else {
        return Err(internal("worker placement is not a managed runtime"));
    };
    let prepared: ryeos_executor::execution::launch_preparation::PreparedRuntimeLaunch =
        serde_json::from_value(prepared_runtime_launch.clone()).map_err(internal)?;
    let mut dependencies = BTreeMap::new();
    for (name, capsule_hash) in prepared.admitted_sessions {
        let capsule = load_persistent_session_capsule(&state, &capsule_hash).map_err(internal)?;
        dependencies.insert(
            name,
            ryeos_state::objects::WorkerSessionDependencyRestore {
                exact_program_hash: capsule.exact_program_hash,
                source_capsule_hash: capsule_hash,
            },
        );
    }
    if !dependencies
        .values()
        .any(|dependency| dependency.source_capsule_hash == session.admitted_capsule_hash)
    {
        return Err(internal(
            "worker session capsule is absent from the outer admitted dependency set",
        ));
    }

    let tree = ryeos_app::private_artifact_home::capture_portable_state(
        &state.config.runtime_state_dir(),
        &profile.home_id,
        &portable_contract,
        upstream_session_id,
    )
    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let tree_bytes = tree.canonical_bytes().map_err(internal)?;
    let tree_hash = lillux::sha256_hex(&tree_bytes);
    let selector_contract_digest = lillux::sha256_hex(
        lillux::canonical_json(&serde_json::to_value(&portable_contract).map_err(internal)?)
            .map_err(internal)?
            .as_bytes(),
    );
    let predecessor =
        load_worker_checkpoint_predecessor(&state, &session.chain_root_id).map_err(internal)?;
    let restore = ryeos_state::objects::WorkerSessionRestore {
        schema: ryeos_state::objects::WORKER_SESSION_RESTORE_SCHEMA,
        kind: ryeos_state::objects::WORKER_SESSION_RESTORE_KIND.to_owned(),
        contract: ryeos_state::objects::WORKER_SESSION_RESTORE_CONTRACT.to_owned(),
        outer_exact_program_hash: outer_capsule.exact_program_hash.clone(),
        persistent_dependencies: dependencies,
        upstream_session_id: upstream_session_id.to_owned(),
        source_position: ryeos_state::objects::WorkerSessionCheckpointPosition {
            chain_root_id: session.chain_root_id.clone(),
            placement_thread_id: placement_thread_id.clone(),
            chain_seq: u64::try_from(source_event.chain_seq).map_err(internal)?,
            event_hash: source_event_hash.clone(),
        },
        source_project_authority: source_snapshot.project_authority.clone(),
        project_candidate_snapshot_hash: session.candidate_snapshot_hash.clone(),
        portable_state: ryeos_state::objects::WorkerSessionPortableStateRestore {
            selector_contract: portable_contract,
            selector_contract_digest,
            attachment_name: "portable_state_tree".to_owned(),
            incoming_tree_hash: tree_hash.clone(),
            expected_predecessor_manifest_hash: predecessor
                .as_ref()
                .map(|(manifest, _)| manifest.clone()),
            expected_predecessor_tree_hash: predecessor.as_ref().map(|(_, tree)| tree.clone()),
        },
        pending_contact_settlement_digest: settlement_digest,
        credential_subject_contract_digest,
        credential_subject_digest: credential_subject_digest.clone(),
        source_site_id: source_snapshot.current_site_id.clone(),
        source_launch_capsule_hash: launch_capsule_hash.clone(),
    };
    let restore_value = restore.to_value().map_err(internal)?;
    let restore_digest = format!(
        "sha256:{}",
        lillux::sha256_hex(
            lillux::canonical_json(&restore_value)
                .map_err(internal)?
                .as_bytes()
        )
    );
    let publication = state
        .state_store
        .publish_state_anchor(&ryeos_app::state_store::StateAnchorPublishParams {
            thread_id: placement_thread_id.clone(),
            subject: ryeos_state::objects::StateAnchorSubject::Execution {
                chain_root_id: session.chain_root_id.clone(),
                placement_thread_id: placement_thread_id.clone(),
                item_ref: source_snapshot.item_ref.clone(),
                exact_program_hash: outer_capsule.exact_program_hash,
                launch_capsule_hash,
                source_chain_seq: u64::try_from(source_event.chain_seq).map_err(internal)?,
                source_event_hash,
            },
            contract: ryeos_state::objects::WORKER_SESSION_RESTORE_CONTRACT.to_owned(),
            restore: restore_value,
            restore_digest,
            objects: vec![ryeos_app::state_store::StateManifestInput {
                name: "portable_state_tree".to_owned(),
                media_type: ryeos_state::objects::PORTABLE_STATE_TREE_MEDIA_TYPE.to_owned(),
                digest: format!("sha256:{tree_hash}"),
                content_base64: base64::engine::general_purpose::STANDARD.encode(tree_bytes),
            }],
            anchor: ryeos_app::state_store::StateAnchorDraft {
                label: "worker_session_checkpoint".to_owned(),
                runtime: json!({
                    "kind":"worker_session",
                    "restore_contract":ryeos_state::objects::WORKER_SESSION_RESTORE_CONTRACT,
                }),
                metadata: json!({
                    "portable_state_tree_hash":tree_hash,
                    "credential_subject_digest":credential_subject_digest,
                }),
            },
        })
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    Ok(json!({
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":placement_thread_id,
        "manifest_ref":publication.manifest_ref,
        "state_digest":publication.state_digest,
        "state_anchor_event_hash":publication.event.event_hash,
        "portable_state_tree_hash":tree_hash,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeRequest {
    chain_root_id: String,
    manifest_ref: String,
}

async fn await_worker_resume_handoff(
    mut task: tokio::task::JoinHandle<
        Result<
            ryeos_executor::execution::launch::SuccessorLaunchOutcome,
            ryeos_executor::execution::launch::BuildAndLaunchError,
        >,
    >,
    ready: tokio::sync::oneshot::Receiver<ryeos_executor::execution::launch::LaunchHandoffResult>,
) -> Result<String, HandlerError> {
    tokio::select! {
        readiness = ready => match readiness {
            Ok(Ok(thread_id)) => Ok(thread_id),
            Ok(Err(failure)) => Err(HandlerError::Structured {
                code: failure.code,
                status: failure.status,
                body: failure.body,
            }),
            Err(_) => match task.await {
                Ok(Err(error)) => Err(internal(error)),
                Ok(Ok(_)) => Err(internal("worker successor completed without launch handoff")),
                Err(error) => Err(internal(error)),
            },
        },
        result = &mut task => match result {
            Ok(Err(error)) => Err(internal(error)),
            Ok(Ok(_)) => Err(internal("worker successor completed without launch handoff")),
            Err(error) => Err(internal(error)),
        },
    }
}

async fn resume(
    req: ResumeRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let initial = owned_session(&state, &ctx, &req.chain_root_id)?;
    let source_thread_id = initial.placement_thread_id.clone();
    let _disposition = disposition_operation_lock(&source_thread_id)
        .lock_owned()
        .await;
    let source = owned_session(&state, &ctx, &req.chain_root_id)?;
    if source.placement_thread_id != source_thread_id {
        return Err(HandlerError::BadRequest(
            "worker placement changed while restore was reserved".into(),
        ));
    }
    let root_operation = ryeos_app::hosted_operation::begin_hosted_root_operation_async(
        &state.state_store,
        &source_thread_id,
    )
    .await
    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let profile_operation = ryeos_app::hosted_operation::acquire_credential_profile_operation(
        &source.credential_profile_id,
    )
    .await
    .map_err(internal)?;
    let source = state
        .state_store
        .dedicated_session(&source_thread_id)
        .map_err(internal)?
        .ok_or_else(|| internal("worker restore source disappeared"))?;
    if source.state != "frozen"
        || source.current_turn_id.is_some()
        || source.send_boundary != "settled"
    {
        return Err(HandlerError::BadRequest(
            "restore requires the exact frozen checkpoint source".into(),
        ));
    }
    let checkpoint = load_worker_checkpoint(&state, &source.chain_root_id, &req.manifest_ref)
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    if checkpoint.restore.project_candidate_snapshot_hash != source.candidate_snapshot_hash {
        return Err(HandlerError::BadRequest(
            "checkpoint project candidate differs from the frozen source".into(),
        ));
    }
    let (source_snapshot, _, _) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(&source.chain_root_id, &source_thread_id)
        .map_err(internal)?
        .ok_or_else(|| internal("authoritative restore source disappeared"))?;
    if source_snapshot.status != ryeos_state::objects::ThreadStatus::Running
        || source_snapshot.project_authority != checkpoint.restore.source_project_authority
        || source_snapshot.admitted_launch_capsule_hash.as_deref()
            != Some(checkpoint.restore.source_launch_capsule_hash.as_str())
    {
        return Err(HandlerError::BadRequest(
            "checkpoint source authority differs from the current placement".into(),
        ));
    }
    if let Some(candidate) = checkpoint
        .restore
        .project_candidate_snapshot_hash
        .as_deref()
    {
        state
            .state_store
            .verify_project_snapshot_closure(candidate)
            .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    }
    let profile = state
        .state_store
        .credential_profile(&source.credential_profile_id)
        .map_err(internal)?
        .ok_or_else(|| internal("restore credential profile disappeared"))?;
    if profile.owner_principal != source.owner_principal
        || profile.state != "active"
        || profile.credential_generation != source.credential_generation
        || profile.lock_owner.is_some()
    {
        return Err(HandlerError::BadRequest(
            "restore credential profile is not active, unlocked, and generation-exact".into(),
        ));
    }
    let inner_capsule =
        load_persistent_session_capsule(&state, &source.admitted_capsule_hash).map_err(internal)?;
    let structured = inner_capsule
        .structured_session_profile
        .as_ref()
        .ok_or_else(|| internal("restore worker has no structured-session contract"))?;
    let portable_contract = structured
        .portable_state_contract()
        .map_err(internal)?
        .ok_or_else(|| HandlerError::BadRequest("worker profile is not portable".into()))?;
    if portable_contract != checkpoint.restore.portable_state.selector_contract {
        return Err(HandlerError::BadRequest(
            "portable-state selector contract changed since checkpoint".into(),
        ));
    }
    let credential_contract = structured
        .credential_subject_contract()
        .map_err(internal)?
        .ok_or_else(|| HandlerError::BadRequest("worker has no credential subject".into()))?;
    let sanitized_account = profile
        .sanitized_account
        .as_ref()
        .ok_or_else(|| internal("active credential profile has no sanitized account"))?;
    if credential_contract.contract_digest().map_err(internal)?
        != checkpoint.restore.credential_subject_contract_digest
        || credential_contract
            .derive_subject_digest(sanitized_account)
            .map_err(internal)?
            != checkpoint.restore.credential_subject_digest
    {
        return Err(HandlerError::BadRequest(
            "local credential does not represent the checkpoint workload account".into(),
        ));
    }
    let predecessor_tree = load_worker_checkpoint_predecessor_tree(&state, &checkpoint.restore)
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let portable_install = ryeos_app::private_artifact_home::install_portable_state_conditionally(
        &state.config.runtime_state_dir(),
        &profile.home_id,
        &portable_contract,
        &checkpoint.restore.upstream_session_id,
        predecessor_tree.as_ref(),
        &checkpoint.tree,
    )
    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let settlement = state
        .state_store
        .dedicated_session_checkpoint_settlement_digest(&source_thread_id)
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    if settlement != checkpoint.restore.pending_contact_settlement_digest {
        return Err(HandlerError::BadRequest(
            "worker contact frontier changed after checkpoint".into(),
        ));
    }

    let outer_capsule = state
        .state_store
        .admitted_launch_capsule(&source_thread_id)
        .map_err(internal)?
        .ok_or_else(|| internal("restore source launch capsule disappeared"))?;
    if outer_capsule.exact_program_hash != checkpoint.restore.outer_exact_program_hash {
        return Err(HandlerError::BadRequest(
            "worker exact program changed since checkpoint".into(),
        ));
    }
    let ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
        prepared_runtime_launch,
        ..
    } = &outer_capsule.execution_closure
    else {
        return Err(internal("restore source is not a managed runtime"));
    };
    let source_prepared: ryeos_executor::execution::launch_preparation::PreparedRuntimeLaunch =
        serde_json::from_value(prepared_runtime_launch.clone()).map_err(internal)?;
    if source_prepared.admitted_sessions.len() != checkpoint.restore.persistent_dependencies.len() {
        return Err(HandlerError::BadRequest(
            "worker dependency set changed since checkpoint".into(),
        ));
    }
    for (name, capsule_hash) in &source_prepared.admitted_sessions {
        let expected = checkpoint
            .restore
            .persistent_dependencies
            .get(name)
            .ok_or_else(|| HandlerError::BadRequest("worker dependency set changed".into()))?;
        let capsule = load_persistent_session_capsule(&state, capsule_hash).map_err(internal)?;
        if &expected.source_capsule_hash != capsule_hash
            || expected.exact_program_hash != capsule.exact_program_hash
        {
            return Err(HandlerError::BadRequest(
                "worker dependency identity changed since checkpoint".into(),
            ));
        }
    }

    let source_metadata = state
        .state_store
        .get_launch_metadata(&source_thread_id)
        .map_err(internal)?
        .ok_or_else(|| internal("restore source has no launch metadata"))?;
    let mut resume_context = source_metadata
        .resume_context
        .clone()
        .ok_or_else(|| internal("restore source has no resume context"))?;
    if let Some(candidate) = checkpoint
        .restore
        .project_candidate_snapshot_hash
        .as_deref()
    {
        resume_context.project_authority = resume_context
            .project_authority
            .transition_operational_generation(
                ryeos_state::objects::OperationalProjectAuthorityTransition::AdvancePinnedCowContinuation {
                    result_snapshot_hash: candidate,
                },
            )
            .map_err(internal)?;
        resume_context.original_snapshot_hash = Some(candidate.to_owned());
        resume_context.original_pushed_head_ref = None;
    }
    let successor_id = ryeos_app::thread_lifecycle::new_thread_id();
    let prepared =
        ryeos_executor::execution::launch::prepare_externally_restored_machine_successor_launch(
            &state,
            &successor_id,
            &resume_context,
            &source_thread_id,
        )
        .await
        .map_err(|error| HandlerError::BadRequest(error.to_string()))?;
    let mut initial_events = prepared
        .initial_audit_events()
        .map_err(|error| HandlerError::BadRequest(error.to_string()))?;
    let operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.worker_session.restore_operation.v1",
        "chain_root_id":source.chain_root_id,
        "source_thread_id":source_thread_id,
        "successor_thread_id":successor_id,
        "manifest_hash":checkpoint.manifest_hash,
    }))
    .map_err(internal)?;
    initial_events.push(ryeos_app::state_store::NewEventRecord {
        event_type: "worker_session.restored".to_owned(),
        storage_class: "indexed".to_owned(),
        payload: json!({
            "schema":1,
            "operation_id":operation_id,
            "chain_root_id":source.chain_root_id,
            "source_placement_thread_id":source_thread_id,
            "successor_placement_thread_id":successor_id,
            "manifest_hash":checkpoint.manifest_hash,
            "portable_state_tree_hash":checkpoint.restore.portable_state.incoming_tree_hash,
            "portable_state_install":match portable_install {
                ryeos_app::private_artifact_home::PortableStateInstallOutcome::AlreadyCurrent => "already_current",
                ryeos_app::private_artifact_home::PortableStateInstallOutcome::Advanced => "advanced",
            },
            "credential_subject_digest":checkpoint.restore.credential_subject_digest,
            "source_site_id":checkpoint.restore.source_site_id,
            "target_site_id":source_snapshot.current_site_id,
        }),
    });
    let continuation = state
        .threads
        .request_continuation_with_project_generation(
            &ryeos_app::thread_lifecycle::ThreadContinuationParams {
                thread_id: source_thread_id.clone(),
                reason: Some("worker_session_restore".to_owned()),
                completion: ryeos_runtime::TerminalCompletion {
                    status: ryeos_runtime::ThreadTerminalStatus::Continued,
                    outcome_code: Some("continued".to_owned()),
                    result: None,
                    error: None,
                    cost: None,
                    outputs: json!({}),
                    warnings: Vec::new(),
                },
            },
            &successor_id,
            &resume_context,
            prepared.launch_metadata(),
            checkpoint
                .restore
                .project_candidate_snapshot_hash
                .as_deref(),
            initial_events,
        )
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let prepared = prepared.with_persisted_birth_audit();
    drop(profile_operation);
    drop(root_operation);

    let task_state = (*state).clone();
    let task_id = successor_id.clone();
    let (handoff, ready) = ryeos_executor::execution::launch::LaunchHandoff::channel();
    let task = state
        .state_tasks
        .spawn(async move {
            ryeos_executor::execution::launch::launch_prepared_machine_successor_with_handoff(
                task_state, &task_id, prepared, &handoff,
            )
            .await
        })
        .map_err(|_| {
            internal("the daemon is shutting down; the worker successor was not launched")
        })?;
    let ready_thread_id = await_worker_resume_handoff(task, ready).await?;
    if ready_thread_id != successor_id {
        return Err(internal(
            "worker restore handoff returned another successor",
        ));
    }
    Ok(json!({
        "chain_root_id":continuation.chain_root_id,
        "source_placement_thread_id":continuation.source_thread_id,
        "placement_thread_id":continuation.successor_thread_id,
        "manifest_ref":req.manifest_ref,
        "delivery":"launched",
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffPreflightRequest {
    chain_root_id: String,
    remote: String,
    target_credential_profile_id: String,
}

async fn handoff_preflight(
    req: HandoffPreflightRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let initial = owned_session(&state, &ctx, &req.chain_root_id)?;
    let source_thread_id = initial.placement_thread_id.clone();
    let _disposition = disposition_operation_lock(&source_thread_id)
        .lock_owned()
        .await;
    let source = owned_session(&state, &ctx, &req.chain_root_id)?;
    if source.placement_thread_id != source_thread_id
        || matches!(
            source.state.as_str(),
            "terminal" | "published" | "discarded"
        )
    {
        return Err(HandlerError::BadRequest(
            "worker placement changed or terminalized during handoff preflight".into(),
        ));
    }
    let _root_operation = ryeos_app::hosted_operation::begin_hosted_root_operation_async(
        &state.state_store,
        &source_thread_id,
    )
    .await
    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let _profile_operation = ryeos_app::hosted_operation::acquire_credential_profile_operation(
        &source.credential_profile_id,
    )
    .await
    .map_err(internal)?;
    let source = state
        .state_store
        .dedicated_session(&source_thread_id)
        .map_err(internal)?
        .ok_or_else(|| internal("worker preflight source disappeared"))?;
    if source.state != "frozen"
        || source.current_turn_id.is_some()
        || source.send_boundary != "settled"
    {
        return Err(HandlerError::BadRequest(
            "handoff preflight requires an exact frozen, settled checkpoint source".into(),
        ));
    }
    let worker_instance_id = source
        .worker_instance_id
        .as_deref()
        .ok_or_else(|| internal("handoff preflight source has no retained worker identity"))?;
    let worker_boot_epoch = source
        .worker_boot_epoch
        .ok_or_else(|| internal("handoff preflight source has no retained worker epoch"))?;
    let worker = state
        .state_store
        .worker_process(worker_instance_id)
        .map_err(internal)?
        .ok_or_else(|| internal("handoff preflight source worker projection disappeared"))?;
    if worker.placement_thread_id != source_thread_id
        || worker.boot_epoch != worker_boot_epoch
        || worker.state != ryeos_app::runtime_db::WorkerProcessState::Dead
        || worker.cleanup_state != "reaped"
    {
        return Err(HandlerError::BadRequest(
            "handoff preflight requires proof that the exact source worker was reaped".into(),
        ));
    }
    let checkpoint_manifest_hash =
        load_worker_checkpoint_predecessor(&state, &source.chain_root_id)
            .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?
            .map(|(manifest_hash, _)| manifest_hash)
            .ok_or_else(|| {
                HandlerError::BadRequest(
                    "handoff preflight requires an authoritative source checkpoint".into(),
                )
            })?;
    let checkpoint = load_worker_checkpoint(
        &state,
        &source.chain_root_id,
        &format!("cas:{checkpoint_manifest_hash}"),
    )
    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    if checkpoint.restore.source_position.placement_thread_id != source_thread_id
        || checkpoint.restore.project_candidate_snapshot_hash != source.candidate_snapshot_hash
    {
        return Err(HandlerError::BadRequest(
            "handoff preflight checkpoint differs from the frozen source placement".into(),
        ));
    }
    let upstream_session_id = source.remote_thread_id.clone().ok_or_else(|| {
        HandlerError::BadRequest("worker has no resumable upstream session".into())
    })?;
    let profile = state
        .state_store
        .credential_profile(&source.credential_profile_id)
        .map_err(internal)?
        .ok_or_else(|| internal("worker credential profile disappeared"))?;
    if profile.owner_principal != source.owner_principal
        || profile.state != "active"
        || profile.credential_generation != source.credential_generation
    {
        return Err(HandlerError::BadRequest(
            "source credential profile is not active and generation-exact".into(),
        ));
    }
    let sanitized_account = profile
        .sanitized_account
        .as_ref()
        .ok_or_else(|| internal("active source credential profile has no sanitized account"))?;
    let inner_capsule =
        load_persistent_session_capsule(&state, &source.admitted_capsule_hash).map_err(internal)?;
    let structured = inner_capsule
        .structured_session_profile
        .as_ref()
        .ok_or_else(|| internal("worker capsule has no structured-session contract"))?;
    structured
        .portable_state_contract()
        .map_err(internal)?
        .ok_or_else(|| HandlerError::BadRequest("worker profile is not portable".into()))?;
    let credential_contract = structured
        .credential_subject_contract()
        .map_err(internal)?
        .ok_or_else(|| {
            HandlerError::BadRequest("worker profile has no credential subject".into())
        })?;
    let credential_subject_contract_digest =
        credential_contract.contract_digest().map_err(internal)?;
    let credential_subject_digest = credential_contract
        .derive_subject_digest(sanitized_account)
        .map_err(internal)?;

    let (source_snapshot, source_event, source_chain_head_hash) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(&source.chain_root_id, &source_thread_id)
        .map_err(internal)?
        .ok_or_else(|| internal("authoritative preflight source disappeared"))?;
    let source_event_hash = source_event
        .and_then(|event| event.event_hash)
        .ok_or_else(|| internal("preflight source has no authoritative last event"))?;
    let source_head = state
        .state_store
        .with_state_db(|db| db.read_generic_head_ref("chains", &source.chain_root_id))
        .map_err(internal)?
        .ok_or_else(|| internal("preflight source has no signed chain head"))?;
    if source_head.signer != state.identity.fingerprint() {
        return Err(internal("preflight source head is not owned by this node"));
    }
    if source_head.target_hash != source_chain_head_hash {
        return Err(HandlerError::BadRequest(
            "worker placement changed during handoff preflight".into(),
        ));
    }
    let source_launch_capsule_hash = source_snapshot
        .admitted_launch_capsule_hash
        .clone()
        .ok_or_else(|| internal("preflight source has no launch capsule"))?;
    let source_metadata = state
        .state_store
        .get_launch_metadata(&source_thread_id)
        .map_err(internal)?
        .ok_or_else(|| internal("preflight source has no launch metadata"))?;
    // The source's recorded stop policy is node-local and never transferred:
    // every launch resolves its own from the signed execution config, so the
    // target records the policy its own config grants when it attaches.
    source_metadata.validate().map_err(internal)?;
    let source_capsule = source_metadata
        .admitted_launch_capsule()
        .map_err(internal)?
        .ok_or_else(|| internal("preflight source metadata has no launch capsule"))?;
    if source_capsule.content_hash().map_err(internal)? != source_launch_capsule_hash {
        return Err(internal("preflight source launch capsule changed"));
    }
    let sealed =
        ryeos_app::thread_lifecycle::SealedRootExecutionRequest::decode_from_admitted_capsule(
            &source_capsule,
        )
        .map_err(internal)?;
    source_capsule
        .validate_durable_handoff_eligibility()
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let source_credential_profile_id = sealed
        .validate_worker_handoff_source(
            &source.owner_principal,
            state.threads.site_id(),
            &source_snapshot.origin_site_id,
        )
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    if source_credential_profile_id != source.credential_profile_id {
        return Err(HandlerError::BadRequest(
            "source launch capsule contradicts its hosted session authority".into(),
        ));
    }
    let source_project_path = source_capsule
        .project_authority
        .project_root_projection()
        .map(PathBuf::from)
        .ok_or_else(|| {
            HandlerError::BadRequest("preflight source has no stable project endpoint".into())
        })?;
    let report =
        crate::remote::config::load_remotes_report(&state.config.app_root).map_err(internal)?;
    let loaded_remote = crate::remote::config::get_loaded_remote(&report.remotes, &req.remote)
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let binding =
        crate::remote::config::resolve_loaded_project_binding(&loaded_remote, &source_project_path)
            .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    if binding.sync_scope != crate::remote::config::ProjectSyncScope::FullProject {
        return Err(HandlerError::BadRequest(
            "worker handoff preflight requires a configured full_project route".into(),
        ));
    }
    let target_site_id = loaded_remote.config.site_id.clone();
    if target_site_id == state.threads.site_id() {
        return Err(HandlerError::BadRequest(
            "handoff preflight target is the current site".into(),
        ));
    }
    let project_route_digest = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.worker_project_route.v1",
        "remote":loaded_remote.config.name,
        "source_site_id":state.threads.site_id(),
        "target_site_id":target_site_id,
        "source_project_path":binding.local_project_path,
        "target_project_path":binding.remote_project_path,
        "sync_scope":"full_project",
    }))
    .map_err(internal)?;
    let follow_delivery_reservation_attestation_hash = state
        .state_store
        .prepare_remote_follow_delivery_reservation(
            &source.chain_root_id,
            &source.owner_principal,
            state.threads.site_id(),
        )
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?
        .map(|(hash, _attestation)| hash);
    let preflight_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.worker_session_handoff_preflight_operation.v2",
        "owner_principal":source.owner_principal,
        "chain_root_id":source.chain_root_id,
        "origin_site_id":source_snapshot.origin_site_id,
        "source_site_id":state.threads.site_id(),
        "target_site_id":target_site_id,
        "source_placement_thread_id":source_thread_id,
        "source_chain_head_hash":source_head.target_hash,
        "source_last_event_hash":source_event_hash,
        "source_launch_capsule_hash":source_launch_capsule_hash,
        "project_route_digest":project_route_digest,
        "target_project_path":binding.remote_project_path,
        "target_credential_profile_id":req.target_credential_profile_id,
        "upstream_session_id":upstream_session_id,
        "credential_subject_contract_digest":credential_subject_contract_digest,
        "credential_subject_digest":credential_subject_digest,
        "follow_delivery_reservation_attestation_hash":follow_delivery_reservation_attestation_hash,
    }))
    .map_err(internal)?;
    let successor_placement_thread_id = format!("T-handoff-{}", &preflight_id[..32]);
    let request = ryeos_app::worker_handoff::WorkerPlacementPreflightRequest {
        preflight_id: preflight_id.clone(),
        owner_principal: source.owner_principal.clone(),
        chain_root_id: source.chain_root_id.clone(),
        origin_site_id: source_snapshot.origin_site_id.clone(),
        source_site_id: state.threads.site_id().to_owned(),
        target_site_id: target_site_id.clone(),
        source_placement_thread_id: source_thread_id.clone(),
        successor_placement_thread_id: successor_placement_thread_id.clone(),
        source_chain_head_hash: source_head.target_hash.clone(),
        source_last_event_hash: source_event_hash,
        source_launch_capsule_hash,
        target_project_path: binding.remote_project_path.clone(),
        project_route_digest,
        target_credential_profile_id: req.target_credential_profile_id.clone(),
        upstream_session_id,
        credential_subject_contract_digest,
        credential_subject_digest,
        follow_delivery_reservation_attestation_hash,
    };
    request.validate().map_err(internal)?;
    retain_preflight_read_grant(&state, &req.remote, &request).map_err(internal)?;
    let target_client =
        crate::remote::client::RemoteClient::from_remote_cfg(&state, &loaded_remote.config)?;
    let target_value = target_client
        .execute_service_result_with_total_timeout(
            ryeos_app::worker_handoff::WORKER_PLACEMENT_PREFLIGHT_SERVICE,
            &BTreeMap::new(),
            None,
            &serde_json::to_value(&request).map_err(internal)?,
            &ryeos_app::execution_policy::ExecutionPolicy::projectless(
                ryeos_app::execution_policy::ExecutionResponse::Wait,
            ),
            WORKER_SESSION_HANDOFF_PEER_CALL_TIMEOUT,
            None,
        )
        .await
        .map_err(|error| {
            crate::remote::client::map_remote_call_error(error, "target placement preflight")
        })?;
    let response: ryeos_app::worker_handoff::WorkerPlacementPreflightResponse =
        serde_json::from_value(target_value)
            .map_err(|error| internal(format!("decode target preflight response: {error}")))?;
    let target_key = loaded_remote
        .config
        .pinned_signing_key()
        .map_err(internal)?;
    response
        .validate_against(&request, &target_key)
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let target_node_client =
        crate::remote::client::RemoteClient::from_remote_cfg(&state, &loaded_remote.config)?;
    let target_closure_options =
        crate::remote::client::NodeAdmittedObjectsClosureRequestOptions::for_node(
            &state,
            crate::remote::client::ObjectsClosureRequestOptions {
                allow_incomplete: false,
                allow_untransported_large_objects: true,
                ..Default::default()
            },
        )
        .map_err(internal)?;
    let reservation_entry =
        if let Some(hash) = &request.follow_delivery_reservation_attestation_hash {
            let authority = state
                .state_store
                .pinned_state_authority()
                .map_err(internal)?;
            let guard = authority.acquire_shared_guard().map_err(internal)?;
            authority.ensure_guard(&guard).map_err(internal)?;
            let value = authority
                .cas_store()
                .map_err(internal)?
                .get_object(hash)
                .map_err(internal)?
                .ok_or_else(|| internal("local follow delivery reservation disappeared"))?;
            let bytes = lillux::canonical_json(&value)
                .map_err(internal)?
                .into_bytes();
            if lillux::sha256_hex(&bytes) != *hash {
                return Err(internal("local follow delivery reservation changed digest"));
            }
            Some(ryeos_state::sync::SyncEntry {
                hash: hash.clone(),
                is_blob: false,
                data: bytes,
            })
        } else {
            None
        };
    let target_fetch_options = match reservation_entry.as_ref() {
        Some(entry) => target_closure_options
            .reserving_supplemental_entry(entry)
            .map_err(internal)?,
        None => target_closure_options.clone(),
    };
    let target_closure = target_node_client
        .objects_closure_get_with_total_timeout(
            &crate::objects_read_scope::ReadRoot::Placement {
                placement_id: request.preflight_id.clone(),
            },
            std::slice::from_ref(&response.preflight_attestation_hash),
            target_fetch_options,
            WORKER_SESSION_HANDOFF_PEER_CALL_TIMEOUT,
        )
        .await
        .map_err(|error| {
            crate::remote::client::map_remote_call_error(error, "fetch target preflight receipt")
        })?;
    crate::remote::import::require_local_large_object_dependencies(
        &state,
        &target_closure.closure.large_object_hashes,
    )
    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let mut payload = crate::remote::import::closure_response_to_export_payload(
        &format!("worker-preflight:{preflight_id}"),
        &response.preflight_attestation_hash,
        &target_closure.entries,
    )
    .map_err(internal)?;
    if let Some(entry) = reservation_entry {
        crate::remote::import::append_admitted_supplemental_entry(
            &mut payload,
            entry,
            target_closure_options.limits(),
        )
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    }
    let operation = ryeos_app::worker_handoff::WorkerPlacementPreflightJobOperation::from_request(
        ryeos_app::worker_handoff::WorkerHandoffJobRole::Source,
        req.remote.clone(),
        &request,
    )
    .map_err(internal)?;
    let job_id = source_preflight_job_id(&preflight_id);
    let (_, existing_job) =
        state
            .state_store
            .stage_sync_payload_and_create_job(
                &payload,
                &ryeos_state::sync::ImportAttribution {
                    source_principal: Some(loaded_remote.config.principal_id.clone()),
                    source_peer: Some(req.remote.clone()),
                    job_id: Some(job_id.clone()),
                },
                &ryeos_state::NewSyncJob {
                    job_id: job_id.clone(),
                    operation_type:
                        ryeos_app::worker_handoff::WORKER_SESSION_HANDOFF_PREFLIGHT_OPERATION
                            .to_owned(),
                    operation: operation.to_value().map_err(internal)?,
                    peer: Some(req.remote),
                    roots: {
                        let mut roots = vec![response.preflight_attestation_hash.clone()];
                        if let Some(hash) = &request.follow_delivery_reservation_attestation_hash {
                            roots.push(hash.clone());
                        }
                        roots
                    },
                    heads: vec![request.source_chain_head_hash.clone()],
                    max_attempts: 4,
                },
            )
            .map_err(internal)?;
    if existing_job.state == ryeos_state::SyncJobState::Completed {
        let retained: ryeos_app::worker_handoff::WorkerPlacementPreflightResponse =
            serde_json::from_value(
                existing_job
                    .result
                    .ok_or_else(|| internal("completed source preflight has no result"))?,
            )
            .map_err(internal)?;
        if retained != response {
            return Err(internal(
                "completed source preflight differs from the target's idempotent receipt",
            ));
        }
    } else {
        let attempt_id = begin_worker_handoff_attempt(
            &state,
            &job_id,
            "preflight_complete",
            "source-handoff-preflight",
        )
        .map_err(internal)?;
        settle_worker_handoff_attempt(
            &state,
            &job_id,
            &attempt_id,
            ryeos_state::SyncJobAttemptState::Completed,
            ryeos_state::SyncJobState::Completed,
            "preflight_complete",
            None,
            Some(serde_json::to_value(&response).map_err(internal)?),
        )
        .map_err(internal)?;
    }
    Ok(json!({
        "preflight_id":preflight_id,
        "preflight_attestation_hash":response.preflight_attestation_hash,
        "chain_root_id":source.chain_root_id,
        "source_placement_thread_id":source_thread_id,
        "successor_placement_thread_id":successor_placement_thread_id,
        "target_site_id":target_site_id,
        "target_project_head_hash":response.evidence.target_project_head_hash,
        "target_credential_generation":response.evidence.target_credential_generation,
        "status":"eligible",
    }))
}

/// Operation type of the retained record that lets the target read this
/// node's preflight inputs while the preflight is in flight.
const PREFLIGHT_READ_GRANT_OPERATION: &str = "worker_session_handoff_preflight_read_grant";

/// The target reads the source chain head (and any follow reservation) back
/// from this node while it answers the preflight, before the source preflight
/// job exists. Retain, before contacting the target, exactly what the target
/// may read and who it is, so the read is authorized by this node's own record
/// of the placement rather than by the target's say-so.
fn retain_preflight_read_grant(
    state: &AppState,
    remote: &str,
    request: &ryeos_app::worker_handoff::WorkerPlacementPreflightRequest,
) -> Result<()> {
    let job_id = format!("worker-handoff-preflight-grant:{}", request.preflight_id);
    if state
        .state_store
        .with_state_db(|db| db.get_sync_job(&job_id))?
        .is_some()
    {
        return Ok(());
    }
    let mut roots = vec![request.source_chain_head_hash.clone()];
    roots.extend(
        request
            .follow_delivery_reservation_attestation_hash
            .iter()
            .cloned(),
    );
    state.state_store.with_state_db(|db| {
        db.create_sync_job(&ryeos_state::NewSyncJob {
            job_id: job_id.clone(),
            operation_type: PREFLIGHT_READ_GRANT_OPERATION.to_owned(),
            operation: json!({
                "operation_type": PREFLIGHT_READ_GRANT_OPERATION,
                "preflight_id": request.preflight_id,
                "source_chain_head_hash": request.source_chain_head_hash,
                "follow_delivery_reservation_attestation_hash":
                    request.follow_delivery_reservation_attestation_hash,
            }),
            peer: Some(remote.to_owned()),
            roots,
            heads: vec![request.source_chain_head_hash.clone()],
            max_attempts: 1,
        })
        .map(|_| ())
    })
}

fn source_preflight_job_id(preflight_id: &str) -> String {
    format!("worker-handoff-preflight-source:{preflight_id}")
}

#[cfg(any(test, feature = "handoff-test-support"))]
fn reach_source_handoff_phase_cut(
    state: &AppState,
    boundary: ryeos_app::worker_handoff::test_support::HandoffCrashBoundary,
    operation: &ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
) -> anyhow::Result<()> {
    if let Some(gate) = state
        .extensions
        .get::<ryeos_app::worker_handoff::test_support::HandoffPhaseGate>()
    {
        gate.reach(boundary, operation)?;
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffRequest {
    chain_root_id: String,
    manifest_ref: String,
    remote: String,
    target_credential_profile_id: String,
    preflight_id: String,
}

async fn handoff(
    req: HandoffRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    #[cfg(any(test, feature = "handoff-test-support"))]
    let qualification_started = lillux::time::MonotonicTimer::start();
    if let Some(recovered) = resume_committed_handoff(&req, &ctx, &state).await? {
        return Ok(recovered);
    }
    let initial = owned_session(&state, &ctx, &req.chain_root_id)?;
    let source_thread_id = initial.placement_thread_id.clone();
    let _disposition = disposition_operation_lock(&source_thread_id)
        .lock_owned()
        .await;
    let source = owned_session(&state, &ctx, &req.chain_root_id)?;
    if source.placement_thread_id != source_thread_id {
        return Err(HandlerError::BadRequest(
            "worker placement changed while handoff was reserved".into(),
        ));
    }
    let mut root_terminalization =
        ryeos_app::hosted_operation::begin_hosted_root_terminalization_async(
            &state.state_store,
            &source_thread_id,
        )
        .await
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let _profile_operation = ryeos_app::hosted_operation::acquire_credential_profile_operation(
        &source.credential_profile_id,
    )
    .await
    .map_err(internal)?;
    let source = state
        .state_store
        .dedicated_session(&source_thread_id)
        .map_err(internal)?
        .ok_or_else(|| internal("worker handoff source disappeared"))?;
    if source.state != "frozen"
        || source.current_turn_id.is_some()
        || source.send_boundary != "settled"
    {
        return Err(HandlerError::BadRequest(
            "handoff requires an exact frozen, settled checkpoint source".into(),
        ));
    }
    let worker_instance_id = source
        .worker_instance_id
        .as_deref()
        .ok_or_else(|| internal("handoff source has no retained worker identity"))?;
    let worker = state
        .state_store
        .worker_process(worker_instance_id)
        .map_err(internal)?
        .ok_or_else(|| internal("handoff source worker projection disappeared"))?;
    if !exact_reaped_source_worker_authority(
        &source_thread_id,
        source.worker_boot_epoch,
        &worker.placement_thread_id,
        worker.boot_epoch,
        worker.state,
        &worker.cleanup_state,
    ) {
        return Err(HandlerError::BadRequest(
            "handoff requires proof that the exact source worker was reaped".into(),
        ));
    }
    #[cfg(any(test, feature = "handoff-test-support"))]
    let checkpoint_started = lillux::time::MonotonicTimer::start();
    let checkpoint = load_worker_checkpoint(&state, &source.chain_root_id, &req.manifest_ref)
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    #[cfg(any(test, feature = "handoff-test-support"))]
    let checkpoint_load_ms = checkpoint_started.elapsed_millis();
    if checkpoint.restore.project_candidate_snapshot_hash != source.candidate_snapshot_hash {
        return Err(HandlerError::BadRequest(
            "handoff checkpoint candidate differs from the frozen source".into(),
        ));
    }
    let (source_snapshot, source_event, source_chain_head_hash) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(&source.chain_root_id, &source_thread_id)
        .map_err(internal)?
        .ok_or_else(|| internal("authoritative handoff source disappeared"))?;
    let source_event_hash = source_event
        .and_then(|event| event.event_hash)
        .ok_or_else(|| internal("handoff source has no authoritative last event"))?;
    let launch_capsule_hash = source_snapshot
        .admitted_launch_capsule_hash
        .as_deref()
        .ok_or_else(|| internal("handoff source has no launch capsule"))?
        .to_owned();
    let source_head = state
        .state_store
        .with_state_db(|db| db.read_generic_head_ref("chains", &source.chain_root_id))
        .map_err(internal)?
        .ok_or_else(|| internal("handoff source has no signed chain head"))?;
    if source_head.signer != state.identity.fingerprint() {
        return Err(internal("handoff source head is not owned by this node"));
    }
    if source_head.target_hash != source_chain_head_hash {
        return Err(HandlerError::BadRequest(
            "worker placement changed during handoff".into(),
        ));
    }
    let source_metadata = state
        .state_store
        .get_launch_metadata(&source_thread_id)
        .map_err(internal)?
        .ok_or_else(|| internal("handoff source has no launch metadata"))?;
    // The source's recorded stop policy is node-local and never transferred:
    // every launch resolves its own from the signed execution config, so the
    // target records the policy its own config grants when it attaches.
    source_metadata.validate().map_err(internal)?;
    let source_capsule = source_metadata
        .admitted_launch_capsule()
        .map_err(internal)?
        .ok_or_else(|| internal("handoff source metadata has no launch capsule"))?;
    if source_capsule.content_hash().map_err(internal)? != launch_capsule_hash {
        return Err(internal("handoff source launch capsule changed"));
    }
    let sealed =
        ryeos_app::thread_lifecycle::SealedRootExecutionRequest::decode_from_admitted_capsule(
            &source_capsule,
        )
        .map_err(internal)?;
    source_capsule
        .validate_durable_handoff_eligibility()
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let source_credential_profile_id = sealed
        .validate_worker_handoff_source(
            &source.owner_principal,
            state.threads.site_id(),
            &source_snapshot.origin_site_id,
        )
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    if source_credential_profile_id != source.credential_profile_id {
        return Err(HandlerError::BadRequest(
            "source launch capsule contradicts its hosted session authority".into(),
        ));
    }
    let source_project_path = source_capsule
        .project_authority
        .project_root_projection()
        .map(PathBuf::from)
        .ok_or_else(|| {
            HandlerError::BadRequest("handoff source has no stable project endpoint".into())
        })?;
    let report =
        crate::remote::config::load_remotes_report(&state.config.app_root).map_err(internal)?;
    let loaded_remote = crate::remote::config::get_loaded_remote(&report.remotes, &req.remote)
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let binding =
        crate::remote::config::resolve_loaded_project_binding(&loaded_remote, &source_project_path)
            .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    if binding.sync_scope != crate::remote::config::ProjectSyncScope::FullProject {
        return Err(HandlerError::BadRequest(
            "worker handoff requires a configured full_project route".into(),
        ));
    }
    let target_site_id = loaded_remote.config.site_id.clone();
    if target_site_id == state.threads.site_id() {
        return Err(HandlerError::BadRequest(
            "cross-site handoff target is the current site".into(),
        ));
    }
    let route_digest = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.worker_project_route.v1",
        "remote":loaded_remote.config.name,
        "source_site_id":state.threads.site_id(),
        "target_site_id":target_site_id,
        "source_project_path":binding.local_project_path,
        "target_project_path":binding.remote_project_path,
        "sync_scope":"full_project",
    }))
    .map_err(internal)?;
    let preflight_job = state
        .state_store
        .with_state_db(|db| db.get_sync_job(&source_preflight_job_id(&req.preflight_id)))
        .map_err(internal)?
        .ok_or_else(|| HandlerError::BadRequest("handoff preflight does not exist".into()))?;
    if preflight_job.state != ryeos_state::SyncJobState::Completed {
        return Err(HandlerError::BadRequest(
            "handoff preflight has not completed".into(),
        ));
    }
    let preflight_operation =
        ryeos_app::worker_handoff::WorkerPlacementPreflightJobOperation::from_value(
            preflight_job.operation,
        )
        .map_err(internal)?;
    let preflight_response: ryeos_app::worker_handoff::WorkerPlacementPreflightResponse =
        serde_json::from_value(
            preflight_job
                .result
                .ok_or_else(|| internal("completed handoff preflight has no result"))?,
        )
        .map_err(internal)?;
    let target_key = loaded_remote
        .config
        .pinned_signing_key()
        .map_err(internal)?;
    preflight_response
        .preflight_attestation
        .verify_with_key(&target_key)
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let preflight_evidence =
        ryeos_app::worker_handoff::WorkerPlacementPreflightEvidence::from_attestation(
            &preflight_response.preflight_attestation,
        )
        .map_err(internal)?;
    let preflight_digest = ryeos_state::objects::canonical_value_digest(
        &preflight_response.preflight_attestation.to_value(),
    )
    .map_err(internal)?;
    let differing: Vec<&str> = [
        (
            "preflight_operation.role",
            preflight_operation.role != ryeos_app::worker_handoff::WorkerHandoffJobRole::Source,
        ),
        (
            "preflight_operation.preflight_id",
            preflight_operation.preflight_id != req.preflight_id,
        ),
        (
            "preflight_operation.owner_principal",
            preflight_operation.owner_principal != source.owner_principal,
        ),
        (
            "preflight_operation.chain_root_id",
            preflight_operation.chain_root_id != source.chain_root_id,
        ),
        (
            "preflight_operation.source_site_id",
            preflight_operation.source_site_id != state.threads.site_id(),
        ),
        (
            "preflight_operation.target_site_id",
            preflight_operation.target_site_id != target_site_id,
        ),
        (
            "preflight_operation.source_placement_thread_id",
            preflight_operation.source_placement_thread_id != source_thread_id,
        ),
        (
            "preflight_operation.source_chain_head_hash",
            preflight_operation.source_chain_head_hash != source_head.target_hash,
        ),
        (
            "preflight_operation.source_last_event_hash",
            preflight_operation.source_last_event_hash != source_event_hash,
        ),
        (
            "preflight_operation.target_project_path",
            preflight_operation.target_project_path != binding.remote_project_path,
        ),
        (
            "preflight_operation.project_route_digest",
            preflight_operation.project_route_digest != route_digest,
        ),
        (
            "preflight_operation.target_credential_profile_id",
            preflight_operation.target_credential_profile_id != req.target_credential_profile_id,
        ),
        (
            "preflight_operation.follow_delivery_reservation_attestation_hash",
            preflight_operation.follow_delivery_reservation_attestation_hash
                != preflight_evidence.follow_delivery_reservation_attestation_hash,
        ),
        (
            "preflight_operation.peer_remote_name",
            preflight_operation.peer_remote_name != req.remote,
        ),
        (
            "preflight_response.preflight_attestation_hash",
            preflight_response.preflight_attestation_hash != preflight_digest,
        ),
        (
            "preflight_evidence.preflight_id",
            preflight_evidence.preflight_id != req.preflight_id,
        ),
        (
            "preflight_evidence.source_chain_head_hash",
            preflight_evidence.source_chain_head_hash != source_head.target_hash,
        ),
        (
            "preflight_evidence.source_last_event_hash",
            preflight_evidence.source_last_event_hash != source_event_hash,
        ),
        (
            "preflight_evidence.source_launch_capsule_hash",
            preflight_evidence.source_launch_capsule_hash != launch_capsule_hash,
        ),
        (
            "preflight_evidence.target_project_path",
            preflight_evidence.target_project_path != binding.remote_project_path,
        ),
        (
            "preflight_evidence.project_route_digest",
            preflight_evidence.project_route_digest != route_digest,
        ),
        (
            "preflight_evidence.target_credential_profile_id",
            preflight_evidence.target_credential_profile_id != req.target_credential_profile_id,
        ),
    ]
    .into_iter()
    .filter_map(|(name, differs)| differs.then_some(name))
    .collect();
    if !differing.is_empty() {
        return Err(HandlerError::BadRequest(format!(
            "handoff request differs from its completed target preflight in: {}",
            differing.join(", ")
        )));
    }
    let authority = state
        .state_store
        .pinned_state_authority()
        .map_err(internal)?;
    let guard = authority.acquire_shared_guard().map_err(internal)?;
    #[cfg(any(test, feature = "handoff-test-support"))]
    let closure_verification_started = lillux::time::MonotonicTimer::start();
    ryeos_state::sync::verify_chain_closure_anchored_pinned(
        &authority.cas_store().map_err(internal)?,
        &source.chain_root_id,
        &source_head.target_hash,
        &preflight_evidence.source_chain_head_hash,
    )
    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    drop(guard);
    #[cfg(any(test, feature = "handoff-test-support"))]
    let closure_verification_ms = closure_verification_started.elapsed_millis();
    let operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.worker_session_handoff_operation.v1",
        "preflight_id":req.preflight_id,
        "preflight_attestation_hash":preflight_response.preflight_attestation_hash,
        "owner_principal":source.owner_principal,
        "chain_root_id":source.chain_root_id,
        "source_site_id":state.threads.site_id(),
        "target_site_id":target_site_id,
        "source_placement_thread_id":source_thread_id,
        "source_chain_head_hash":source_head.target_hash,
        "source_last_event_hash":source_event_hash,
        "checkpoint_manifest_hash":checkpoint.manifest_hash,
        "project_route_digest":route_digest,
        "target_credential_profile_id":req.target_credential_profile_id,
        "follow_delivery_reservation_attestation_hash":preflight_evidence.follow_delivery_reservation_attestation_hash.clone(),
    }))
    .map_err(internal)?;
    let successor_thread_id = preflight_evidence.successor_placement_thread_id.clone();
    let project_candidate_snapshot_hash = checkpoint
        .restore
        .project_candidate_snapshot_hash
        .as_deref()
        .ok_or_else(|| {
            HandlerError::BadRequest("remote handoff checkpoint has no project candidate".into())
        })?;
    let source_accounting_frontier = match (
        state.accounting.as_ref(),
        source_metadata.accounting_scope.as_ref(),
    ) {
        (Some(accounting), Some(scope)) => Some(
            accounting
                .handoff_frontier(
                    &operation_id,
                    &source_thread_id,
                    &source.chain_root_id,
                    scope,
                )
                .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?,
        ),
        (None, Some(_)) => {
            return Err(internal(
                "accounted handoff source has no available accounting ledger",
            ));
        }
        (_, None) => None,
    };
    let prepared_transfer = ryeos_app::worker_handoff::prepare_placement_transfer_manifest(
        &operation_id,
        &source.owner_principal,
        &source.chain_root_id,
        &source_snapshot.origin_site_id,
        state.threads.site_id(),
        &target_site_id,
        &source_thread_id,
        &successor_thread_id,
        &source_head.target_hash,
        &source_event_hash,
        &checkpoint.manifest_hash,
        project_candidate_snapshot_hash,
        &launch_capsule_hash,
    )
    .map_err(internal)?;
    let transfer_manifest_hash = prepared_transfer.object_hash().map_err(internal)?;
    let operation = ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation::new(
        ryeos_app::worker_handoff::WorkerHandoffJobRole::Source,
        operation_id.clone(),
        req.preflight_id.clone(),
        preflight_response.preflight_attestation_hash.clone(),
        source.owner_principal.clone(),
        source.chain_root_id.clone(),
        source_snapshot.origin_site_id.clone(),
        state.threads.site_id().to_owned(),
        target_site_id.clone(),
        source_thread_id.clone(),
        successor_thread_id.clone(),
        source_head.target_hash.clone(),
        source_event_hash.clone(),
        checkpoint.manifest_hash.clone(),
        transfer_manifest_hash.clone(),
        req.remote.clone(),
        binding.local_project_path.display().to_string(),
        binding.remote_project_path.clone(),
        route_digest.clone(),
        req.target_credential_profile_id.clone(),
        preflight_evidence
            .follow_delivery_reservation_attestation_hash
            .clone(),
    )
    .map_err(internal)?;
    let job_id = format!("worker-handoff-source:{operation_id}");
    let exported_progress =
        ryeos_app::worker_handoff::WorkerSessionHandoffProgress::source_exported(
            operation_id.clone(),
        )
        .map_err(internal)?;
    #[cfg(any(test, feature = "handoff-test-support"))]
    reach_source_handoff_phase_cut(
        &state,
        ryeos_app::worker_handoff::test_support::HandoffCrashBoundary::SourceBeforeExportPublication,
        &operation,
    )
    .map_err(internal)?;
    let retained_source_job = state
        .state_store
        .create_worker_handoff_source_job(
            &prepared_transfer,
            &ryeos_state::NewSyncJob {
                job_id: job_id.clone(),
                operation_type: ryeos_app::worker_handoff::WORKER_SESSION_HANDOFF_OPERATION
                    .to_owned(),
                operation: operation.to_value().map_err(internal)?,
                peer: Some(req.remote.clone()),
                roots: {
                    let mut roots = vec![
                        transfer_manifest_hash.clone(),
                        preflight_response.preflight_attestation_hash.clone(),
                    ];
                    if let Some(hash) =
                        &preflight_evidence.follow_delivery_reservation_attestation_hash
                    {
                        roots.push(hash.clone());
                    }
                    roots
                },
                heads: vec![source_head.target_hash.clone()],
                max_attempts: ryeos_app::worker_handoff::WORKER_SESSION_HANDOFF_MAX_ATTEMPTS,
            },
            &exported_progress,
        )
        .map_err(internal)?;
    match retained_source_job.state {
        ryeos_state::SyncJobState::Completed => {
            return match validate_source_handoff_terminal(&state, &retained_source_job, &operation)
                .map_err(internal)?
            {
                ValidatedSourceHandoffTerminal::Completed(adopted) => {
                    handoff_response(&operation, &adopted)
                }
                ValidatedSourceHandoffTerminal::TargetCompleted(completion) => {
                    target_completed_handoff_response(&operation, &completion)
                }
                _ => Err(internal(
                    "completed source handoff validated as a non-success terminal",
                )),
            };
        }
        ryeos_state::SyncJobState::Cancelled => {
            let ValidatedSourceHandoffTerminal::Cancelled(_receipt) =
                validate_source_handoff_terminal(&state, &retained_source_job, &operation)
                    .map_err(internal)?
            else {
                return Err(internal(
                    "cancelled source handoff validated as another terminal",
                ));
            };
            return Err(HandlerError::Conflict(
                "worker handoff was durably aborted".into(),
            ));
        }
        ryeos_state::SyncJobState::Failed => {
            let ValidatedSourceHandoffTerminal::Failed(failure) =
                validate_source_handoff_terminal(&state, &retained_source_job, &operation)
                    .map_err(internal)?
            else {
                return Err(internal(
                    "failed source handoff validated as another terminal",
                ));
            };
            return Err(target_terminal_failure_conflict(&failure));
        }
        ryeos_state::SyncJobState::Planned
        | ryeos_state::SyncJobState::Running
        | ryeos_state::SyncJobState::Retryable => {
            let retained_progress = retained_source_job
                .result
                .map(ryeos_app::worker_handoff::WorkerSessionHandoffProgress::from_value)
                .transpose()
                .map_err(internal)?
                .ok_or_else(|| internal("active source handoff has no durable progress"))?;
            if retained_progress.operation_id != operation.operation_id {
                return Err(internal(
                    "active source handoff progress belongs to another operation",
                ));
            }
            if retained_progress.phase
                == ryeos_app::worker_handoff::WorkerHandoffPhase::AbortAuthorized
            {
                return Err(HandlerError::Conflict(
                    "worker handoff abort authority is already durable".into(),
                ));
            }
        }
    }
    #[cfg(any(test, feature = "handoff-test-support"))]
    reach_source_handoff_phase_cut(
        &state,
        ryeos_app::worker_handoff::test_support::HandoffCrashBoundary::SourceExportPublished,
        &operation,
    )
    .map_err(internal)?;

    let prepare_request = ryeos_app::worker_handoff::WorkerPlacementPrepareRequest {
        preflight_id: req.preflight_id.clone(),
        preflight_attestation_hash: preflight_response.preflight_attestation_hash.clone(),
        operation_id: operation_id.clone(),
        chain_root_id: source.chain_root_id.clone(),
        source_site_id: state.threads.site_id().to_owned(),
        target_site_id: target_site_id.clone(),
        source_chain_head_hash: source_head.target_hash.clone(),
        transfer_manifest_hash: transfer_manifest_hash.clone(),
        target_project_path: binding.remote_project_path.clone(),
        project_route_digest: route_digest,
        target_credential_profile_id: req.target_credential_profile_id.clone(),
        follow_delivery_reservation_attestation_hash: preflight_evidence
            .follow_delivery_reservation_attestation_hash
            .clone(),
        source_accounting_frontier: source_accounting_frontier.clone(),
    };
    let target_client =
        crate::remote::client::RemoteClient::from_remote_cfg(&state, &loaded_remote.config)?;
    let prepare_attempt =
        begin_worker_handoff_attempt(&state, &job_id, "target_prepare", "source-handoff")?;
    #[cfg(any(test, feature = "handoff-test-support"))]
    let target_prepare_started = lillux::time::MonotonicTimer::start();
    let prepared_result: Result<
        (
            ryeos_app::worker_handoff::WorkerPlacementPrepareResponse,
            Option<Value>,
        ),
        HandlerError,
    > = async {
        let target_value = target_client
            .execute_service_result_with_total_timeout(
                ryeos_app::worker_handoff::WORKER_PLACEMENT_PREPARE_SERVICE,
                &BTreeMap::new(),
                None,
                &serde_json::to_value(&prepare_request).map_err(internal)?,
                &ryeos_app::execution_policy::ExecutionPolicy::projectless(
                    ryeos_app::execution_policy::ExecutionResponse::Wait,
                ),
                WORKER_SESSION_HANDOFF_PEER_CALL_TIMEOUT, None)
            .await
            .map_err(|error| {
                crate::remote::client::map_remote_call_error(error, "target placement preparation")
            })?;
        let (prepared, target_qualification_measurements): (
            ryeos_app::worker_handoff::WorkerPlacementPrepareResponse,
            Option<Value>,
        ) = decode_worker_handoff_service_response(target_value)
            .map_err(|error| internal(format!("decode target placement response: {error}")))?;
        prepared
            .validate_against(&prepare_request)
            .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;

        let target_node_client =
            crate::remote::client::RemoteClient::from_remote_cfg(&state, &loaded_remote.config)?;
        let target_roots = vec![
            prepared.placement_attestation_hash.clone(),
            prepared.target_runtime_seed_hash.clone(),
        ];
        let target_closure = target_node_client
            .objects_closure_get_with_total_timeout(
                &crate::objects_read_scope::ReadRoot::Placement {
                    placement_id: prepare_request.operation_id.clone(),
                },
                &target_roots,
                crate::remote::client::NodeAdmittedObjectsClosureRequestOptions::for_node(
                    &state,
                    crate::remote::client::ObjectsClosureRequestOptions {
                        allow_incomplete: false,
                        allow_untransported_large_objects: true,
                        ..Default::default()
                    },
                )
                .map_err(internal)?,
                WORKER_SESSION_HANDOFF_PEER_CALL_TIMEOUT,
            )
            .await
            .map_err(|error| {
                crate::remote::client::map_remote_call_error(
                    error,
                    "fetch target placement closure",
                )
            })?;
        crate::remote::import::require_local_large_object_dependencies(
            &state,
            &target_closure.closure.large_object_hashes,
        )
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
        let target_payload = crate::remote::import::closure_response_to_export_payload(
            &format!("worker-placement:{operation_id}"),
            &prepared.placement_attestation_hash,
            &target_closure.entries,
        )
        .map_err(internal)?;
        let progress = ryeos_app::worker_handoff::WorkerSessionHandoffProgress {
            schema: "ryeos.worker_session_handoff_progress.v1".to_owned(),
            operation_id: operation_id.clone(),
            phase: ryeos_app::worker_handoff::WorkerHandoffPhase::TargetPrepared,
            placement_attestation_hash: Some(prepared.placement_attestation_hash.clone()),
            target_runtime_seed_hash: Some(prepared.target_runtime_seed_hash.clone()),
            writer_grant_hash: None,
            target_chain_head_hash: None,
            credential_reservation_id: Some(prepared.credential_reservation.reservation_id.clone()),
            abort_chain_head_hash: None,
        };
        #[cfg(any(test, feature = "handoff-test-support"))]
        reach_source_handoff_phase_cut(
            &state,
            ryeos_app::worker_handoff::test_support::HandoffCrashBoundary::SourceBeforePreparedEvidenceProjection,
            &operation,
        )
        .map_err(internal)?;
        state
            .state_store
            .stage_sync_payload_for_existing_job(
                &target_payload,
                &ryeos_state::sync::ImportAttribution {
                    source_principal: Some(loaded_remote.config.principal_id.clone()),
                    source_peer: Some(req.remote.clone()),
                    job_id: Some(job_id.clone()),
                },
                &job_id,
                progress.phase.as_str(),
                &target_roots,
                Some(progress.to_value().map_err(internal)?),
            )
            .map_err(internal)?;
        #[cfg(any(test, feature = "handoff-test-support"))]
        reach_source_handoff_phase_cut(
            &state,
            ryeos_app::worker_handoff::test_support::HandoffCrashBoundary::SourcePreparedEvidenceProjected,
            &operation,
        )
        .map_err(internal)?;
        verify_target_placement_attestation(&state, &loaded_remote.config, &prepared)
            .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
        Ok((prepared, target_qualification_measurements))
    }
    .await;
    let (prepared, _target_prepare_qualification_measurements) = match prepared_result {
        Ok((prepared, qualification_measurements)) => {
            settle_worker_handoff_attempt(
                &state,
                &job_id,
                &prepare_attempt,
                ryeos_state::SyncJobAttemptState::Completed,
                ryeos_state::SyncJobState::Running,
                "target_prepared",
                None,
                None,
            )?;
            (prepared, qualification_measurements)
        }
        Err(error) => {
            let detail = bounded_handoff_recovery_error(&error.to_string());
            settle_worker_handoff_attempt(
                &state,
                &job_id,
                &prepare_attempt,
                ryeos_state::SyncJobAttemptState::Failed,
                ryeos_state::SyncJobState::Retryable,
                "target_prepare_failed",
                Some(detail),
                None,
            )?;
            return Err(error);
        }
    };
    #[cfg(any(test, feature = "handoff-test-support"))]
    let target_prepare_ms = target_prepare_started.elapsed_millis();

    let target_authority = &prepared.placement.project_rebind.target_authority;
    target_authority.validate().map_err(internal)?;
    let successor_project_root = target_authority
        .project_root_projection()
        .map(PathBuf::from);
    let successor_project_snapshot_hash = target_authority
        .operational_snapshot_projection()
        .map(ToOwned::to_owned);
    // The pre-cut crash boundary sits before the accounting allowance export:
    // once exported, recovery must roll the writer cut forward, so a crash
    // here is the last point where the handoff still aborts cleanly.
    #[cfg(any(test, feature = "handoff-test-support"))]
    reach_source_handoff_phase_cut(
        &state,
        ryeos_app::worker_handoff::test_support::HandoffCrashBoundary::SourceBeforeWriterCut,
        &operation,
    )
    .map_err(internal)?;
    let source_accounting_transfer = match (
        state.accounting.as_ref(),
        source_metadata.accounting_scope.as_ref(),
    ) {
        (Some(accounting), Some(_scope)) => {
            let target_scope = prepared
                .placement
                .accounting
                .target_scope
                .as_ref()
                .ok_or_else(|| internal("accounted target placement has no target scope"))?;
            Some(
                accounting
                    .export_handoff_allowance(
                        &operation_id,
                        &source_thread_id,
                        &source.chain_root_id,
                        source_accounting_frontier.as_ref().ok_or_else(|| {
                            internal("accounted handoff lost its source proposal")
                        })?,
                        target_scope,
                    )
                    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?,
            )
        }
        (_, None) => None,
        (None, Some(_)) => return Err(internal("source accounting ledger disappeared")),
    };
    // A crash here must roll the writer cut forward: the allowance export is irreversible.
    #[cfg(any(test, feature = "handoff-test-support"))]
    reach_source_handoff_phase_cut(
        &state,
        ryeos_app::worker_handoff::test_support::HandoffCrashBoundary::SourceAllowanceExported,
        &operation,
    )
    .map_err(internal)?;
    let successor = ryeos_app::state_store::NewThreadRecord {
        thread_id: successor_thread_id.clone(),
        chain_root_id: source.chain_root_id.clone(),
        kind: source_snapshot.kind_name.clone(),
        item_ref: source_snapshot.item_ref.clone(),
        executor_ref: source_snapshot.executor_ref.clone(),
        launch_mode: source_snapshot.launch_mode.clone(),
        current_site_id: target_site_id.clone(),
        origin_site_id: source_snapshot.origin_site_id.clone(),
        upstream_thread_id: Some(source_thread_id.clone()),
        requested_by: Some(source.owner_principal.clone()),
        backend_kind: None,
        project_root: successor_project_root,
        project_authority: target_authority.clone(),
        base_project_snapshot_hash: successor_project_snapshot_hash,
        usage_subject: None,
        usage_subject_asserted_by: None,
        captured_history_policy: None,
        owner: None,
    };
    #[cfg(any(test, feature = "handoff-test-support"))]
    let source_publication_started = lillux::time::MonotonicTimer::start();
    let publication = state
        .state_store
        .create_remote_adoption_successor(
            &successor,
            &source_thread_id,
            &source.chain_root_id,
            &ryeos_app::state_store::RemoteAdoptionContinuationAuthority {
                placement_attestation_hash: prepared.placement_attestation_hash.clone(),
                placement: prepared.placement.clone(),
                source_accounting_transfer,
                target_node_verifying_key: loaded_remote
                    .config
                    .pinned_signing_key()
                    .map_err(internal)?,
            },
        )
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    root_terminalization.commit();
    if source_metadata.accounting_scope.is_some() {
        state
            .accounting
            .as_ref()
            .ok_or_else(|| internal("source accounting ledger disappeared"))?
            .confirm_handoff_source_publication(&source_thread_id)
            .map_err(internal)?;
    }
    #[cfg(any(test, feature = "handoff-test-support"))]
    let source_publication_ms = source_publication_started.elapsed_millis();
    #[cfg(any(test, feature = "handoff-test-support"))]
    reach_source_handoff_phase_cut(
        &state,
        ryeos_app::worker_handoff::test_support::HandoffCrashBoundary::SourceWriterCutPublished,
        &operation,
    )
    .map_err(internal)?;
    let target_chain_head = state
        .state_store
        .with_state_db(|db| db.read_generic_head_ref("chains", &source.chain_root_id))
        .map_err(internal)?
        .ok_or_else(|| internal("remote continuation committed without a chain head"))?;
    let committed_progress = ryeos_app::worker_handoff::WorkerSessionHandoffProgress {
        schema: "ryeos.worker_session_handoff_progress.v1".to_owned(),
        operation_id: operation_id.clone(),
        phase: ryeos_app::worker_handoff::WorkerHandoffPhase::SourceCommitted,
        placement_attestation_hash: Some(prepared.placement_attestation_hash.clone()),
        target_runtime_seed_hash: Some(prepared.target_runtime_seed_hash.clone()),
        writer_grant_hash: Some(publication.writer_grant_hash.clone()),
        target_chain_head_hash: Some(target_chain_head.target_hash.clone()),
        credential_reservation_id: Some(prepared.credential_reservation.reservation_id.clone()),
        abort_chain_head_hash: None,
    };
    state
        .state_store
        .with_state_db(|db| {
            db.update_sync_job(
                &job_id,
                &ryeos_state::SyncJobUpdate {
                    state: ryeos_state::SyncJobState::Running,
                    phase: committed_progress.phase.as_str().to_owned(),
                    roots: None,
                    heads: Some(vec![target_chain_head.target_hash.clone()]),
                    uploaded_hashes: vec![target_chain_head.target_hash.clone()],
                    fetched_hashes: Vec::new(),
                    last_error: None,
                    result: Some(committed_progress.to_value()?),
                },
            )
        })
        .map_err(internal)?;
    #[cfg(any(test, feature = "handoff-test-support"))]
    reach_source_handoff_phase_cut(
        &state,
        ryeos_app::worker_handoff::test_support::HandoffCrashBoundary::SourceCommitProjected,
        &operation,
    )
    .map_err(internal)?;
    let adopt_request = ryeos_app::worker_handoff::WorkerPlacementAdoptRequest {
        operation_id: operation_id.clone(),
        chain_root_id: source.chain_root_id.clone(),
        target_chain_head_hash: target_chain_head.target_hash.clone(),
        placement_attestation_hash: prepared.placement_attestation_hash.clone(),
        writer_grant_hash: publication.writer_grant_hash,
    };
    let adopt_attempt =
        begin_worker_handoff_attempt(&state, &job_id, "target_adopt", "source-handoff")?;
    #[cfg(any(test, feature = "handoff-test-support"))]
    let target_adoption_started = lillux::time::MonotonicTimer::start();
    let adopted_result: Result<(ValidatedTargetAdoptionOutcome, Option<Value>), HandlerError> =
        async {
            let adopted_value = target_client
                .execute_service_result_with_total_timeout(
                    ryeos_app::worker_handoff::WORKER_PLACEMENT_ADOPT_SERVICE,
                    &BTreeMap::new(),
                    None,
                    &serde_json::to_value(&adopt_request).map_err(internal)?,
                    &ryeos_app::execution_policy::ExecutionPolicy::projectless(
                        ryeos_app::execution_policy::ExecutionResponse::Wait,
                    ),
                    WORKER_SESSION_HANDOFF_PEER_CALL_TIMEOUT,
                    None,
                )
                .await
                .map_err(|error| {
                    crate::remote::client::map_remote_call_error(error, "target placement adoption")
                })?;
            let (adopted_result, target_qualification_measurements): (
                ryeos_app::worker_handoff::WorkerPlacementAdoptResult,
                Option<Value>,
            ) = decode_worker_handoff_service_response(adopted_value)
                .map_err(|error| internal(format!("decode target adoption response: {error}")))?;
            let outcome = validate_and_retain_target_adoption_result(
                &state,
                &target_client,
                &loaded_remote.config,
                &job_id,
                &operation,
                &adopt_request,
                adopted_result,
                committed_progress.to_value().map_err(internal)?,
            )
            .await?;
            Ok((outcome, target_qualification_measurements))
        }
        .await;
    let (response, _target_adoption_qualification_measurements) = match adopted_result {
        Ok((outcome, qualification_measurements)) => {
            #[cfg(any(test, feature = "handoff-test-support"))]
            reach_source_handoff_phase_cut(
                &state,
                ryeos_app::worker_handoff::test_support::HandoffCrashBoundary::SourceBeforeCompletion,
                &operation,
            )
            .map_err(internal)?;
            match outcome {
                ValidatedTargetAdoptionOutcome::Attached(adopted) => {
                    settle_worker_handoff_attempt(
                        &state,
                        &job_id,
                        &adopt_attempt,
                        ryeos_state::SyncJobAttemptState::Completed,
                        ryeos_state::SyncJobState::Completed,
                        "completed",
                        None,
                        Some(serde_json::to_value(&adopted).map_err(internal)?),
                    )?;
                    #[cfg(any(test, feature = "handoff-test-support"))]
                    reach_source_handoff_phase_cut(
                        &state,
                        ryeos_app::worker_handoff::test_support::HandoffCrashBoundary::SourceCompletedBeforeResponse,
                        &operation,
                    )
                    .map_err(internal)?;
                    (
                        handoff_response(&operation, &adopted)?,
                        qualification_measurements,
                    )
                }
                ValidatedTargetAdoptionOutcome::CompletedBeforeAttachment(completion) => {
                    settle_worker_handoff_attempt_with_heads(
                        &state,
                        &job_id,
                        &adopt_attempt,
                        ryeos_state::SyncJobAttemptState::Completed,
                        ryeos_state::SyncJobState::Completed,
                        "target_completed_before_attachment",
                        None,
                        Some(serde_json::to_value(&completion).map_err(internal)?),
                        Some(vec![completion.target_chain_head_hash.clone()]),
                    )?;
                    #[cfg(any(test, feature = "handoff-test-support"))]
                    reach_source_handoff_phase_cut(
                        &state,
                        ryeos_app::worker_handoff::test_support::HandoffCrashBoundary::SourceCompletedBeforeResponse,
                        &operation,
                    )
                    .map_err(internal)?;
                    (
                        target_completed_handoff_response(&operation, &completion)?,
                        qualification_measurements,
                    )
                }
                ValidatedTargetAdoptionOutcome::FailedBeforeAttachment(failure) => {
                    settle_worker_handoff_attempt_with_heads(
                        &state,
                        &job_id,
                        &adopt_attempt,
                        ryeos_state::SyncJobAttemptState::Completed,
                        ryeos_state::SyncJobState::Failed,
                        "target_terminal_before_attachment",
                        Some(target_terminal_failure_message(&failure)),
                        Some(serde_json::to_value(&failure).map_err(internal)?),
                        Some(vec![failure.target_chain_head_hash.clone()]),
                    )?;
                    return Err(target_terminal_failure_conflict(&failure));
                }
            }
        }
        Err(error) => {
            let detail = bounded_handoff_recovery_error(&error.to_string());
            settle_worker_handoff_attempt(
                &state,
                &job_id,
                &adopt_attempt,
                ryeos_state::SyncJobAttemptState::Failed,
                ryeos_state::SyncJobState::Retryable,
                "target_adopt_failed",
                Some(detail),
                Some(committed_progress.to_value().map_err(internal)?),
            )?;
            return Err(error);
        }
    };
    #[cfg(any(test, feature = "handoff-test-support"))]
    let target_adoption_ms = target_adoption_started.elapsed_millis();
    #[cfg(any(test, feature = "handoff-test-support"))]
    let response = {
        let mut response = response;
        response["qualification_measurements"] = json!({
            "schema":"ryeos.worker_handoff_stage_measurements.v1",
            "checkpoint_load_ms":checkpoint_load_ms,
            "closure_verification_ms":closure_verification_ms,
            "target_prepare_ms":target_prepare_ms,
            "source_publication_ms":source_publication_ms,
            "target_adoption_ms":target_adoption_ms,
            "event_replay_ms":_target_adoption_qualification_measurements
                .as_ref()
                .and_then(|value| value.get("event_replay_ms"))
                .and_then(Value::as_u64),
            "project_materialization_ms":_target_prepare_qualification_measurements
                .as_ref()
                .and_then(|value| value.get("project_materialization_ms"))
                .and_then(Value::as_u64),
            "worker_attach_recovery_ms":_target_adoption_qualification_measurements
                .as_ref()
                .and_then(|value| value.get("worker_attach_recovery_ms"))
                .and_then(Value::as_u64),
            "adoption_path":_target_adoption_qualification_measurements
                .as_ref()
                .and_then(|value| value.get("adoption_path"))
                .and_then(Value::as_str),
            "total_handoff_ms":qualification_started.elapsed_millis(),
        });
        response
    };
    Ok(response)
}

async fn resume_committed_handoff(
    req: &HandoffRequest,
    ctx: &HandlerContext,
    state: &Arc<AppState>,
) -> Result<Option<Value>, HandlerError> {
    ryeos_app::operator_authority::require_admitted_operator(state, ctx)
        .map_err(|_| HandlerError::Forbidden("admitted operator required".into()))?;

    // Startup recovery and an operator retry are two callers of the same
    // durable source operation. Once an exact operation exists, serialize
    // both through the source placement's existing disposition authority and
    // re-read every durable fact after acquiring it. Without this cut, a
    // retry can observe a retryable job immediately before recovery reserves
    // its next attempt, then fail internally while trying to reserve a second
    // running attempt for the same operation.
    loop {
        let source_placement_thread_id = match state
            .state_store
            .with_state_db(|db| source_handoff_job_for_request(db, req))
            .map_err(internal)?
        {
            Some((_, operation)) => operation.source_placement_thread_id,
            None => {
                let Some(current_placement_thread_id) = state
                    .state_store
                    .current_chain_placement_thread_id(&req.chain_root_id)
                    .map_err(internal)?
                else {
                    return Ok(None);
                };
                current_placement_thread_id
            }
        };
        let disposition = disposition_operation_lock(&source_placement_thread_id)
            .lock_owned()
            .await;

        // The initial lookup is only a lock-key probe. An operation can be
        // published, or the chain can cross its writer cut, before this guard
        // is acquired. Prove that the guard still names the source placement
        // of the exact request (or the unchanged pre-operation placement)
        // before allowing the helper to inspect or contact the target.
        let retained = state
            .state_store
            .with_state_db(|db| source_handoff_job_for_request(db, req))
            .map_err(internal)?;
        let guarded_coordinate_matches = match retained {
            Some((_, operation)) => {
                operation.source_placement_thread_id == source_placement_thread_id
            }
            None => {
                state
                    .state_store
                    .current_chain_placement_thread_id(&req.chain_root_id)
                    .map_err(internal)?
                    .as_deref()
                    == Some(source_placement_thread_id.as_str())
            }
        };
        if !guarded_coordinate_matches {
            drop(disposition);
            continue;
        }
        return resume_committed_handoff_locked(req, ctx, state).await;
    }
}

async fn resume_committed_handoff_locked(
    req: &HandoffRequest,
    ctx: &HandlerContext,
    state: &Arc<AppState>,
) -> Result<Option<Value>, HandlerError> {
    if let Some((job, operation)) = state
        .state_store
        .with_state_db(|db| source_handoff_job_for_request(db, req))
        .map_err(internal)?
    {
        ctx.require_owner(Some(&operation.owner_principal))?;
        if let Some(terminal) =
            fold_rooted_source_handoff_terminal(state, &job, &operation).map_err(internal)?
        {
            return match terminal {
                ValidatedSourceHandoffTerminal::Completed(adopted) => {
                    Ok(Some(handoff_response(&operation, &adopted)?))
                }
                ValidatedSourceHandoffTerminal::TargetCompleted(completion) => Ok(Some(
                    target_completed_handoff_response(&operation, &completion)?,
                )),
                ValidatedSourceHandoffTerminal::Cancelled(aborted) => {
                    Err(HandlerError::Conflict(format!(
                        "worker handoff {} is durably aborted ({})",
                        operation.operation_id, aborted.disposition
                    )))
                }
                ValidatedSourceHandoffTerminal::Failed(failure) => {
                    Err(target_terminal_failure_conflict(&failure))
                }
            };
        }
        match job.state {
            ryeos_state::SyncJobState::Completed => {
                return match validate_source_handoff_terminal(state, &job, &operation)
                    .map_err(internal)?
                {
                    ValidatedSourceHandoffTerminal::Completed(adopted) => {
                        Ok(Some(handoff_response(&operation, &adopted)?))
                    }
                    ValidatedSourceHandoffTerminal::TargetCompleted(completion) => Ok(Some(
                        target_completed_handoff_response(&operation, &completion)?,
                    )),
                    _ => Err(internal(
                        "completed source handoff validated as a non-success terminal",
                    )),
                };
            }
            ryeos_state::SyncJobState::Cancelled => {
                let ValidatedSourceHandoffTerminal::Cancelled(aborted) =
                    validate_source_handoff_terminal(state, &job, &operation).map_err(internal)?
                else {
                    return Err(internal(
                        "cancelled source handoff validated as another terminal",
                    ));
                };
                return Err(HandlerError::Conflict(format!(
                    "worker handoff {} is durably aborted ({})",
                    operation.operation_id, aborted.disposition
                )));
            }
            ryeos_state::SyncJobState::Failed => {
                let ValidatedSourceHandoffTerminal::Failed(failure) =
                    validate_source_handoff_terminal(state, &job, &operation).map_err(internal)?
                else {
                    return Err(internal(
                        "failed source handoff validated as another terminal",
                    ));
                };
                return Err(target_terminal_failure_conflict(&failure));
            }
            ryeos_state::SyncJobState::Planned
            | ryeos_state::SyncJobState::Running
            | ryeos_state::SyncJobState::Retryable => {}
        }
    }
    let Some(placement_thread_id) = state
        .state_store
        .current_chain_placement_thread_id(&req.chain_root_id)
        .map_err(internal)?
    else {
        return Ok(None);
    };
    if state
        .state_store
        .dedicated_session(&placement_thread_id)
        .map_err(internal)?
        .is_some()
    {
        return Ok(None);
    }
    let Some(remote_authority) = state
        .state_store
        .remote_continuation_authority(&req.chain_root_id, &placement_thread_id)
        .map_err(internal)?
    else {
        return Ok(None);
    };
    let job_id = format!("worker-handoff-source:{}", remote_authority.operation_id);
    let job = state
        .state_store
        .with_state_db(|db| db.get_sync_job(&job_id))
        .map_err(internal)?
        .ok_or_else(|| internal("committed remote continuation has no source handoff job"))?;
    let operation = ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation::from_value(
        job.operation.clone(),
    )
    .map_err(internal)?;
    validate_source_handoff_job_coordinates(&job, &operation).map_err(internal)?;
    if operation.role != ryeos_app::worker_handoff::WorkerHandoffJobRole::Source
        || operation.operation_id != remote_authority.operation_id
        || operation.preflight_id != remote_authority.preflight_id
        || operation.preflight_attestation_hash != remote_authority.preflight_attestation_hash
        || operation.follow_delivery_reservation_attestation_hash
            != remote_authority.follow_delivery_reservation_attestation_hash
        || operation.chain_root_id != req.chain_root_id
        || operation.successor_placement_thread_id != placement_thread_id
        || operation.peer_remote_name != req.remote
        || operation.preflight_id != req.preflight_id
        || operation.target_credential_profile_id != req.target_credential_profile_id
        || format!("cas:{}", operation.checkpoint_manifest_hash) != req.manifest_ref
    {
        return Err(HandlerError::BadRequest(
            "handoff retry differs from the committed source operation".into(),
        ));
    }
    ctx.require_owner(Some(&operation.owner_principal))?;
    if let Some(terminal) =
        fold_rooted_source_handoff_terminal(state, &job, &operation).map_err(internal)?
    {
        return match terminal {
            ValidatedSourceHandoffTerminal::Completed(adopted) => {
                Ok(Some(handoff_response(&operation, &adopted)?))
            }
            ValidatedSourceHandoffTerminal::TargetCompleted(completion) => Ok(Some(
                target_completed_handoff_response(&operation, &completion)?,
            )),
            ValidatedSourceHandoffTerminal::Cancelled(aborted) => {
                Err(HandlerError::Conflict(format!(
                    "worker handoff {} is durably aborted ({})",
                    operation.operation_id, aborted.disposition
                )))
            }
            ValidatedSourceHandoffTerminal::Failed(failure) => {
                Err(target_terminal_failure_conflict(&failure))
            }
        };
    }
    let progress = job
        .result
        .map(ryeos_app::worker_handoff::WorkerSessionHandoffProgress::from_value)
        .transpose()
        .map_err(internal)?
        .ok_or_else(|| internal("committed handoff job has no durable progress"))?;
    if progress.phase.source_is_only_authorized_writer()
        || progress.operation_id != operation.operation_id
        || progress.placement_attestation_hash.as_deref()
            != Some(remote_authority.target_placement_attestation_hash.as_str())
        || progress.writer_grant_hash.as_deref()
            != Some(remote_authority.chain_writer_grant_hash.as_str())
    {
        return Err(internal(
            "committed remote continuation contradicts source handoff progress",
        ));
    }
    let report =
        crate::remote::config::load_remotes_report(&state.config.app_root).map_err(internal)?;
    let loaded_remote =
        crate::remote::config::get_loaded_remote(&report.remotes, &operation.peer_remote_name)
            .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    if loaded_remote.config.site_id != operation.target_site_id {
        return Err(HandlerError::BadRequest(
            "configured target site changed after source commit".into(),
        ));
    }
    let target_client =
        crate::remote::client::RemoteClient::from_remote_cfg(state, &loaded_remote.config)?;
    let adopt_request = ryeos_app::worker_handoff::WorkerPlacementAdoptRequest {
        operation_id: operation.operation_id.clone(),
        chain_root_id: operation.chain_root_id.clone(),
        target_chain_head_hash: progress
            .target_chain_head_hash
            .clone()
            .ok_or_else(|| internal("committed handoff progress has no target chain head"))?,
        placement_attestation_hash: progress
            .placement_attestation_hash
            .clone()
            .ok_or_else(|| internal("committed handoff progress has no target placement"))?,
        writer_grant_hash: progress
            .writer_grant_hash
            .clone()
            .ok_or_else(|| internal("committed handoff progress has no writer grant"))?,
    };
    let adopt_attempt =
        begin_worker_handoff_attempt(state, &job_id, "target_adopt_retry", "source-handoff")?;
    let adopted_result: Result<ValidatedTargetAdoptionOutcome, HandlerError> = async {
        let value = target_client
            .execute_service_result_with_total_timeout(
                ryeos_app::worker_handoff::WORKER_PLACEMENT_ADOPT_SERVICE,
                &BTreeMap::new(),
                None,
                &serde_json::to_value(&adopt_request).map_err(internal)?,
                &ryeos_app::execution_policy::ExecutionPolicy::projectless(
                    ryeos_app::execution_policy::ExecutionResponse::Wait,
                ),
                WORKER_SESSION_HANDOFF_PEER_CALL_TIMEOUT,
                None,
            )
            .await
            .map_err(|error| {
                crate::remote::client::map_remote_call_error(
                    error,
                    "retry target placement adoption",
                )
            })?;
        let (result, _qualification_measurements): (
            ryeos_app::worker_handoff::WorkerPlacementAdoptResult,
            Option<Value>,
        ) = decode_worker_handoff_service_response(value).map_err(internal)?;
        validate_and_retain_target_adoption_result(
            state,
            &target_client,
            &loaded_remote.config,
            &job_id,
            &operation,
            &adopt_request,
            result,
            progress.to_value().map_err(internal)?,
        )
        .await
    }
    .await;
    let success_response = match adopted_result {
        Ok(ValidatedTargetAdoptionOutcome::Attached(adopted)) => {
            settle_worker_handoff_attempt(
                state,
                &job_id,
                &adopt_attempt,
                ryeos_state::SyncJobAttemptState::Completed,
                ryeos_state::SyncJobState::Completed,
                "completed",
                None,
                Some(serde_json::to_value(&adopted).map_err(internal)?),
            )?;
            handoff_response(&operation, &adopted)?
        }
        Ok(ValidatedTargetAdoptionOutcome::CompletedBeforeAttachment(completion)) => {
            settle_worker_handoff_attempt_with_heads(
                state,
                &job_id,
                &adopt_attempt,
                ryeos_state::SyncJobAttemptState::Completed,
                ryeos_state::SyncJobState::Completed,
                "target_completed_before_attachment",
                None,
                Some(serde_json::to_value(&completion).map_err(internal)?),
                Some(vec![completion.target_chain_head_hash.clone()]),
            )?;
            target_completed_handoff_response(&operation, &completion)?
        }
        Ok(ValidatedTargetAdoptionOutcome::FailedBeforeAttachment(failure)) => {
            settle_worker_handoff_attempt_with_heads(
                state,
                &job_id,
                &adopt_attempt,
                ryeos_state::SyncJobAttemptState::Completed,
                ryeos_state::SyncJobState::Failed,
                "target_terminal_before_attachment",
                Some(target_terminal_failure_message(&failure)),
                Some(serde_json::to_value(&failure).map_err(internal)?),
                Some(vec![failure.target_chain_head_hash.clone()]),
            )?;
            return Err(target_terminal_failure_conflict(&failure));
        }
        Err(error) => {
            let detail = bounded_handoff_recovery_error(&error.to_string());
            settle_worker_handoff_attempt(
                state,
                &job_id,
                &adopt_attempt,
                ryeos_state::SyncJobAttemptState::Failed,
                ryeos_state::SyncJobState::Retryable,
                "target_adopt_failed",
                Some(detail),
                Some(progress.to_value().map_err(internal)?),
            )?;
            return Err(error);
        }
    };
    Ok(Some(success_response))
}

fn take_handoff_qualification_measurements(value: &mut Value) -> Option<Value> {
    #[cfg(any(test, feature = "handoff-test-support"))]
    {
        value
            .as_object_mut()
            .and_then(|object| object.remove("qualification_measurements"))
    }
    #[cfg(not(any(test, feature = "handoff-test-support")))]
    {
        let _ = value;
        None
    }
}

async fn fetch_target_handoff_terminal_attestation(
    target_client: &crate::remote::client::RemoteClient,
    target: &crate::remote::config::RemoteConfig,
    operation: &ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
    terminal_attestation_hash: &str,
) -> Result<
    (
        ryeos_state::objects::Attestation,
        ryeos_state::sync::ExportPayload,
    ),
    HandlerError,
> {
    fail_handoff_terminal_fetch_once_for_qualification()?;
    ryeos_state::objects::thread_snapshot::validate_canonical_hash(
        "worker handoff terminal attestation",
        terminal_attestation_hash,
    )
    .map_err(internal)?;
    let response = target_client
        .objects_get_with_response_limit_and_total_timeout(
            &crate::objects_read_scope::ReadRoot::Placement {
                placement_id: operation.operation_id.clone(),
            },
            &[terminal_attestation_hash.to_owned()],
            &[],
            MAX_HANDOFF_TERMINAL_ATTESTATION_BYTES,
            WORKER_SESSION_HANDOFF_PEER_CALL_TIMEOUT,
        )
        .await
        .map_err(|error| {
            crate::remote::client::map_remote_call_error(
                error,
                "fetch target handoff terminal attestation",
            )
        })?;
    let [entry] = response.entries.as_slice() else {
        return Err(internal(
            "target handoff terminal attestation fetch returned another cardinality",
        ));
    };
    if entry.hash != terminal_attestation_hash || entry.kind != "object" {
        return Err(internal(
            "target handoff terminal attestation is absent or has another CAS kind",
        ));
    }
    let payload = crate::remote::import::closure_response_to_export_payload(
        &operation.chain_root_id,
        terminal_attestation_hash,
        &response.entries,
    )
    .map_err(internal)?;
    let attestation = ryeos_state::objects::Attestation::from_value(
        entry
            .value
            .as_ref()
            .ok_or_else(|| internal("target handoff terminal attestation has no object value"))?,
    )
    .map_err(internal)?;
    attestation
        .verify_with_key(&target.pinned_signing_key().map_err(internal)?)
        .map_err(internal)?;
    if attestation.issuer != target.principal_id || attestation.expires_at.is_some() {
        return Err(internal(
            "target handoff terminal attestation changed its configured signer or retention",
        ));
    }
    Ok((attestation, payload))
}

async fn fetch_target_handoff_terminal_chain_closure(
    state: &AppState,
    target_client: &crate::remote::client::RemoteClient,
    target: &crate::remote::config::RemoteConfig,
    operation: &ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
    terminal_attestation_hash: &str,
    terminal_chain_head_hash: &str,
) -> Result<
    (
        ryeos_state::objects::Attestation,
        ryeos_state::sync::ExportPayload,
    ),
    HandlerError,
> {
    fail_handoff_terminal_fetch_once_for_qualification()?;
    for (label, hash) in [
        (
            "worker handoff terminal attestation",
            terminal_attestation_hash,
        ),
        (
            "worker handoff terminal chain head",
            terminal_chain_head_hash,
        ),
    ] {
        ryeos_state::objects::thread_snapshot::validate_canonical_hash(label, hash)
            .map_err(internal)?;
    }
    let roots = vec![
        terminal_attestation_hash.to_owned(),
        terminal_chain_head_hash.to_owned(),
    ];
    let response = target_client
        .objects_closure_get_with_total_timeout(
            &crate::objects_read_scope::ReadRoot::Placement {
                placement_id: operation.operation_id.clone(),
            },
            &roots,
            crate::remote::client::NodeAdmittedObjectsClosureRequestOptions::for_node(
                state,
                crate::remote::client::ObjectsClosureRequestOptions {
                    allow_incomplete: false,
                    allow_untransported_large_objects: true,
                    ..Default::default()
                },
            )
            .map_err(internal)?,
            WORKER_SESSION_HANDOFF_PEER_CALL_TIMEOUT,
        )
        .await
        .map_err(|error| {
            crate::remote::client::map_remote_call_error(
                error,
                "fetch target handoff terminal chain closure",
            )
        })?;
    crate::remote::import::require_local_large_object_dependencies(
        state,
        &response.closure.large_object_hashes,
    )
    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let entry = response
        .entries
        .iter()
        .find(|entry| entry.hash == terminal_attestation_hash && entry.kind == "object")
        .ok_or_else(|| internal("target handoff terminal attestation is absent"))?;
    let attestation = ryeos_state::objects::Attestation::from_value(
        entry
            .value
            .as_ref()
            .ok_or_else(|| internal("target handoff terminal attestation has no object value"))?,
    )
    .map_err(internal)?;
    attestation
        .verify_with_key(&target.pinned_signing_key().map_err(internal)?)
        .map_err(internal)?;
    if attestation.issuer != target.principal_id || attestation.expires_at.is_some() {
        return Err(internal(
            "target handoff terminal attestation changed its configured signer or retention",
        ));
    }
    let payload = crate::remote::import::closure_response_to_export_payload(
        &operation.chain_root_id,
        terminal_chain_head_hash,
        &response.entries,
    )
    .map_err(internal)?;
    Ok((attestation, payload))
}

#[cfg(any(test, feature = "handoff-test-support"))]
fn fail_handoff_terminal_fetch_once_for_qualification() -> Result<(), HandlerError> {
    static FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if std::env::var_os("RYEOS_TEST_HANDOFF_FAIL_TERMINAL_FETCH_ONCE").is_some()
        && !FAILED.swap(true, std::sync::atomic::Ordering::SeqCst)
    {
        return Err(internal(
            "qualification injected one target terminal fetch failure",
        ));
    }
    Ok(())
}

#[cfg(not(any(test, feature = "handoff-test-support")))]
fn fail_handoff_terminal_fetch_once_for_qualification() -> Result<(), HandlerError> {
    Ok(())
}

enum ValidatedTargetAdoptionOutcome {
    Attached(ryeos_app::worker_handoff::WorkerPlacementAdoptResponse),
    CompletedBeforeAttachment(ryeos_app::worker_handoff::WorkerPlacementCompletionResponse),
    FailedBeforeAttachment(ryeos_app::worker_handoff::WorkerPlacementFailureResponse),
}

async fn validate_and_retain_target_adoption_result(
    state: &AppState,
    target_client: &crate::remote::client::RemoteClient,
    target: &crate::remote::config::RemoteConfig,
    job_id: &str,
    operation: &ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
    request: &ryeos_app::worker_handoff::WorkerPlacementAdoptRequest,
    result: ryeos_app::worker_handoff::WorkerPlacementAdoptResult,
    durable_progress: Value,
) -> Result<ValidatedTargetAdoptionOutcome, HandlerError> {
    result.validate().map_err(internal)?;
    let authority = state
        .state_store
        .pinned_state_authority()
        .map_err(internal)?;
    let guard = authority.acquire_shared_guard().map_err(internal)?;
    let continuation = validate_source_handoff_continuation_head(
        &authority.cas_store().map_err(internal)?,
        operation,
        &request.target_chain_head_hash,
    )
    .map_err(internal)?;
    let target_fingerprint =
        lillux::crypto::fingerprint(&target.pinned_signing_key().map_err(internal)?);
    if continuation.target_node_signer_fingerprint != target_fingerprint {
        return Err(internal(
            "target adoption signer changed since the signed writer transfer",
        ));
    }
    drop(guard);
    drop(authority);
    match result {
        ryeos_app::worker_handoff::WorkerPlacementAdoptResult::Attached {
            response,
            terminal_attestation_hash,
        } => {
            let (attestation, payload) = fetch_target_handoff_terminal_attestation(
                target_client,
                target,
                operation,
                &terminal_attestation_hash,
            )
            .await?;
            if attestation.issuer_fingerprint().map_err(internal)? != target_fingerprint {
                return Err(internal(
                    "target adoption attestation signer differs from the signed writer transfer",
                ));
            }
            let receipt =
                ryeos_app::worker_handoff::WorkerHandoffAdoptionReceiptEvidence::from_attestation(
                    &attestation,
                    &target.pinned_signing_key().map_err(internal)?,
                )
                .map_err(internal)?;
            receipt
                .target_operation
                .validate_target_projection_of(operation)
                .map_err(internal)?;
            if receipt.request != *request || receipt.response != response {
                return Err(internal(
                    "target adoption result contradicts its signed terminal attestation",
                ));
            }
            state
                .state_store
                .stage_sync_payload_for_existing_job(
                    &payload,
                    &ryeos_state::sync::ImportAttribution {
                        source_principal: Some(target.principal_id.clone()),
                        source_peer: Some(target.name.clone()),
                        job_id: Some(job_id.to_owned()),
                    },
                    job_id,
                    ryeos_app::worker_handoff::WorkerHandoffPhase::SourceCommitted.as_str(),
                    &[terminal_attestation_hash],
                    Some(durable_progress),
                )
                .map_err(internal)?;
            Ok(ValidatedTargetAdoptionOutcome::Attached(response))
        }
        ryeos_app::worker_handoff::WorkerPlacementAdoptResult::FailedBeforeAttachment {
            failure,
            terminal_attestation_hash,
        } => {
            if failure.operation_id != operation.operation_id
                || failure.chain_root_id != operation.chain_root_id
                || failure.placement_thread_id != operation.successor_placement_thread_id
                || failure.target_chain_head_hash == request.target_chain_head_hash
            {
                return Err(internal(
                    "target terminal failure changed its handoff coordinates",
                ));
            }
            let (attestation, payload) = fetch_target_handoff_terminal_chain_closure(
                state,
                target_client,
                target,
                operation,
                &terminal_attestation_hash,
                &failure.target_chain_head_hash,
            )
            .await?;
            if attestation.issuer_fingerprint().map_err(internal)? != target_fingerprint {
                return Err(internal(
                    "target failure attestation signer differs from the signed writer transfer",
                ));
            }
            let receipt =
                ryeos_app::worker_handoff::WorkerHandoffTerminalFailureEvidence::from_attestation(
                    &attestation,
                    &target.pinned_signing_key().map_err(internal)?,
                )
                .map_err(internal)?;
            receipt
                .target_operation
                .validate_target_projection_of(operation)
                .map_err(internal)?;
            if receipt.request != *request || receipt.failure != failure {
                return Err(internal(
                    "target failure result contradicts its signed terminal attestation",
                ));
            }
            let failure_head = failure.target_chain_head_hash.clone();
            state
                .state_store
                .stage_verified_sync_payload_for_existing_job(
                    &payload,
                    &ryeos_state::sync::ImportAttribution {
                        source_principal: Some(target.principal_id.clone()),
                        source_peer: Some(target.name.clone()),
                        job_id: Some(job_id.to_owned()),
                    },
                    job_id,
                    ryeos_app::worker_handoff::WorkerHandoffPhase::SourceCommitted.as_str(),
                    &[terminal_attestation_hash, failure_head.clone()],
                    Some(durable_progress),
                    |cas| {
                        ryeos_state::sync::verify_chain_closure_anchored_pinned(
                            cas,
                            &operation.chain_root_id,
                            &failure_head,
                            &request.target_chain_head_hash,
                        )?;
                        validate_source_handoff_terminal_successor(
                            cas,
                            operation,
                            &failure_head,
                            &failure.terminal_status,
                        )
                    },
                )
                .map_err(internal)?;
            Ok(ValidatedTargetAdoptionOutcome::FailedBeforeAttachment(
                failure,
            ))
        }
        ryeos_app::worker_handoff::WorkerPlacementAdoptResult::CompletedBeforeAttachment {
            completion,
            terminal_attestation_hash,
        } => {
            if completion.operation_id != operation.operation_id
                || completion.chain_root_id != operation.chain_root_id
                || completion.placement_thread_id != operation.successor_placement_thread_id
                || completion.target_chain_head_hash == request.target_chain_head_hash
                || completion.terminal_status != "completed"
            {
                return Err(internal(
                    "target terminal completion changed its handoff coordinates",
                ));
            }
            let (attestation, payload) = fetch_target_handoff_terminal_chain_closure(
                state,
                target_client,
                target,
                operation,
                &terminal_attestation_hash,
                &completion.target_chain_head_hash,
            )
            .await?;
            if attestation.issuer_fingerprint().map_err(internal)? != target_fingerprint {
                return Err(internal(
                    "target completion attestation signer differs from the signed writer transfer",
                ));
            }
            let receipt = ryeos_app::worker_handoff::WorkerHandoffTerminalCompletionEvidence::from_attestation(
                &attestation,
                &target.pinned_signing_key().map_err(internal)?,
            )
            .map_err(internal)?;
            receipt
                .target_operation
                .validate_target_projection_of(operation)
                .map_err(internal)?;
            if receipt.request != *request || receipt.completion != completion {
                return Err(internal(
                    "target completion result contradicts its signed terminal attestation",
                ));
            }
            let completion_head = completion.target_chain_head_hash.clone();
            state
                .state_store
                .stage_verified_sync_payload_for_existing_job(
                    &payload,
                    &ryeos_state::sync::ImportAttribution {
                        source_principal: Some(target.principal_id.clone()),
                        source_peer: Some(target.name.clone()),
                        job_id: Some(job_id.to_owned()),
                    },
                    job_id,
                    ryeos_app::worker_handoff::WorkerHandoffPhase::SourceCommitted.as_str(),
                    &[terminal_attestation_hash, completion_head.clone()],
                    Some(durable_progress),
                    |cas| {
                        ryeos_state::sync::verify_chain_closure_anchored_pinned(
                            cas,
                            &operation.chain_root_id,
                            &completion_head,
                            &request.target_chain_head_hash,
                        )?;
                        validate_source_handoff_terminal_successor(
                            cas,
                            operation,
                            &completion_head,
                            &completion.terminal_status,
                        )
                    },
                )
                .map_err(internal)?;
            Ok(ValidatedTargetAdoptionOutcome::CompletedBeforeAttachment(
                completion,
            ))
        }
    }
}

async fn validate_and_retain_target_abort_result(
    state: &AppState,
    target_client: &crate::remote::client::RemoteClient,
    target: &crate::remote::config::RemoteConfig,
    job_id: &str,
    operation: &ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
    request: &ryeos_app::worker_handoff::WorkerPlacementAbortRequest,
    result: ryeos_app::worker_handoff::WorkerPlacementAbortResult,
    durable_progress: Value,
) -> Result<ryeos_app::worker_handoff::WorkerPlacementAbortResponse, HandlerError> {
    result.validate_against(request).map_err(internal)?;
    let authority = state
        .state_store
        .pinned_state_authority()
        .map_err(internal)?;
    let guard = authority.acquire_shared_guard().map_err(internal)?;
    let preflight_target_fingerprint = retained_preflight_target_signer_fingerprint(
        &authority.cas_store().map_err(internal)?,
        operation,
        target,
    )
    .map_err(internal)?;
    drop(guard);
    drop(authority);
    let (attestation, payload) = fetch_target_handoff_terminal_attestation(
        target_client,
        target,
        operation,
        &result.terminal_attestation_hash,
    )
    .await?;
    if attestation.issuer_fingerprint().map_err(internal)? != preflight_target_fingerprint {
        return Err(internal(
            "target abort attestation signer differs from the retained preflight",
        ));
    }
    let receipt = ryeos_app::worker_handoff::WorkerHandoffAbortFenceEvidence::from_attestation(
        &attestation,
        &target.pinned_signing_key().map_err(internal)?,
    )
    .map_err(internal)?;
    receipt
        .target_operation
        .validate_target_projection_of(operation)
        .map_err(internal)?;
    if receipt.abort_chain_head_hash != request.abort_chain_head_hash
        || receipt.terminal_disposition.as_deref() != Some(result.response.disposition.as_str())
    {
        return Err(internal(
            "target abort result contradicts its signed terminal attestation",
        ));
    }
    state
        .state_store
        .stage_sync_payload_for_existing_job(
            &payload,
            &ryeos_state::sync::ImportAttribution {
                source_principal: Some(target.principal_id.clone()),
                source_peer: Some(target.name.clone()),
                job_id: Some(job_id.to_owned()),
            },
            job_id,
            ryeos_app::worker_handoff::WorkerHandoffPhase::AbortAuthorized.as_str(),
            &[result.terminal_attestation_hash],
            Some(durable_progress),
        )
        .map_err(internal)?;
    Ok(result.response)
}

/// Decode the closed, typed worker-handoff response after separating the
/// unsigned timing evidence emitted only by qualification builds. Keeping this
/// at the remote service boundary prevents live retry and startup recovery from
/// acquiring different wire contracts; durable job results always contain
/// only the typed response.
fn decode_worker_handoff_service_response<T: DeserializeOwned>(
    mut value: Value,
) -> serde_json::Result<(T, Option<Value>)> {
    let qualification_measurements = take_handoff_qualification_measurements(&mut value);
    serde_json::from_value(value).map(|response| (response, qualification_measurements))
}

fn handoff_response(
    operation: &ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
    adopted: &ryeos_app::worker_handoff::WorkerPlacementAdoptResponse,
) -> Result<Value, HandlerError> {
    Ok(json!({
        "operation_id":operation.operation_id,
        "chain_root_id":operation.chain_root_id,
        "source_placement_thread_id":operation.source_placement_thread_id,
        "placement_thread_id":operation.successor_placement_thread_id,
        "current_site_id":operation.target_site_id,
        "target_chain_head_hash":adopted.target_chain_head_hash,
        "delivery":adopted.delivery,
    }))
}

fn target_completed_handoff_response(
    operation: &ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
    completion: &ryeos_app::worker_handoff::WorkerPlacementCompletionResponse,
) -> Result<Value, HandlerError> {
    Ok(json!({
        "operation_id":operation.operation_id,
        "chain_root_id":operation.chain_root_id,
        "source_placement_thread_id":operation.source_placement_thread_id,
        "placement_thread_id":operation.successor_placement_thread_id,
        "current_site_id":operation.target_site_id,
        "target_chain_head_hash":completion.target_chain_head_hash,
        "delivery":"completed_on_target",
        "terminal_status":completion.terminal_status,
    }))
}

/// Recover every durable source-handoff commit state. Before source-ledger
/// export, recovery may publish a signed abort. After the anchored export it
/// must finish the exact writer cut; after that it redrives target adoption.
pub async fn recover_durable_source_handoffs(state: &AppState) -> Result<usize> {
    let mut recovered = 0usize;
    let mut after: Option<(String, String)> = None;
    loop {
        let jobs = state.state_store.with_state_db(|db| {
            db.list_active_sync_jobs_by_operation_type_after(
                ryeos_app::worker_handoff::WORKER_SESSION_HANDOFF_OPERATION,
                after
                    .as_ref()
                    .map(|(created_at, job_id)| (created_at.as_str(), job_id.as_str())),
                64,
            )
        })?;
        let Some(last) = jobs.last() else {
            break;
        };
        let next = (last.created_at.clone(), last.job_id.clone());
        for job in jobs {
            let operation =
                match ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation::from_value(
                    job.operation.clone(),
                ) {
                    Ok(operation)
                        if operation.role
                            == ryeos_app::worker_handoff::WorkerHandoffJobRole::Source =>
                    {
                        operation
                    }
                    Ok(_) => continue,
                    Err(error) => {
                        tracing::error!(job_id = %job.job_id, error = %format!("{error:#}"), "invalid source worker handoff job retained for operator inspection");
                        continue;
                    }
                };
            let _operation_guard =
                disposition_operation_lock(&operation.source_placement_thread_id)
                    .lock_owned()
                    .await;
            let latest_job = state
                .state_store
                .with_state_db(|db| db.get_sync_job(&job.job_id))?
                .ok_or_else(|| anyhow::anyhow!("source worker handoff job disappeared"))?;
            if matches!(
                latest_job.state,
                ryeos_state::SyncJobState::Completed
                    | ryeos_state::SyncJobState::Failed
                    | ryeos_state::SyncJobState::Cancelled
            ) {
                continue;
            }
            if latest_job.operation != job.operation {
                anyhow::bail!("source worker handoff job operation changed during recovery");
            }
            if fold_rooted_source_handoff_terminal(state, &latest_job, &operation)?.is_some() {
                recovered += 1;
                continue;
            }
            let mut progress = latest_job
                .result
                .clone()
                .map(ryeos_app::worker_handoff::WorkerSessionHandoffProgress::from_value)
                .transpose()?
                .unwrap_or(
                    ryeos_app::worker_handoff::WorkerSessionHandoffProgress::planned(
                        operation.operation_id.clone(),
                    )?,
                );
            let current_placement = state
                .state_store
                .current_chain_placement_thread_id(&operation.chain_root_id)?;
            if progress.phase.source_is_only_authorized_writer()
                && current_placement.as_deref()
                    == Some(operation.successor_placement_thread_id.as_str())
            {
                let remote = state
                    .state_store
                    .remote_continuation_authority(
                        &operation.chain_root_id,
                        &operation.successor_placement_thread_id,
                    )?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "authoritative successor has no remote-continuation authority"
                        )
                    })?;
                let head = state
                    .state_store
                    .with_state_db(|db| {
                        db.read_generic_head_ref("chains", &operation.chain_root_id)
                    })?
                    .ok_or_else(|| anyhow::anyhow!("source handoff chain head disappeared"))?;
                if remote.operation_id != operation.operation_id
                    || remote.preflight_id != operation.preflight_id
                    || remote.preflight_attestation_hash != operation.preflight_attestation_hash
                    || remote.follow_delivery_reservation_attestation_hash
                        != operation.follow_delivery_reservation_attestation_hash
                    || remote.source_chain_head_hash != operation.source_chain_head_hash
                    || remote.source_last_event_hash != operation.source_last_event_hash
                    || remote.checkpoint_manifest_hash != operation.checkpoint_manifest_hash
                    || remote.successor_thread_id != operation.successor_placement_thread_id
                    || remote.source_site_id != operation.source_site_id
                    || remote.target_site_id != operation.target_site_id
                    || progress.placement_attestation_hash.as_deref()
                        != Some(remote.target_placement_attestation_hash.as_str())
                    || progress.target_runtime_seed_hash.as_deref()
                        != Some(remote.target_runtime_seed_hash.as_str())
                    || progress.credential_reservation_id.is_none()
                    || head.signer != state.identity.fingerprint()
                {
                    anyhow::bail!(
                        "source handoff crash recovery contradicts signed continuation authority"
                    );
                }
                progress.phase = ryeos_app::worker_handoff::WorkerHandoffPhase::SourceCommitted;
                progress.writer_grant_hash = Some(remote.chain_writer_grant_hash);
                progress.target_chain_head_hash = Some(head.target_hash.clone());
                progress.validate()?;
                state.state_store.with_state_db(|db| {
                    db.update_sync_job(
                        &job.job_id,
                        &ryeos_state::SyncJobUpdate {
                            state: ryeos_state::SyncJobState::Running,
                            phase: progress.phase.as_str().to_owned(),
                            roots: None,
                            heads: Some(vec![head.target_hash]),
                            uploaded_hashes: Vec::new(),
                            fetched_hashes: Vec::new(),
                            last_error: None,
                            result: Some(progress.to_value()?),
                        },
                    )
                })?;
            }
            if progress.phase.source_is_only_authorized_writer() {
                let allowance_was_exported = state
                    .accounting
                    .as_ref()
                    .map(|ledger| ledger.handoff_allowance_exported(&operation.operation_id))
                    .transpose()?
                    .unwrap_or(false);
                if allowance_was_exported {
                    // Finish the exact writer cut, then fall through and
                    // redrive target adoption in this same pass.
                    recover_exported_source_writer_cut(
                        state,
                        &latest_job,
                        &operation,
                        &mut progress,
                    )
                    .await?;
                } else {
                    if recover_pre_cut_source_handoff_abort(
                        state,
                        &latest_job,
                        &operation,
                        &progress,
                    )
                    .await?
                    {
                        recovered += 1;
                    }
                    continue;
                }
            }
            let (Some(placement_hash), Some(writer_hash), Some(target_head_hash)) = (
                progress.placement_attestation_hash.clone(),
                progress.writer_grant_hash.clone(),
                progress.target_chain_head_hash.clone(),
            ) else {
                continue;
            };
            let current = state
                .state_store
                .current_chain_placement_thread_id(&operation.chain_root_id)?;
            if current.as_deref() != Some(operation.successor_placement_thread_id.as_str()) {
                tracing::error!(
                    job_id = %job.job_id,
                    "source worker handoff recovery found another authoritative chain placement"
                );
                continue;
            }
            let Some(remote) = state.state_store.remote_continuation_authority(
                &operation.chain_root_id,
                &operation.successor_placement_thread_id,
            )?
            else {
                tracing::error!(job_id = %job.job_id, "source handoff successor has no remote authority");
                continue;
            };
            let head = state
                .state_store
                .with_state_db(|db| db.read_generic_head_ref("chains", &operation.chain_root_id))?
                .ok_or_else(|| anyhow::anyhow!("source handoff chain head disappeared"))?;
            if remote.operation_id != operation.operation_id
                || remote.preflight_id != operation.preflight_id
                || remote.preflight_attestation_hash != operation.preflight_attestation_hash
                || remote.follow_delivery_reservation_attestation_hash
                    != operation.follow_delivery_reservation_attestation_hash
                || remote.target_placement_attestation_hash != placement_hash
                || remote.chain_writer_grant_hash != writer_hash
                || remote.successor_thread_id != operation.successor_placement_thread_id
                || head.target_hash != target_head_hash
                || head.signer != state.identity.fingerprint()
            {
                tracing::error!(job_id = %job.job_id, "source handoff durable progress contradicts signed chain authority");
                continue;
            }
            let report = crate::remote::config::load_remotes_report(&state.config.app_root)?;
            let loaded_remote = crate::remote::config::get_loaded_remote(
                &report.remotes,
                &operation.peer_remote_name,
            )?;
            if loaded_remote.config.site_id != operation.target_site_id {
                tracing::error!(job_id = %job.job_id, "source handoff configured target site changed");
                continue;
            }
            let client =
                crate::remote::client::RemoteClient::from_remote_cfg(state, &loaded_remote.config)?;
            let request = ryeos_app::worker_handoff::WorkerPlacementAdoptRequest {
                operation_id: operation.operation_id.clone(),
                chain_root_id: operation.chain_root_id.clone(),
                target_chain_head_hash: target_head_hash,
                placement_attestation_hash: placement_hash,
                writer_grant_hash: writer_hash,
            };
            let attempt_id = begin_worker_handoff_attempt(
                state,
                &job.job_id,
                "target_adopt_recovery",
                "source-handoff-recovery",
            )
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
            let outcome: Result<ValidatedTargetAdoptionOutcome> = async {
                let value = client
                    .execute_service_result_with_total_timeout(
                        ryeos_app::worker_handoff::WORKER_PLACEMENT_ADOPT_SERVICE,
                        &BTreeMap::new(),
                        None,
                        &serde_json::to_value(&request)?,
                        &ryeos_app::execution_policy::ExecutionPolicy::projectless(
                            ryeos_app::execution_policy::ExecutionResponse::Wait,
                        ),
                        WORKER_SESSION_HANDOFF_PEER_CALL_TIMEOUT,
                        None,
                    )
                    .await
                    .map_err(|error| anyhow::anyhow!(format!("{error:#}")))?;
                let (terminal_result, _qualification_measurements): (
                    ryeos_app::worker_handoff::WorkerPlacementAdoptResult,
                    Option<Value>,
                ) = decode_worker_handoff_service_response(value)?;
                validate_and_retain_target_adoption_result(
                    state,
                    &client,
                    &loaded_remote.config,
                    &job.job_id,
                    &operation,
                    &request,
                    terminal_result,
                    progress.to_value()?,
                )
                .await
                .map_err(|error| anyhow::anyhow!(error.to_string()))
            }
            .await;
            match outcome {
                Ok(outcome) => {
                    match outcome {
                        ValidatedTargetAdoptionOutcome::Attached(adopted) => {
                            settle_worker_handoff_attempt(
                                state,
                                &job.job_id,
                                &attempt_id,
                                ryeos_state::SyncJobAttemptState::Completed,
                                ryeos_state::SyncJobState::Completed,
                                "completed",
                                None,
                                Some(serde_json::to_value(&adopted)?),
                            )
                            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
                        }
                        ValidatedTargetAdoptionOutcome::CompletedBeforeAttachment(completion) => {
                            settle_worker_handoff_attempt_with_heads(
                                state,
                                &job.job_id,
                                &attempt_id,
                                ryeos_state::SyncJobAttemptState::Completed,
                                ryeos_state::SyncJobState::Completed,
                                "target_completed_before_attachment",
                                None,
                                Some(serde_json::to_value(&completion)?),
                                Some(vec![completion.target_chain_head_hash]),
                            )
                            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
                        }
                        ValidatedTargetAdoptionOutcome::FailedBeforeAttachment(failure) => {
                            settle_worker_handoff_attempt_with_heads(
                                state,
                                &job.job_id,
                                &attempt_id,
                                ryeos_state::SyncJobAttemptState::Completed,
                                ryeos_state::SyncJobState::Failed,
                                "target_terminal_before_attachment",
                                Some(target_terminal_failure_message(&failure)),
                                Some(serde_json::to_value(&failure)?),
                                Some(vec![failure.target_chain_head_hash]),
                            )
                            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
                        }
                    }
                    recovered += 1;
                }
                Err(error) => {
                    let latest = state
                        .state_store
                        .with_state_db(|db| db.get_sync_job(&job.job_id))?
                        .ok_or_else(|| anyhow::anyhow!("source handoff job disappeared"))?;
                    if matches!(
                        latest.state,
                        ryeos_state::SyncJobState::Completed
                            | ryeos_state::SyncJobState::Failed
                            | ryeos_state::SyncJobState::Cancelled
                    ) {
                        continue;
                    }
                    settle_worker_handoff_attempt(
                        state,
                        &job.job_id,
                        &attempt_id,
                        ryeos_state::SyncJobAttemptState::Failed,
                        ryeos_state::SyncJobState::Retryable,
                        &latest.phase,
                        Some(bounded_handoff_recovery_error(&format!("{error:#}"))),
                        latest.result,
                    )
                    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
                }
            }
        }
        after = Some(next);
    }
    Ok(recovered)
}

async fn recover_exported_source_writer_cut(
    state: &AppState,
    job: &ryeos_state::SyncJobRecord,
    operation: &ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
    progress: &mut ryeos_app::worker_handoff::WorkerSessionHandoffProgress,
) -> Result<()> {
    let ledger = state
        .accounting
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("exported source handoff lost its accounting ledger"))?;
    let transfer = ledger
        .handoff_allowance_transfer(&operation.operation_id)?
        .ok_or_else(|| anyhow::anyhow!("exported source handoff lost its ledger receipt"))?;
    let placement_hash = progress
        .placement_attestation_hash
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("exported source handoff has no target placement"))?;
    let report = crate::remote::config::load_remotes_report(&state.config.app_root)?;
    let loaded_remote =
        crate::remote::config::get_loaded_remote(&report.remotes, &operation.peer_remote_name)?;
    if loaded_remote.config.site_id != operation.target_site_id {
        anyhow::bail!("exported source handoff target configuration changed");
    }
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    let value = authority
        .cas_store()?
        .get_object(placement_hash)?
        .ok_or_else(|| anyhow::anyhow!("exported source placement attestation is absent"))?;
    let attestation = ryeos_state::objects::Attestation::from_value(&value)?;
    attestation.verify_with_key(&loaded_remote.config.pinned_signing_key()?)?;
    let placement = ryeos_app::worker_handoff::WorkerPlacementAdmissionEvidence::from_attestation(
        &attestation,
    )?;
    drop(guard);
    if placement.operation_id != operation.operation_id
        || placement.source_placement_thread_id != operation.source_placement_thread_id
        || placement.successor_placement_thread_id != operation.successor_placement_thread_id
        || placement.chain_root_id != operation.chain_root_id
        || placement.target_site_id != operation.target_site_id
        || placement.accounting.target_scope.as_ref() != Some(&transfer.target_scope)
        || placement.accounting.target_cap_usd_nanos != transfer.target_cap_usd_nanos
        || placement.accounting.target_directive_cap_usd_nanos
            != transfer.target_directive_cap_usd_nanos
    {
        anyhow::bail!("exported source allowance contradicts its target placement");
    }
    let session = state
        .state_store
        .dedicated_session(&operation.source_placement_thread_id)?
        .ok_or_else(|| anyhow::anyhow!("exported source session disappeared"))?;
    let _profile = ryeos_app::hosted_operation::acquire_credential_profile_operation(
        &session.credential_profile_id,
    )
    .await?;
    let mut root = ryeos_app::hosted_operation::begin_hosted_root_handoff_recovery_async(
        &state.state_store,
        &operation.source_placement_thread_id,
        &operation.operation_id,
    )
    .await?;
    let (source_snapshot, _, _) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(
            &operation.chain_root_id,
            &operation.source_placement_thread_id,
        )?
        .ok_or_else(|| anyhow::anyhow!("exported source snapshot disappeared"))?;
    let target_authority = &placement.project_rebind.target_authority;
    let successor = ryeos_app::state_store::NewThreadRecord {
        thread_id: operation.successor_placement_thread_id.clone(),
        chain_root_id: operation.chain_root_id.clone(),
        kind: source_snapshot.kind_name.clone(),
        item_ref: source_snapshot.item_ref.clone(),
        executor_ref: source_snapshot.executor_ref.clone(),
        launch_mode: source_snapshot.launch_mode.clone(),
        current_site_id: operation.target_site_id.clone(),
        origin_site_id: source_snapshot.origin_site_id.clone(),
        upstream_thread_id: Some(operation.source_placement_thread_id.clone()),
        requested_by: Some(operation.owner_principal.clone()),
        backend_kind: None,
        project_root: target_authority
            .project_root_projection()
            .map(std::path::PathBuf::from),
        project_authority: target_authority.clone(),
        base_project_snapshot_hash: target_authority
            .operational_snapshot_projection()
            .map(ToOwned::to_owned),
        usage_subject: None,
        usage_subject_asserted_by: None,
        captured_history_policy: None,
        owner: None,
    };
    let publication = state.state_store.create_remote_adoption_successor(
        &successor,
        &operation.source_placement_thread_id,
        &operation.chain_root_id,
        &ryeos_app::state_store::RemoteAdoptionContinuationAuthority {
            placement_attestation_hash: placement_hash.to_owned(),
            placement,
            source_accounting_transfer: Some(transfer),
            target_node_verifying_key: loaded_remote.config.pinned_signing_key()?,
        },
    )?;
    root.commit();
    let head = state
        .state_store
        .with_state_db(|db| db.read_generic_head_ref("chains", &operation.chain_root_id))?
        .ok_or_else(|| anyhow::anyhow!("recovered source writer cut produced no head"))?;
    progress.phase = ryeos_app::worker_handoff::WorkerHandoffPhase::SourceCommitted;
    progress.writer_grant_hash = Some(publication.writer_grant_hash);
    progress.target_chain_head_hash = Some(head.target_hash.clone());
    progress.validate()?;
    state.state_store.with_state_db(|db| {
        db.update_sync_job(
            &job.job_id,
            &ryeos_state::SyncJobUpdate {
                state: ryeos_state::SyncJobState::Running,
                phase: progress.phase.as_str().to_owned(),
                roots: None,
                heads: Some(vec![head.target_hash]),
                uploaded_hashes: Vec::new(),
                fetched_hashes: Vec::new(),
                last_error: None,
                result: Some(progress.to_value()?),
            },
        )
    })?;
    Ok(())
}

async fn recover_pre_cut_source_handoff_abort(
    state: &AppState,
    job: &ryeos_state::SyncJobRecord,
    operation: &ryeos_app::worker_handoff::WorkerSessionHandoffJobOperation,
    progress: &ryeos_app::worker_handoff::WorkerSessionHandoffProgress,
) -> Result<bool> {
    if let Some(ledger) = state.accounting.as_ref()
        && ledger.handoff_allowance_exported(&operation.operation_id)?
    {
        anyhow::bail!(
            "source allowance export is already irreversible; resume the exact writer cut instead of aborting"
        );
    }
    let current_placement = state
        .state_store
        .current_chain_placement_thread_id(&operation.chain_root_id)?;
    if current_placement.as_deref() != Some(operation.source_placement_thread_id.as_str()) {
        tracing::error!(
            job_id = %job.job_id,
            "pre-cut worker handoff recovery found another authoritative placement"
        );
        return Ok(false);
    }
    let _root_disposition = ryeos_app::hosted_operation::begin_hosted_root_handoff_recovery_async(
        &state.state_store,
        &operation.source_placement_thread_id,
        &operation.operation_id,
    )
    .await?;
    let current_head = state
        .state_store
        .with_state_db(|db| db.read_generic_head_ref("chains", &operation.chain_root_id))?
        .ok_or_else(|| anyhow::anyhow!("pre-cut handoff source head disappeared"))?;
    if current_head.signer != state.identity.fingerprint() {
        anyhow::bail!("pre-cut handoff source head is not locally owned");
    }
    #[cfg(any(test, feature = "handoff-test-support"))]
    reach_source_handoff_phase_cut(
        state,
        ryeos_app::worker_handoff::test_support::HandoffCrashBoundary::SourceBeforeAbortPublication,
        operation,
    )?;
    let abort_head_hash =
        if progress.phase == ryeos_app::worker_handoff::WorkerHandoffPhase::AbortAuthorized {
            let expected = progress
                .abort_chain_head_hash
                .clone()
                .ok_or_else(|| anyhow::anyhow!("abort-authorized handoff has no abort head"))?;
            if current_head.target_hash != expected {
                anyhow::bail!("source handoff advanced after its abort authority");
            }
            expected
        } else if current_head.target_hash == operation.source_chain_head_hash {
            let (_, event, observed_head_hash) = state
                .state_store
                .get_authoritative_thread_snapshot_with_last_event(
                    &operation.chain_root_id,
                    &operation.source_placement_thread_id,
                )?
                .ok_or_else(|| anyhow::anyhow!("pre-cut handoff source disappeared"))?;
            if observed_head_hash != operation.source_chain_head_hash {
                anyhow::bail!("pre-cut handoff source head changed before abort");
            }
            if event.and_then(|event| event.event_hash).as_deref()
                != Some(operation.source_last_event_hash.as_str())
            {
                anyhow::bail!("pre-cut handoff source event changed before abort");
            }
            ryeos_app::authoritative_root_fact::append_once(
                state,
                &operation.source_placement_thread_id,
                "worker_session.handoff_aborted",
                &operation.operation_id,
                serde_json::json!({
                    "schema":"ryeos.worker_session_handoff_abort.v1",
                    "operation_id":operation.operation_id,
                    "chain_root_id":operation.chain_root_id,
                    "source_placement_thread_id":operation.source_placement_thread_id,
                    "source_site_id":operation.source_site_id,
                    "target_site_id":operation.target_site_id,
                    "source_chain_head_hash":operation.source_chain_head_hash,
                    "source_last_event_hash":operation.source_last_event_hash,
                }),
            )?;
            state
                .state_store
                .with_state_db(|db| db.read_generic_head_ref("chains", &operation.chain_root_id))?
                .ok_or_else(|| anyhow::anyhow!("source abort append produced no chain head"))?
                .target_hash
        } else {
            // Cover the crash gap after append and before job-progress update. The
            // exact current head must itself be the immediate abort successor.
            current_head.target_hash.clone()
        };
    #[cfg(any(test, feature = "handoff-test-support"))]
    reach_source_handoff_phase_cut(
        state,
        ryeos_app::worker_handoff::test_support::HandoffCrashBoundary::SourceAbortPublished,
        operation,
    )?;
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    ryeos_app::worker_handoff::validate_handoff_abort_authority(
        &authority.cas_store()?,
        operation,
        &abort_head_hash,
    )?;
    drop(guard);
    let mut abort_progress = progress.clone();
    abort_progress.phase = ryeos_app::worker_handoff::WorkerHandoffPhase::AbortAuthorized;
    abort_progress.abort_chain_head_hash = Some(abort_head_hash.clone());
    abort_progress.validate()?;
    state.state_store.with_state_db(|db| {
        db.update_sync_job(
            &job.job_id,
            &ryeos_state::SyncJobUpdate {
                state: ryeos_state::SyncJobState::Running,
                phase: abort_progress.phase.as_str().to_owned(),
                roots: None,
                heads: Some(vec![abort_head_hash.clone()]),
                uploaded_hashes: Vec::new(),
                fetched_hashes: Vec::new(),
                last_error: None,
                result: Some(abort_progress.to_value()?),
            },
        )
    })?;
    #[cfg(any(test, feature = "handoff-test-support"))]
    reach_source_handoff_phase_cut(
        state,
        ryeos_app::worker_handoff::test_support::HandoffCrashBoundary::SourceAbortProjected,
        operation,
    )?;

    let report = crate::remote::config::load_remotes_report(&state.config.app_root)?;
    let loaded_remote =
        crate::remote::config::get_loaded_remote(&report.remotes, &operation.peer_remote_name)?;
    if loaded_remote.config.site_id != operation.target_site_id {
        anyhow::bail!("source handoff configured target site changed before abort");
    }
    let client =
        crate::remote::client::RemoteClient::from_remote_cfg(state, &loaded_remote.config)?;
    let request = ryeos_app::worker_handoff::WorkerPlacementAbortRequest {
        operation: operation.clone(),
        abort_chain_head_hash: abort_head_hash.clone(),
    };
    let attempt_id = begin_worker_handoff_attempt(
        state,
        &job.job_id,
        "target_abort",
        "source-handoff-recovery",
    )
    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let abort_result: Result<ryeos_app::worker_handoff::WorkerPlacementAbortResponse> = async {
        let value = client
            .execute_service_result_with_total_timeout(
                ryeos_app::worker_handoff::WORKER_PLACEMENT_ABORT_SERVICE,
                &BTreeMap::new(),
                None,
                &serde_json::to_value(&request)?,
                &ryeos_app::execution_policy::ExecutionPolicy::projectless(
                    ryeos_app::execution_policy::ExecutionResponse::Wait,
                ),
                WORKER_SESSION_HANDOFF_PEER_CALL_TIMEOUT,
                None,
            )
            .await
            .map_err(|error| anyhow::anyhow!(format!("{error:#}")))?;
        let terminal_result: ryeos_app::worker_handoff::WorkerPlacementAbortResult =
            serde_json::from_value(value)?;
        validate_and_retain_target_abort_result(
            state,
            &client,
            &loaded_remote.config,
            &job.job_id,
            operation,
            &request,
            terminal_result,
            abort_progress.to_value()?,
        )
        .await
        .map_err(|error| anyhow::anyhow!(error.to_string()))
    }
    .await;
    match abort_result {
        Ok(response) => {
            #[cfg(any(test, feature = "handoff-test-support"))]
            reach_source_handoff_phase_cut(
                state,
                ryeos_app::worker_handoff::test_support::HandoffCrashBoundary::SourceBeforeCompletion,
                operation,
            )?;
            settle_worker_handoff_attempt_with_heads(
                state,
                &job.job_id,
                &attempt_id,
                ryeos_state::SyncJobAttemptState::Cancelled,
                ryeos_state::SyncJobState::Cancelled,
                "aborted",
                None,
                Some(serde_json::to_value(response)?),
                Some(vec![abort_head_hash.clone()]),
            )
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
            Ok(true)
        }
        Err(error) => {
            settle_worker_handoff_attempt(
                state,
                &job.job_id,
                &attempt_id,
                ryeos_state::SyncJobAttemptState::Failed,
                ryeos_state::SyncJobState::Retryable,
                abort_progress.phase.as_str(),
                Some(bounded_handoff_recovery_error(&format!("{error:#}"))),
                Some(abort_progress.to_value()?),
            )
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
            Ok(false)
        }
    }
}

fn bounded_handoff_recovery_error(value: &str) -> String {
    let mut output = value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect::<String>();
    while output.len() > 2_048 {
        output.pop();
    }
    let trimmed = output.trim();
    if trimmed.is_empty() {
        "worker handoff recovery failed".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn target_terminal_failure_message(
    failure: &ryeos_app::worker_handoff::WorkerPlacementFailureResponse,
) -> String {
    bounded_handoff_recovery_error(&format!(
        "target placement {} terminalized {} before worker attachment",
        failure.placement_thread_id, failure.terminal_status
    ))
}

fn target_terminal_failure_conflict(
    failure: &ryeos_app::worker_handoff::WorkerPlacementFailureResponse,
) -> HandlerError {
    HandlerError::Conflict(format!(
        "worker handoff {} terminalized {} on the target before worker attachment",
        failure.operation_id, failure.terminal_status
    ))
}

fn begin_worker_handoff_attempt(
    state: &AppState,
    job_id: &str,
    phase: &str,
    worker_id: &str,
) -> Result<String, HandlerError> {
    let attempt_id = format!("worker-handoff-attempt:{}", uuid::Uuid::new_v4());
    state
        .state_store
        .with_state_db(|db| {
            db.create_sync_job_attempt(&ryeos_state::NewSyncJobAttempt {
                attempt_id: attempt_id.clone(),
                job_id: job_id.to_owned(),
                worker_id: Some(worker_id.to_owned()),
                phase: phase.to_owned(),
            })?;
            Ok(())
        })
        .map_err(internal)?;
    Ok(attempt_id)
}

fn settle_worker_handoff_attempt(
    state: &AppState,
    job_id: &str,
    attempt_id: &str,
    attempt_state: ryeos_state::SyncJobAttemptState,
    job_state: ryeos_state::SyncJobState,
    phase: &str,
    error: Option<String>,
    result: Option<Value>,
) -> Result<(), HandlerError> {
    settle_worker_handoff_attempt_with_heads(
        state,
        job_id,
        attempt_id,
        attempt_state,
        job_state,
        phase,
        error,
        result,
        None,
    )
}

fn settle_worker_handoff_attempt_with_heads(
    state: &AppState,
    job_id: &str,
    attempt_id: &str,
    attempt_state: ryeos_state::SyncJobAttemptState,
    job_state: ryeos_state::SyncJobState,
    phase: &str,
    error: Option<String>,
    result: Option<Value>,
    heads: Option<Vec<String>>,
) -> Result<(), HandlerError> {
    state
        .state_store
        .with_state_db(|db| {
            let latest = db
                .get_sync_job(job_id)?
                .ok_or_else(|| anyhow::anyhow!("worker handoff job disappeared"))?;
            db.finish_sync_job_attempt_and_update_job(
                attempt_id,
                &ryeos_state::FinishSyncJobAttempt {
                    state: attempt_state,
                    phase: phase.to_owned(),
                    error: error.clone(),
                    result: result.clone(),
                },
                job_id,
                &ryeos_state::SyncJobUpdate {
                    state: job_state,
                    phase: phase.to_owned(),
                    roots: None,
                    heads,
                    uploaded_hashes: latest.uploaded_hashes,
                    fetched_hashes: latest.fetched_hashes,
                    last_error: error,
                    result: result.or(latest.result),
                },
            )
        })
        .map_err(internal)
}

fn verify_target_placement_attestation(
    state: &AppState,
    remote: &crate::remote::config::RemoteConfig,
    prepared: &ryeos_app::worker_handoff::WorkerPlacementPrepareResponse,
) -> Result<()> {
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    let value = authority
        .cas_store()?
        .get_object(&prepared.placement_attestation_hash)?
        .ok_or_else(|| anyhow::anyhow!("target placement attestation is absent"))?;
    let attestation = ryeos_state::objects::Attestation::from_value(&value)?;
    attestation.verify_with_key(&remote.pinned_signing_key()?)?;
    if attestation.issuer != remote.principal_id
        || attestation.is_expired_at(&lillux::time::iso8601_now())?
        || ryeos_app::worker_handoff::WorkerPlacementAdmissionEvidence::from_attestation(
            &attestation,
        )? != prepared.placement
    {
        anyhow::bail!("target placement attestation is not the exact current remote evidence");
    }
    drop(guard);
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandRequest {
    chain_root_id: String,
    idempotency_key: String,
    route_id: String,
    payload: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandObservationRequest {
    chain_root_id: String,
    placement_thread_id: String,
    command_sequence: u64,
}

async fn command_observation(
    req: CommandObservationRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let session =
        owned_session_placement(&state, &ctx, &req.chain_root_id, &req.placement_thread_id)?;
    ryeos_app::dedicated_session_service::command_observation(
        &state,
        &session.placement_thread_id,
        req.command_sequence,
    )
    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))
}

async fn command(
    req: CommandRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let session = owned_session(&state, &ctx, &req.chain_root_id)?;
    if req.route_id.is_empty()
        || req.route_id.len() > 256
        || req.route_id.chars().any(char::is_control)
    {
        return Err(HandlerError::BadRequest(
            "worker execution route id is not canonical and bounded".into(),
        ));
    }
    if session.state == "recovering" {
        // A lost HTTP acknowledgement may leave a command fully settled
        // before the daemon dies. Recovery forbids new public contact, but an
        // exact settled retry is a read of retained root testimony. The
        // service below independently verifies that testimony before reply.
        let payload = json!({"route_id":req.route_id.clone(),"payload":req.payload.clone()});
        let request_digest = ryeos_state::objects::canonical_value_digest(&json!({
            "command_kind":"route","payload":payload.clone(),
        }))
        .map_err(internal)?;
        if state
            .state_store
            .settled_dedicated_session_command_replay(
                &session.placement_thread_id,
                &req.idempotency_key,
                "route",
                &request_digest,
                &payload,
            )
            .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?
            .is_none()
        {
            return Err(HandlerError::BadRequest(
                "recovering worker executions accept only an exact settled replay or the runtime-owned reattach route".into(),
            ));
        }
    }
    if session.state == "idle" {
        // The next turn a person starts on a restored session carries a late
        // accept recorded for it: arm it before the command reaches the
        // worker.
        arm_late_accepts_for_session(
            &state,
            &session.placement_thread_id,
            &session.credential_profile_id,
        )
        .await
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    }
    let mut result = ryeos_app::dedicated_session_service::execute_command(
        &state,
        &session.placement_thread_id,
        &req.idempotency_key,
        "route",
        json!({"route_id":req.route_id,"payload":req.payload}),
    )
    .await
    .map_err(command_refusal)?;
    let object = result
        .as_object_mut()
        .ok_or_else(|| internal("worker command result is not an object"))?;
    object.insert(
        "chain_root_id".to_owned(),
        Value::String(session.chain_root_id),
    );
    object.insert(
        "placement_thread_id".to_owned(),
        Value::String(session.placement_thread_id),
    );
    Ok(result)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalListRequest {
    chain_root_id: String,
}

async fn approvals(
    req: ApprovalListRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let session = owned_session(&state, &ctx, &req.chain_root_id)?;
    let paused = state
        .state_store
        .paused_dedicated_session_approval_ids(&session.placement_thread_id)
        .map_err(internal)?
        .into_iter()
        .map(|approval_id| {
            state
                .state_store
                .dedicated_session_approval(&session.placement_thread_id, &approval_id)
                .map_err(internal)?
                .ok_or_else(|| internal("paused approval disappeared"))
        })
        .collect::<Result<Vec<_>, HandlerError>>()?;
    let approvals = state
        .state_store
        .pending_dedicated_session_approvals(&session.placement_thread_id)
        .map_err(internal)?
        .into_iter()
        .filter(|approval| approval.state == "pending")
        .chain(paused)
        .map(|approval| {
            let mut public = ryeos_app::dedicated_session_service::public_approval_authority(
                &approval.requested_authority,
            );
            // Offer accept only where the admitted profile allows it too.
            if !ryeos_app::dedicated_session_service::approval_accept_ceiling(
                &state,
                &approval.placement_thread_id,
                &approval.operation_class,
                &approval.requested_authority,
            ) {
                public["accept_allowed"] = Value::Bool(false);
            }
            let review =
                ryeos_app::dedicated_session_service::approval_review_projection(&state, &approval);
            Ok(json!({
                "chain_root_id":session.chain_root_id.clone(),
                "placement_thread_id":approval.placement_thread_id,
                "approval_id":approval.approval_id,
                "worker_boot_epoch":approval.worker_boot_epoch,
                "request_digest":approval.request_digest,
                "option_set_digest":approval.option_set_digest,
                "review_required":review["review_required"],
                "review_digest":review["review_digest"],
                "review_event":review["review_event"],
                "replies":approval.replies,
                "operation_class":approval.operation_class,
                "requested_authority":public,
                // Pending and paused approvals are both decided through
                // resolve-approval; a paused one's decision is recorded.
                "decidable":true,
                "state":approval.state,
                "expires_at_ms":approval.expires_at_ms,
                "pause_expires_at_ms":state
                    .state_store
                    .dedicated_session_approval_pause(
                        &approval.placement_thread_id,
                        &approval.approval_id,
                    )
                    .map_err(internal)?
                    .map(|pause| pause.pause_expires_at_ms),
                "created_at_ms":approval.created_at_ms,
            }))
        })
        .collect::<Result<Vec<_>, HandlerError>>()?;
    Ok(json!({
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "approvals": approvals,
    }))
}

fn repair_approval_outbox_for_session(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
) -> Result<(), HandlerError> {
    let approvals = state
        .state_store
        .pending_dedicated_session_approvals(&session.placement_thread_id)
        .map_err(internal)?;
    for approval in approvals {
        if !matches!(
            approval.state.as_str(),
            "decision_reserved" | "delivery_contacting" | "delivery_unknown"
        ) {
            continue;
        }
        let token = approval
            .reservation_token
            .as_deref()
            .ok_or_else(|| internal("reserved approval has no reservation token"))?;
        let decision_digest = approval
            .decision_digest
            .as_deref()
            .ok_or_else(|| internal("reserved approval has no decision digest"))?;
        let decision = approval
            .decision
            .as_ref()
            .ok_or_else(|| internal("reserved approval has no retained decision"))?;
        if ryeos_state::objects::canonical_value_digest(decision).map_err(internal)?
            != decision_digest
        {
            return Err(internal("reserved approval decision digest mismatch"));
        }
        if decision.get("reservation_token").and_then(Value::as_str) != Some(token) {
            return Err(internal(
                "reserved approval token differs from retained decision",
            ));
        }
        if !decision
            .get("decision")
            .and_then(Value::as_str)
            .is_some_and(|value| matches!(value, "accept" | "decline"))
        {
            return Err(internal("reserved approval has no valid semantic decision"));
        }
        let decision_principal = approval
            .decision_principal
            .as_deref()
            .ok_or_else(|| internal("reserved approval has no decision principal"))?;
        if find_authoritative_approval_delivery_settlement(
            state,
            session,
            &approval,
            token,
            decision_digest,
        )?
        .is_some()
        {
            state
                .state_store
                .settle_recovered_dedicated_approval_delivery(
                    &session.placement_thread_id,
                    &approval.approval_id,
                    approval.worker_boot_epoch,
                    token,
                    decision_digest,
                )
                .map_err(internal)?;
            continue;
        }
        let root = state
            .state_store
            .get_thread(&session.placement_thread_id)
            .map_err(internal)?
            .ok_or_else(|| internal("hosted execution root thread disappeared"))?;
        if ryeos_app::state_store::is_terminal_status(&root.status) {
            match approval.state.as_str() {
                "decision_reserved" => state
                    .state_store
                    .reconcile_dedicated_approval_stale_epoch(
                        &session.placement_thread_id,
                        &approval.approval_id,
                        approval.worker_boot_epoch,
                    )
                    .map_err(internal)?,
                "delivery_contacting" => state
                    .state_store
                    .reconcile_dedicated_approval_delivery_unknown(
                        &session.placement_thread_id,
                        &approval.approval_id,
                        approval.worker_boot_epoch,
                    )
                    .map_err(internal)?,
                "delivery_unknown" => {}
                other => {
                    return Err(internal(format!(
                        "approval outbox has invalid terminal state `{other}`"
                    )));
                }
            }
            tracing::warn!(
                placement_thread_id = %session.placement_thread_id,
                approval_id = %approval.approval_id,
                "terminal hosted root cannot accept missing historical approval outbox facts"
            );
            continue;
        }
        let decision_operation_id = ryeos_state::objects::canonical_value_digest(&json!({
            "schema":"ryeos.hosted_approval_decision_fact.v1",
            "chain_root_id":session.chain_root_id,
            "placement_thread_id":session.placement_thread_id,
            "approval_id":approval.approval_id,
            "reservation_token":token,
            "stage":"decision_reserved",
        }))
        .map_err(internal)?;
        append_root_fact_once(
            state,
            session,
            "hosted_approval.decision_reserved",
            &decision_operation_id,
            decision_reserved_fact_payload(
                &session.chain_root_id,
                &approval,
                decision,
                decision_digest,
                decision_principal,
            )?,
        )?;
        // No worker contact was possible yet. Retain the reservation until
        // worker fencing classifies it as a stale old-epoch decision; calling
        // this delivery-unknown would overstate the evidence boundary.
        if approval.state == "decision_reserved" {
            continue;
        }
        if matches!(
            approval.state.as_str(),
            "delivery_contacting" | "delivery_unknown"
        ) {
            let contacting_operation_id = ryeos_state::objects::canonical_value_digest(&json!({
                "schema":"ryeos.hosted_approval_delivery_fact.v1",
                "chain_root_id":session.chain_root_id,
                "placement_thread_id":session.placement_thread_id,
                "approval_id":approval.approval_id,
                "reservation_token":token,
                "stage":"delivery_contacting",
            }))
            .map_err(internal)?;
            append_root_fact_once(
                state,
                session,
                "hosted_approval.delivery_contacting",
                &contacting_operation_id,
                json!({
                    "schema":1,
                    "origin":"daemon_reserved_io",
                    "chain_root_id":session.chain_root_id,
                    "placement_thread_id":session.placement_thread_id,
                    "approval_id":approval.approval_id,
                    "worker_boot_epoch":approval.worker_boot_epoch,
                    "request_digest":approval.request_digest,
                    "reservation_token":token,
                    "decision_digest":decision_digest,
                }),
            )?;
        }
        if approval.state != "delivery_unknown" {
            state
                .state_store
                .reconcile_dedicated_approval_delivery_unknown(
                    &session.placement_thread_id,
                    &approval.approval_id,
                    approval.worker_boot_epoch,
                )
                .map_err(internal)?;
        }
        let unknown_operation_id = ryeos_state::objects::canonical_value_digest(&json!({
            "schema":"ryeos.hosted_approval_delivery_fact.v1",
            "chain_root_id":session.chain_root_id,
            "placement_thread_id":session.placement_thread_id,
            "approval_id":approval.approval_id,
            "reservation_token":token,
            "stage":"delivery_unknown",
        }))
        .map_err(internal)?;
        append_root_fact_once(
            state,
            session,
            "hosted_approval.delivery_unknown",
            &unknown_operation_id,
            json!({
                "schema":1,
                "origin":"daemon_observed_io",
                "chain_root_id":session.chain_root_id,
                "placement_thread_id":session.placement_thread_id,
                "approval_id":approval.approval_id,
                "worker_boot_epoch":approval.worker_boot_epoch,
                "request_digest":approval.request_digest,
                "reservation_token":token,
                "decision_digest":decision_digest,
            }),
        )?;
    }
    Ok(())
}

/// Repair approval outbox evidence during daemon startup, before public
/// service traffic can race the delivery state machine. Listing approvals is
/// deliberately read-only and never invokes this reconciler.
pub async fn reconcile_approval_outboxes(state: Arc<AppState>) -> anyhow::Result<()> {
    for placement_thread_id in state.state_store.dedicated_approval_outbox_session_ids()? {
        let _delivery_guard = approval_delivery_lock(&placement_thread_id)
            .lock_owned()
            .await;
        let Some(session) = state.state_store.dedicated_session(&placement_thread_id)? else {
            anyhow::bail!("approval outbox references a missing dedicated session");
        };
        let root_operation =
            ryeos_app::hosted_operation::begin_hosted_root_operation_if_appendable_async(
                &state.state_store,
                &session.placement_thread_id,
            )
            .await?;
        let _credential_operation = if root_operation.is_some() {
            Some(
                ryeos_app::hosted_operation::acquire_credential_profile_operation(
                    &session.credential_profile_id,
                )
                .await?,
            )
        } else {
            None
        };
        repair_approval_outbox_for_session(&state, &session)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CandidatePublicationRecovery {
    Published,
    NotPublished,
    Unknown,
}

fn classify_candidate_publication_recovery(
    current: Option<&str>,
    base: &str,
    candidate: &str,
) -> CandidatePublicationRecovery {
    if current == Some(candidate) {
        CandidatePublicationRecovery::Published
    } else if current == Some(base) {
        CandidatePublicationRecovery::NotPublished
    } else {
        CandidatePublicationRecovery::Unknown
    }
}

/// Reconcile the only irreversible candidate-publication crash boundary. The
/// project HEAD is read back under retained project authority before the
/// controller projection is settled. After an authorized possible contact, only the
/// admitted base proves that this operation did not publish. The candidate
/// proves success; a missing or different HEAD is irreducibly ambiguous and is
/// terminalized as unknown rather than reopening an unsafe retry.
/// Mirror every `publish_ready` session whose admitted base HEAD has moved
/// into the report `ryeos node doctor` reads offline. It settles nothing:
/// each such session settles to `base_superseded` on its owner's next
/// publish. Best effort; the session rows and the signed HEAD stay the
/// authority, and a failed mirror only leaves the doctor's view stale.
pub fn mirror_stale_publication_report(state: &AppState) {
    if let Err(error) = write_stale_publication_report(state) {
        tracing::warn!(
            error = %format!("{error:#}"),
            "failed to mirror the stale publication report for node doctor"
        );
    }
}

fn write_stale_publication_report(state: &AppState) -> anyhow::Result<()> {
    let mut stale = Vec::new();
    for session in state
        .state_store
        .dedicated_sessions_in_state("publish_ready")?
    {
        let authority = match candidate_publication_authority(state, &session) {
            Ok(authority) => authority,
            Err(error) => {
                tracing::warn!(
                    chain_root_id = %session.chain_root_id,
                    error = %error,
                    "publish_ready session has no readable publication authority"
                );
                continue;
            }
        };
        let head = ryeos_state::project_identity::ProjectHeadKey::from_sealed(
            &authority.principal_key,
            &authority.project_hash,
        )?;
        let current = state
            .state_store
            .with_state_db(|db| db.read_project_head(&head))?;
        if ryeos_app::stale_publication_report::base_has_moved(
            current.as_deref(),
            &authority.base_snapshot_hash,
            &authority.candidate_snapshot_hash,
        ) {
            tracing::warn!(
                chain_root_id = %session.chain_root_id,
                candidate = %authority.candidate_snapshot_hash,
                base = %authority.base_snapshot_hash,
                current_head = ?current,
                "publish_ready candidate's base HEAD has moved; it settles to base_superseded on the owner's next publish"
            );
            stale.push(
                ryeos_app::stale_publication_report::StalePublishReadySession {
                    chain_root_id: session.chain_root_id.clone(),
                    placement_thread_id: session.placement_thread_id.clone(),
                    candidate_snapshot_hash: authority.candidate_snapshot_hash.clone(),
                    base_snapshot_hash: authority.base_snapshot_hash.clone(),
                    current_head: current,
                },
            );
        }
    }
    ryeos_app::stale_publication_report::write_report(&state.config.runtime_root().state(), stale)
}

pub async fn reconcile_candidate_publications(state: Arc<AppState>) -> anyhow::Result<()> {
    // Qualification journals the exact evaluator adoption before contacting
    // its separate recorded-service root. Startup either observes that exact
    // append-only fact and settles it, or rolls back a complete-replay-proven
    // absence; it never discovers a replacement root through global scans.
    for session in state
        .state_store
        .dedicated_sessions_in_state("qualifying")?
    {
        let _operation_guard = disposition_operation_lock(&session.placement_thread_id)
            .lock_owned()
            .await;
        reconcile_candidate_qualification(&state, &session)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        ryeos_app::dedicated_session_service::notify_projection_change(
            &session.placement_thread_id,
        );
    }
    for session in state
        .state_store
        .dedicated_sessions_in_state("publishing")?
    {
        let _operation_guard = disposition_operation_lock(&session.placement_thread_id)
            .lock_owned()
            .await;
        let authority = candidate_publication_authority(&state, &session)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let source_candidate = authority.source_candidate_snapshot_hash.as_str();
        let candidate = authority.candidate_snapshot_hash.as_str();
        let base_snapshot_hash = authority.base_snapshot_hash.as_str();
        let head_key = ryeos_state::project_identity::ProjectHeadKey::from_sealed(
            &authority.principal_key,
            &authority.project_hash,
        )?;
        let publication_root_id = session
            .candidate_disposition_root_id
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("publishing session has no publication root"))?;
        let publication_operation_id = session
            .candidate_disposition_operation_id
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("publishing session has no publication operation"))?;
        verify_candidate_publication_reservation(
            &state,
            &session,
            &authority,
            publication_root_id,
            publication_operation_id,
        )
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let published_fact = verify_candidate_publication_result(
            &state,
            &session,
            &authority,
            publication_root_id,
            publication_operation_id,
            "hosted_candidate.published",
            "published",
        )
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let not_applied_fact = verify_candidate_publication_result(
            &state,
            &session,
            &authority,
            publication_root_id,
            publication_operation_id,
            "hosted_candidate.publication_not_applied",
            "not_applied",
        )
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let unknown_fact = verify_candidate_publication_result(
            &state,
            &session,
            &authority,
            publication_root_id,
            publication_operation_id,
            "hosted_candidate.publication_unknown",
            "unknown",
        )
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let superseded_fact = verify_candidate_publication_superseded(
            &state,
            &session,
            &authority,
            publication_root_id,
            publication_operation_id,
        )
        .map_err(|error| anyhow::anyhow!(error.to_string()))?
        .is_some();
        if usize::from(published_fact)
            + usize::from(not_applied_fact)
            + usize::from(unknown_fact)
            + usize::from(superseded_fact)
            > 1
        {
            anyhow::bail!("candidate publication root contains contradictory terminal facts");
        }
        let pinned = state
            .state_store
            .with_state_db(|db| db.pinned_authority())?;
        let _cas_guard = pinned.acquire_shared_guard()?;
        let cas = pinned.cas_store()?;
        if !super::project_apply_snapshot::snapshot_history_contains(
            &cas,
            candidate,
            base_snapshot_hash,
        )? {
            anyhow::bail!("publishing candidate no longer proves descent from its admitted base");
        }
        // A rooted terminal result records the classification made at the
        // irreversible contact boundary. It remains authoritative even if a
        // later independent publication advances HEAD again. Only an
        // interrupted operation with no result fact is classified from the
        // signed current HEAD and its admitted history.
        if published_fact {
            state.state_store.settle_dedicated_candidate_publication(
                &session.placement_thread_id,
                source_candidate,
                publication_root_id,
                publication_operation_id,
                &format!("published:{candidate}"),
            )?;
        } else if not_applied_fact {
            state
                .state_store
                .fail_dedicated_candidate_disposition(&session.placement_thread_id, "publishing")?;
        } else if unknown_fact {
            state.state_store.settle_dedicated_candidate_publication(
                &session.placement_thread_id,
                source_candidate,
                publication_root_id,
                publication_operation_id,
                &format!("publication_unknown:{candidate}"),
            )?;
        } else if superseded_fact {
            state.state_store.settle_dedicated_candidate_publication(
                &session.placement_thread_id,
                source_candidate,
                publication_root_id,
                publication_operation_id,
                &format!("base_superseded:{candidate}"),
            )?;
        } else {
            // The reservation proves that HEAD may already have been
            // contacted. Keep the exact publication root appendable while we
            // classify that boundary, then make the recovered classification
            // durable before changing the mutable session projection. A
            // terminal root without a result fact cannot safely be inferred
            // from whatever HEAD happens to contain later.
            let _publication_operation =
                ryeos_app::hosted_operation::begin_hosted_root_operation_if_appendable_async(
                    &state.state_store,
                    publication_root_id,
                )
                .await?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "candidate publication root is terminal without a rooted result"
                    )
                })?;
            let current = state
                .state_store
                .with_state_db(|db| db.read_project_head(&head_key))?;
            let recovery = classify_candidate_publication_recovery(
                current.as_deref(),
                base_snapshot_hash,
                candidate,
            );
            let (event_type, outcome) = match recovery {
                CandidatePublicationRecovery::Published => {
                    ("hosted_candidate.published", "published")
                }
                CandidatePublicationRecovery::NotPublished => {
                    ("hosted_candidate.publication_not_applied", "not_applied")
                }
                CandidatePublicationRecovery::Unknown => {
                    ("hosted_candidate.publication_unknown", "unknown")
                }
            };
            ryeos_app::authoritative_root_fact::append_once(
                &state,
                publication_root_id,
                event_type,
                publication_operation_id,
                candidate_publication_result_payload(
                    &session,
                    &authority,
                    publication_root_id,
                    publication_operation_id,
                    outcome,
                    true,
                ),
            )?;
            if !verify_candidate_publication_result(
                &state,
                &session,
                &authority,
                publication_root_id,
                publication_operation_id,
                event_type,
                outcome,
            )
            .map_err(|error| anyhow::anyhow!(error.to_string()))?
            {
                anyhow::bail!("candidate publication recovery result was not rooted");
            }
            match recovery {
                CandidatePublicationRecovery::Published => {
                    state.state_store.settle_dedicated_candidate_publication(
                        &session.placement_thread_id,
                        source_candidate,
                        publication_root_id,
                        publication_operation_id,
                        &format!("published:{candidate}"),
                    )?;
                }
                CandidatePublicationRecovery::NotPublished => {
                    state.state_store.fail_dedicated_candidate_disposition(
                        &session.placement_thread_id,
                        "publishing",
                    )?;
                }
                CandidatePublicationRecovery::Unknown => {
                    state.state_store.settle_dedicated_candidate_publication(
                        &session.placement_thread_id,
                        source_candidate,
                        publication_root_id,
                        publication_operation_id,
                        &format!("publication_unknown:{candidate}"),
                    )?;
                }
            }
        }
        ryeos_app::dedicated_session_service::notify_projection_change(
            &session.placement_thread_id,
        );
    }
    // Discard has no external side effect. Its append-only owner fact is the
    // commit boundary, so an interrupted projection settlement is completed
    // deterministically on startup instead of leaving `discarding` stranded.
    for session in state
        .state_store
        .dedicated_sessions_in_state("discarding")?
    {
        let _operation_guard = disposition_operation_lock(&session.placement_thread_id)
            .lock_owned()
            .await;
        reconcile_candidate_discard(&state, &session)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        ryeos_app::dedicated_session_service::notify_projection_change(
            &session.placement_thread_id,
        );
    }
    mirror_stale_publication_report(&state);
    Ok(())
}

/// The typed refusal for an owner's accept that is not taken.
pub fn accept_refusal_error(
    refusal: ryeos_app::dedicated_session_service::AcceptRefusal,
) -> HandlerError {
    match refusal {
        ryeos_app::dedicated_session_service::AcceptRefusal::NotOffered => {
            HandlerError::Structured {
                code: "approval_not_offered".to_owned(),
                status: 403,
                body: json!({
                    "code": "approval_not_offered",
                    "error": "the worker did not offer this request as acceptable (it carries a filesystem, network or policy delta, or no reviewable command); decline it",
                }),
            }
        }
        ryeos_app::dedicated_session_service::AcceptRefusal::RefusedByNodePolicy {
            operation_class,
            host_class,
        } => HandlerError::Structured {
            code: "approval_accept_refused_by_node_policy".to_owned(),
            status: 403,
            body: json!({
                "code": "approval_accept_refused_by_node_policy",
                "error": "this node does not let this class of request be accepted on this host class; decline it",
                "operation_class": operation_class,
                "host_class": host_class,
            }),
        },
        ryeos_app::dedicated_session_service::AcceptRefusal::NotEnforced {
            host_class,
            isolation_mode,
        } => HandlerError::Structured {
            code: "approval_accept_refused_unenforced_run".to_owned(),
            status: 403,
            body: json!({
                "code": "approval_accept_refused_unenforced_run",
                "error": "this run did not run enclosed (its recorded isolation is not enforced), so nothing it asks can be accepted; decline it",
                "host_class": host_class,
                "isolation_mode": isolation_mode,
            }),
        },
        ryeos_app::dedicated_session_service::AcceptRefusal::ReviewContentNotDelivered => {
            HandlerError::Structured {
                code: "approval_review_content_not_delivered".to_owned(),
                status: 403,
                body: json!({
                    "code": "approval_review_content_not_delivered",
                    "error": "the content this request asks to accept has not been delivered for review, so it cannot be accepted; decline it, or wait for the content",
                }),
            }
        }
        ryeos_app::dedicated_session_service::AcceptRefusal::ReviewContentMismatch {
            review_digest,
        } => HandlerError::Structured {
            code: "approval_review_content_mismatch".to_owned(),
            status: 409,
            body: json!({
                "code": "approval_review_content_mismatch",
                "error": "the accept does not name the newest content delivered for this request; review it again and decide",
                "review_digest": review_digest,
            }),
        },
        ryeos_app::dedicated_session_service::AcceptRefusal::UnmeasuredPlacement => {
            HandlerError::Structured {
                code: "approval_accept_refused_unmeasured_placement".to_owned(),
                status: 403,
                body: json!({
                    "code": "approval_accept_refused_unmeasured_placement",
                    "error": "this run records no host class of this node (it was placed on an external allocation, or its launch recorded no isolation), so nothing it asks can be accepted; decline it",
                }),
            }
        }
        ryeos_app::dedicated_session_service::AcceptRefusal::UnnamedMethod => {
            HandlerError::Structured {
                code: "approval_method_unnamed".to_owned(),
                status: 403,
                body: json!({
                    "code": "approval_method_unnamed",
                    "error": "the admitted profile names no rule for this request's method; decline it",
                }),
            }
        }
        ryeos_app::dedicated_session_service::AcceptRefusal::ClassMismatch { profile_class } => {
            HandlerError::Structured {
                code: "approval_class_mismatch".to_owned(),
                status: 403,
                body: json!({
                    "code": "approval_class_mismatch",
                    "error": "the request's operation class is not the class of the admitted profile's rule for its method; decline it",
                    "profile_class": profile_class,
                }),
            }
        }
        ryeos_app::dedicated_session_service::AcceptRefusal::RefusedByProfile {
            operation_class,
        } => HandlerError::Structured {
            code: "approval_accept_refused_by_profile".to_owned(),
            status: 403,
            body: json!({
                "code": "approval_accept_refused_by_profile",
                "error": "the admitted profile does not let this class of request be accepted \
                          (its rule is deny-only, or the profile names no rule for it); decline it",
                "operation_class": operation_class,
            }),
        },
    }
}

/// The typed refusal for a decision naming an option set other than the one
/// the approval recorded when it arrived, or `None` when they agree.
pub fn approval_option_set_refusal(
    approval: &ryeos_app::runtime_db::DedicatedSessionApprovalRecord,
    named_option_set_digest: &str,
) -> Option<HandlerError> {
    (approval.option_set_digest != named_option_set_digest).then(|| HandlerError::Structured {
        code: "approval_option_set_mismatch".to_owned(),
        status: 409,
        body: json!({
            "code": "approval_option_set_mismatch",
            "error": "the decision names an option set other than the replies this approval recorded when it arrived; read the approval again and decide on what it records",
        }),
    })
}

/// The decision object sent to the worker for one owner choice. The reply the
/// worker is sent is the one it fixed for that choice when the request
/// arrived; the decision names it, the worker's label and scope for it and the
/// option set it came from, so the decision digest covers all of them.
pub fn approval_decision_control(
    approval: &ryeos_app::runtime_db::DedicatedSessionApprovalRecord,
    accept: bool,
    reservation_token: &str,
    review_digest: Option<&str>,
) -> Result<Value, HandlerError> {
    let request_id = approval
        .requested_authority
        .get("request_id")
        .cloned()
        .ok_or_else(|| internal("pending approval has no upstream request id"))?;
    let decision = if accept { "accept" } else { "decline" };
    let chosen =
        ryeos_app::dedicated_session_service::approval_reply_choice(&approval.replies, decision)
            .map_err(internal)?;
    Ok(json!({
        "kind":"approval_decision",
        "request_id":request_id,
        "request_digest":approval.request_digest,
        "decision":decision,
        "reservation_token":reservation_token,
        "option_set_digest":approval.option_set_digest,
        "reply_digest":chosen.reply_digest,
        "worker_option_label":chosen.worker_option_label,
        "worker_option_scope":chosen.worker_option_scope,
        "review_digest":review_digest,
    }))
}

/// The review digest a decision binds. A request whose rule declares no
/// separately delivered content takes none. An accept of one whose rule does
/// must name the digest of the newest content delivered for its item in this
/// session; a decline binds none and needs none, so it works whether or not
/// the content was delivered.
pub fn resolve_review_digest(
    state: &AppState,
    capsule_hash: &str,
    approval: &ryeos_app::runtime_db::DedicatedSessionApprovalRecord,
    accept: bool,
    named_review_digest: Option<&str>,
) -> Result<Option<String>, HandlerError> {
    let review = ryeos_app::dedicated_session_service::approval_review_content(
        state,
        &approval.placement_thread_id,
        capsule_hash,
        approval.worker_boot_epoch,
        &approval.requested_authority,
    )
    .map_err(internal)?;
    if review == ryeos_app::dedicated_session_service::ApprovalReviewContent::NotRequired {
        if named_review_digest.is_some() {
            return Err(HandlerError::Structured {
                code: "approval_review_digest_not_admitted".to_owned(),
                status: 400,
                body: json!({
                    "code": "approval_review_digest_not_admitted",
                    "error": "this request carries everything reviewable itself; a decision on it names no review digest",
                }),
            });
        }
        return Ok(None);
    }
    if !accept {
        return Ok(None);
    }
    if let Some(refusal) =
        ryeos_app::dedicated_session_service::review_content_refusal(&review, named_review_digest)
    {
        return Err(accept_refusal_error(refusal));
    }
    Ok(review.review_digest().map(str::to_owned))
}

/// The `hosted_approval.decision_reserved` payload for a retained decision
/// object: RyeOS's own decision, and beside it the option set, the chosen
/// reply's digest, the worker's label for that option and its scope.
pub fn decision_reserved_fact_payload(
    chain_root_id: &str,
    approval: &ryeos_app::runtime_db::DedicatedSessionApprovalRecord,
    decision: &Value,
    decision_digest: &str,
    decision_principal: &str,
) -> Result<Value, HandlerError> {
    let field = |key: &str| {
        decision
            .get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| internal(format!("approval decision has no `{key}`")))
    };
    let semantic_decision = field("decision")?;
    if !matches!(semantic_decision, "accept" | "decline") {
        return Err(internal(
            "approval decision is outside its fixed vocabulary",
        ));
    }
    Ok(json!({
        "schema":1,
        "origin":"owner_authorized",
        "chain_root_id":chain_root_id,
        "placement_thread_id":approval.placement_thread_id,
        "approval_id":approval.approval_id,
        "worker_boot_epoch":approval.worker_boot_epoch,
        "request_digest":approval.request_digest,
        "decision_digest":decision_digest,
        "decision_principal":decision_principal,
        "decision":semantic_decision,
        "option_set_digest":field("option_set_digest")?,
        "reply_digest":field("reply_digest")?,
        "worker_option_label":field("worker_option_label")?,
        "worker_option_scope":field("worker_option_scope")?,
        "review_digest":decision.get("review_digest").cloned().unwrap_or(Value::Null),
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalResolveRequest {
    chain_root_id: String,
    approval_id: String,
    request_digest: String,
    /// The digest of the worker's fixed replies the decider was shown, as the
    /// approval's request fact records it.
    option_set_digest: String,
    /// The digest of the reviewable content the decider was shown, for a
    /// request whose rule delivers that content separately. Required to
    /// accept such a request, refused on any other.
    #[serde(default)]
    review_digest: Option<String>,
    accept: bool,
}

async fn resolve_approval(
    req: ApprovalResolveRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let initial_session = owned_session(&state, &ctx, &req.chain_root_id)?;
    let placement_thread_id = initial_session.placement_thread_id.clone();
    let _delivery_guard = approval_delivery_lock(&placement_thread_id)
        .lock_owned()
        .await;
    let _root_operation = ryeos_app::hosted_operation::begin_hosted_root_operation_async(
        &state.state_store,
        &placement_thread_id,
    )
    .await
    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let _credential_guard = ryeos_app::hosted_operation::acquire_credential_profile_causal_contact(
        &initial_session.credential_profile_id,
        &placement_thread_id,
    )
    .await
    .map_err(internal)?;
    let session = owned_session(&state, &ctx, &req.chain_root_id)?;
    if session.placement_thread_id != placement_thread_id {
        return Err(HandlerError::BadRequest(
            "hosted execution placement changed while approval delivery was reserved".into(),
        ));
    }
    // A paused approval is not attached to a worker epoch: its decision is
    // recorded, never delivered to the request that paused.
    if let Some(paused) = state
        .state_store
        .dedicated_session_approval(&placement_thread_id, &req.approval_id)
        .map_err(internal)?
        .filter(|approval| approval.state == "paused")
    {
        let mut recorded = record_paused_approval_decision(&state, &ctx, &session, &paused, &req)?;
        if req.accept {
            // The guards above are held: arm the accept now when the
            // session is idle with a worker, for the next turn it starts.
            recorded["armed"] = json!(
                ryeos_app::dedicated_session_service::arm_late_accepts(
                    &state,
                    &placement_thread_id
                )
                .await
                .map_err(internal)?
            );
        }
        return Ok(recorded);
    }
    let approval = state
        .state_store
        .pending_dedicated_session_approvals(&placement_thread_id)
        .map_err(internal)?
        .into_iter()
        .find(|approval| approval.approval_id == req.approval_id && approval.state == "pending")
        .ok_or(HandlerError::NotFound)?;
    if session.worker_boot_epoch != Some(approval.worker_boot_epoch) {
        return Err(HandlerError::BadRequest(
            "approval belongs to a stale worker epoch".into(),
        ));
    }
    if approval.request_digest != req.request_digest {
        return Err(HandlerError::BadRequest(
            "approval request digest does not match pending authority".into(),
        ));
    }
    if let Some(refusal) = approval_option_set_refusal(&approval, &req.option_set_digest) {
        return Err(refusal);
    }
    // The worker's report is not the ceiling: whether this class of request may
    // be accepted at all is the admitted, frozen profile's rule, and the
    // worker's own report can only narrow it.
    if req.accept
        && let Some(refusal) = ryeos_app::dedicated_session_service::check_accept(
            &state,
            &approval.placement_thread_id,
            &session.admitted_capsule_hash,
            &approval.operation_class,
            &approval.requested_authority,
        )
        .map_err(internal)?
    {
        return Err(accept_refusal_error(refusal));
    }
    let review_digest = resolve_review_digest(
        &state,
        &session.admitted_capsule_hash,
        &approval,
        req.accept,
        req.review_digest.as_deref(),
    )?;
    let request_id = approval
        .requested_authority
        .get("request_id")
        .cloned()
        .ok_or_else(|| internal("pending approval has no upstream request id"))?;
    let reservation_token = ryeos_app::thread_lifecycle::new_thread_id();
    let decision = approval_decision_control(
        &approval,
        req.accept,
        &reservation_token,
        review_digest.as_deref(),
    )?;
    let decision_digest =
        ryeos_state::objects::canonical_value_digest(&decision).map_err(internal)?;
    state
        .state_store
        .reserve_dedicated_session_approval_decision(
            &placement_thread_id,
            &req.approval_id,
            approval.worker_boot_epoch,
            &req.request_digest,
            &ctx.fingerprint,
            &decision,
            &decision_digest,
            &reservation_token,
        )
        .map_err(internal)?;
    let decision_operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_approval_decision_fact.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":placement_thread_id,
        "approval_id":req.approval_id,
        "reservation_token":reservation_token,
        "stage":"decision_reserved",
    }))
    .map_err(internal)?;
    append_root_fact_once(
        &state,
        &session,
        "hosted_approval.decision_reserved",
        &decision_operation_id,
        decision_reserved_fact_payload(
            &session.chain_root_id,
            &approval,
            &decision,
            &decision_digest,
            &ctx.fingerprint,
        )?,
    )?;
    let contacting_operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_approval_delivery_fact.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":placement_thread_id,
        "approval_id":req.approval_id,
        "reservation_token":reservation_token,
        "stage":"delivery_contacting",
    }))
    .map_err(internal)?;
    // The root chain receives the exact possible-delivery boundary before
    // SQLite advances to `delivery_contacting`. A crash between these steps
    // leaves a retryable reservation whose repeated fact append is
    // idempotent; advancing SQLite first could strand delivery-unknown state
    // after the root had become terminal, with no authoritative testimony.
    append_root_fact_once(
        &state,
        &session,
        "hosted_approval.delivery_contacting",
        &contacting_operation_id,
        json!({
            "schema":1,
            "origin":"daemon_reserved_io",
            "chain_root_id":session.chain_root_id,
            "placement_thread_id":placement_thread_id,
            "approval_id":req.approval_id,
            "worker_boot_epoch":approval.worker_boot_epoch,
            "request_digest":req.request_digest,
            "reservation_token":reservation_token,
            "decision_digest":decision_digest,
        }),
    )?;
    state
        .state_store
        .mark_dedicated_approval_delivery_contacting(
            &placement_thread_id,
            &req.approval_id,
            approval.worker_boot_epoch,
            &reservation_token,
            &decision_digest,
        )
        .map_err(internal)?;
    let registry = Arc::clone(&state.persistent_sessions);
    let delivery_placement_thread_id = placement_thread_id.clone();
    let delivery = tokio::task::spawn_blocking(move || {
        registry.execute_exclusive_control(&delivery_placement_thread_id, decision)
    })
    .await
    .map_err(internal)?;
    let delivery = match delivery {
        Ok(delivery) => delivery,
        Err(error) => {
            state
                .state_store
                .mark_dedicated_approval_delivery_unknown(
                    &placement_thread_id,
                    &req.approval_id,
                    approval.worker_boot_epoch,
                    &reservation_token,
                    &decision_digest,
                )
                .map_err(internal)?;
            let cleanup_state = state
                .persistent_sessions
                .take_exclusive_failure_cleanup_state_or_unproved(&placement_thread_id)
                .map_err(internal)?;
            let worker_instance_id = session
                .worker_instance_id
                .as_deref()
                .ok_or_else(|| internal("approval contact failure has no worker identity"))?;
            state
                .state_store
                .fence_abandoned_worker_process(
                    worker_instance_id,
                    &placement_thread_id,
                    approval.worker_boot_epoch,
                    cleanup_state,
                )
                .map_err(internal)?;
            let unknown_operation_id = ryeos_state::objects::canonical_value_digest(&json!({
                "schema":"ryeos.hosted_approval_delivery_fact.v1",
                "chain_root_id":session.chain_root_id,
                "placement_thread_id":placement_thread_id,
                "approval_id":req.approval_id,
                "reservation_token":reservation_token,
                "stage":"delivery_unknown",
            }))
            .map_err(internal)?;
            append_root_fact_once(
                &state,
                &session,
                "hosted_approval.delivery_unknown",
                &unknown_operation_id,
                json!({
                    "schema":1,
                    "origin":"daemon_observed_io",
                    "chain_root_id":session.chain_root_id,
                    "placement_thread_id":placement_thread_id,
                    "approval_id":req.approval_id,
                    "worker_boot_epoch":approval.worker_boot_epoch,
                    "request_digest":req.request_digest,
                    "reservation_token":reservation_token,
                    "decision_digest":decision_digest,
                }),
            )?;
            return Err(HandlerError::BadRequest(format!(
                "approval delivery outcome is unknown and will not be retried: {error}"
            )));
        }
    };
    let unresolved_testimony = |outcome: &str| {
        delivery.as_object().is_some_and(|object| {
            object.len() == 4
                && object.get("resolved").and_then(Value::as_bool) == Some(false)
                && object.get("outcome").and_then(Value::as_str) == Some(outcome)
                && object.get("request_id") == Some(&request_id)
                && object.get("request_digest").and_then(Value::as_str)
                    == Some(req.request_digest.as_str())
        })
    };
    let exact_expiry = unresolved_testimony("expired");
    let exact_absent = unresolved_testimony("absent");
    if exact_absent {
        // The worker forgets an expired approval once RyeOS acknowledges its
        // expiry, so a decision reserved before that expiry was projected can
        // arrive after it. Only this worker's own acknowledged expiry of this
        // exact request explains the absence; it settles like a typed expiry.
        if let Some(observed) =
            ryeos_app::dedicated_session_service::observed_expiry_explaining_absent_delivery(
                &state,
                &session,
                &req.approval_id,
                approval.worker_boot_epoch,
                &req.request_digest,
                &reservation_token,
                &decision_digest,
                &request_id,
            )
            .map_err(internal)?
        {
            let expired_operation_id = ryeos_state::objects::canonical_value_digest(&json!({
                "schema":"ryeos.hosted_approval_delivery_fact.v1",
                "chain_root_id":session.chain_root_id,
                "placement_thread_id":placement_thread_id,
                "approval_id":req.approval_id,
                "reservation_token":reservation_token,
                "stage":"delivery_expired",
            }))
            .map_err(internal)?;
            append_root_fact_once(
                &state,
                &session,
                "hosted_approval.delivery_expired",
                &expired_operation_id,
                json!({
                    "schema":1,
                    "origin":"daemon_observed_io",
                    "chain_root_id":session.chain_root_id,
                    "placement_thread_id":placement_thread_id,
                    "approval_id":req.approval_id,
                    "worker_boot_epoch":approval.worker_boot_epoch,
                    "request_digest":req.request_digest,
                    "reservation_token":reservation_token,
                    "decision_digest":decision_digest,
                    "worker_answer":"absent",
                    "expiry_observation":{
                        "batch_digest":observed.batch_digest,
                        "first_sequence":observed.first_sequence,
                        "through_sequence":observed.through_sequence,
                        "event_sequence":observed.event_sequence,
                        "reply_digest":observed.reply_digest,
                        "worker_option_label":observed.worker_option_label,
                        "worker_option_scope":observed.worker_option_scope,
                    },
                }),
            )?;
            return Err(HandlerError::BadRequest(
                "approval expired before the owner decision reached the worker".into(),
            ));
        }
    }
    if exact_expiry || exact_absent {
        if exact_expiry {
            let projected = ryeos_app::dedicated_session_service::wait_for_exact_approval_state(
                &state,
                &placement_thread_id,
                &req.approval_id,
                approval.worker_boot_epoch,
                &req.request_digest,
                &reservation_token,
                &decision_digest,
                "expired",
                lillux::time::Duration::from_secs(30),
            )
            .await
            .map_err(internal)?;
            if projected {
                return Err(HandlerError::BadRequest(
                    "approval expired before the owner decision reached the worker".into(),
                ));
            }
        }
        let cleanup_state = match state
            .persistent_sessions
            .retire_exclusive(&placement_thread_id)
            .map_err(internal)?
        {
            ExclusiveRetirementOutcome::Reaped => "reaped",
            ExclusiveRetirementOutcome::Unproved => "unproved",
            ExclusiveRetirementOutcome::Reserved | ExclusiveRetirementOutcome::Absent => {
                return Err(internal(
                    "expiry result without its authoritative observation lost worker ownership",
                ));
            }
        };
        state
            .state_store
            .mark_dedicated_approval_delivery_unknown(
                &placement_thread_id,
                &req.approval_id,
                approval.worker_boot_epoch,
                &reservation_token,
                &decision_digest,
            )
            .map_err(internal)?;
        let worker_instance_id = session
            .worker_instance_id
            .as_deref()
            .ok_or_else(|| internal("approval expiry contradiction has no worker identity"))?;
        state
            .state_store
            .fence_abandoned_worker_process(
                worker_instance_id,
                &placement_thread_id,
                approval.worker_boot_epoch,
                cleanup_state,
            )
            .map_err(internal)?;
        let unknown_operation_id = ryeos_state::objects::canonical_value_digest(&json!({
            "schema":"ryeos.hosted_approval_delivery_fact.v1",
            "chain_root_id":session.chain_root_id,
            "placement_thread_id":placement_thread_id,
            "approval_id":req.approval_id,
            "reservation_token":reservation_token,
            "stage":"delivery_unknown",
        }))
        .map_err(internal)?;
        append_root_fact_once(
            &state,
            &session,
            "hosted_approval.delivery_unknown",
            &unknown_operation_id,
            json!({
                "schema":1,
                "origin":"daemon_observed_io",
                "chain_root_id":session.chain_root_id,
                "placement_thread_id":placement_thread_id,
                "approval_id":req.approval_id,
                "worker_boot_epoch":approval.worker_boot_epoch,
                "request_digest":req.request_digest,
                "reservation_token":reservation_token,
                "decision_digest":decision_digest,
            }),
        )?;
        return Err(HandlerError::BadRequest(
            if exact_expiry {
                "worker reported approval expiry without durable expiry testimony; the worker was retired and delivery remains unknown"
            } else {
                "worker reported the approval absent without its own acknowledged expiry of this exact request; the worker was retired and delivery remains unknown"
            }
            .into(),
        ));
    }
    let settled_operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_approval_delivery_fact.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":placement_thread_id,
        "approval_id":req.approval_id,
        "reservation_token":reservation_token,
        "stage":"delivery_settled",
    }))
    .map_err(internal)?;
    append_root_fact_once(
        &state,
        &session,
        "hosted_approval.delivery_settled",
        &settled_operation_id,
        json!({
            "schema":1,
            "origin":"daemon_observed_io",
            "chain_root_id":session.chain_root_id,
            "placement_thread_id":placement_thread_id,
            "approval_id":req.approval_id,
            "worker_boot_epoch":approval.worker_boot_epoch,
            "request_digest":req.request_digest,
            "reservation_token":reservation_token,
            "decision_digest":decision_digest,
            "delivery_digest":ryeos_state::objects::canonical_value_digest(&delivery).map_err(internal)?,
        }),
    )?;
    if find_authoritative_approval_delivery_settlement(
        &state,
        &session,
        &approval,
        &reservation_token,
        &decision_digest,
    )?
    .is_none()
    {
        return Err(internal(
            "approval settlement fact disappeared after authoritative append",
        ));
    }
    if let Err(error) = state.state_store.settle_dedicated_approval_delivery(
        &placement_thread_id,
        &req.approval_id,
        approval.worker_boot_epoch,
        &reservation_token,
        &decision_digest,
    ) {
        // The authoritative root already proves a correlated response. Do not
        // downgrade that evidence to unknown merely because its rebuildable
        // projection failed to advance.
        return Err(internal(error));
    }
    Ok(json!({
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "decision": if req.accept { "accepted" } else { "denied" },
        "delivery_state": "settled",
        "delivery": delivery,
    }))
}

/// Arm a session's recorded late accept in its current worker, under the same
/// approval-delivery, root and credential guards a live decision takes. A
/// no-op when the session has no recorded late accept.
pub async fn arm_late_accepts_for_session(
    state: &AppState,
    placement_thread_id: &str,
    credential_profile_id: &str,
) -> anyhow::Result<bool> {
    if state
        .state_store
        .decided_paused_accept_ids(placement_thread_id)?
        .is_empty()
    {
        return Ok(false);
    }
    let _delivery_guard = approval_delivery_lock(placement_thread_id)
        .lock_owned()
        .await;
    let _root_operation = ryeos_app::hosted_operation::begin_hosted_root_operation_async(
        &state.state_store,
        placement_thread_id,
    )
    .await?;
    let _credential_guard = ryeos_app::hosted_operation::acquire_credential_profile_causal_contact(
        credential_profile_id,
        placement_thread_id,
    )
    .await?;
    ryeos_app::dedicated_session_service::arm_late_accepts(state, placement_thread_id).await
}

/// Record a person's late decision on a paused approval. It binds the same
/// request digest, option set and (for a rule whose content is delivered
/// separately) the review digest the pause recorded, so an accept names what
/// the approver saw. Nothing reaches any worker here: the request that paused
/// was already answered with the `expire` reply. A decline just records; an
/// accept is held, bounded by the pause lifetime and the session, for an
/// exact re-request in the restored session's first turn, where the restored
/// run's own launch record decides whether it may be taken.
fn record_paused_approval_decision(
    state: &AppState,
    ctx: &HandlerContext,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    approval: &ryeos_app::runtime_db::DedicatedSessionApprovalRecord,
    req: &ApprovalResolveRequest,
) -> Result<Value, HandlerError> {
    if approval.request_digest != req.request_digest {
        return Err(HandlerError::BadRequest(
            "approval request digest does not match the paused authority".into(),
        ));
    }
    if let Some(refusal) = approval_option_set_refusal(approval, &req.option_set_digest) {
        return Err(refusal);
    }
    let pause = state
        .state_store
        .dedicated_session_approval_pause(&approval.placement_thread_id, &approval.approval_id)
        .map_err(internal)?
        .ok_or_else(|| internal("paused approval has no recorded pause"))?;
    if req.accept
        && let Some(refusal) = ryeos_app::dedicated_session_service::check_paused_accept_offer(
            state,
            &session.admitted_capsule_hash,
            &approval.operation_class,
            &approval.requested_authority,
        )
        .map_err(internal)?
    {
        return Err(accept_refusal_error(refusal));
    }
    let review_digest = paused_review_digest(
        state,
        &session.admitted_capsule_hash,
        approval,
        &pause,
        req.accept,
        req.review_digest.as_deref(),
    )?;
    let decision = if req.accept { "accept" } else { "decline" };
    let chosen =
        ryeos_app::dedicated_session_service::approval_reply_choice(&approval.replies, decision)
            .map_err(internal)?;
    let control = json!({
        "kind":"paused_approval_decision",
        "approval_id":approval.approval_id,
        "request_digest":approval.request_digest,
        "match_digest":pause.match_digest,
        "decision":decision,
        "option_set_digest":approval.option_set_digest,
        "reply_digest":chosen.reply_digest,
        "worker_option_label":chosen.worker_option_label,
        "worker_option_scope":chosen.worker_option_scope,
        "review_digest":review_digest,
    });
    let decision_digest =
        ryeos_state::objects::canonical_value_digest(&control).map_err(internal)?;
    if let Err(error) = state
        .state_store
        .record_paused_dedicated_session_approval_decision(
            &approval.placement_thread_id,
            &approval.approval_id,
            &approval.request_digest,
            req.accept,
            &ctx.fingerprint,
            &control,
            &decision_digest,
        )
    {
        if format!("{error:#}").contains("approval_pause_expired") {
            return Err(HandlerError::Structured {
                code: "approval_pause_expired".to_owned(),
                status: 409,
                body: json!({
                    "code": "approval_pause_expired",
                    "error": "this paused approval's pause lifetime passed before the decision was recorded; nothing was granted",
                }),
            });
        }
        return Err(internal(error));
    }
    let operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_approval_paused_decision_fact.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":approval.placement_thread_id,
        "approval_id":approval.approval_id,
        "decision_digest":decision_digest,
    }))
    .map_err(internal)?;
    append_root_fact_once(
        state,
        session,
        "hosted_approval.paused_decision_recorded",
        &operation_id,
        json!({
            "schema":1,
            "origin":"owner_authorized",
            "chain_root_id":session.chain_root_id,
            "placement_thread_id":approval.placement_thread_id,
            "approval_id":approval.approval_id,
            "request_digest":approval.request_digest,
            "match_digest":pause.match_digest,
            "decision_digest":decision_digest,
            "decision_principal":ctx.fingerprint,
            "decision":decision,
            "option_set_digest":approval.option_set_digest,
            "reply_digest":chosen.reply_digest,
            "worker_option_label":chosen.worker_option_label,
            "worker_option_scope":chosen.worker_option_scope,
            "review_digest":review_digest,
        }),
    )?;
    Ok(json!({
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "decision": if req.accept { "accepted" } else { "denied" },
        "delivery_state": "paused_decision_recorded",
        "approval_state": if req.accept { "decided_paused_accept" } else { "decided_paused_decline" },
    }))
}

/// The review digest a late decision on a paused approval binds. A request
/// whose rule declares no separately delivered content takes none. An accept
/// of one whose rule does must name exactly the digest the pause recorded,
/// the newest content delivered when the approval paused; a decline binds
/// none.
fn paused_review_digest(
    state: &AppState,
    capsule_hash: &str,
    approval: &ryeos_app::runtime_db::DedicatedSessionApprovalRecord,
    pause: &ryeos_app::runtime_db::DedicatedSessionApprovalPause,
    accept: bool,
    named_review_digest: Option<&str>,
) -> Result<Option<String>, HandlerError> {
    let review = ryeos_app::dedicated_session_service::approval_review_content(
        state,
        &approval.placement_thread_id,
        capsule_hash,
        approval.worker_boot_epoch,
        &approval.requested_authority,
    )
    .map_err(internal)?;
    if review == ryeos_app::dedicated_session_service::ApprovalReviewContent::NotRequired {
        if named_review_digest.is_some() {
            return Err(HandlerError::Structured {
                code: "approval_review_digest_not_admitted".to_owned(),
                status: 400,
                body: json!({
                    "code": "approval_review_digest_not_admitted",
                    "error": "this request carries everything reviewable itself; a decision on it names no review digest",
                }),
            });
        }
        return Ok(None);
    }
    if !accept {
        return Ok(None);
    }
    match (pause.review_digest.as_deref(), named_review_digest) {
        (Some(recorded), Some(named)) if recorded == named => Ok(Some(recorded.to_owned())),
        (Some(recorded), _) => Err(accept_refusal_error(
            ryeos_app::dedicated_session_service::AcceptRefusal::ReviewContentMismatch {
                review_digest: recorded.to_owned(),
            },
        )),
        (None, _) => Err(accept_refusal_error(
            ryeos_app::dedicated_session_service::AcceptRefusal::ReviewContentNotDelivered,
        )),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminateRequest {
    chain_root_id: String,
    reason: String,
    #[serde(default)]
    completion: Option<ryeos_app::dedicated_session_service::HostedCommandCompletionFence>,
}

async fn terminate(
    req: TerminateRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    if !matches!(req.reason.as_str(), "completed" | "cancelled") {
        return Err(HandlerError::BadRequest(
            "terminal reason must be completed or cancelled".into(),
        ));
    }
    let session = owned_session(&state, &ctx, &req.chain_root_id)?;
    ryeos_app::dedicated_session_service::terminate_session(
        &state,
        &session.placement_thread_id,
        &req.reason,
        req.completion.as_ref(),
    )
    .await
    .map_err(command_refusal)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishRequest {
    chain_root_id: String,
    expected_previous_hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidateCandidateRequest {
    chain_root_id: String,
    candidate_snapshot_hash: String,
    candidate_validation_hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartCandidateEvaluationRequest {
    chain_root_id: String,
    candidate_snapshot_hash: String,
    candidate_validation_hash: String,
    evaluator_item_ref: String,
    #[serde(default)]
    evaluator_parameters: Value,
    #[serde(default)]
    evaluator_ref_bindings: BTreeMap<String, String>,
    /// A config item of the project whose bytes the daemon reads from the
    /// BASE snapshot (never the candidate), judges under the project's
    /// trust rules and seals into the evaluator's parameters as
    /// `base_config`. Absent means the evaluator receives no such parameter.
    #[serde(default)]
    evaluator_base_config_ref: Option<String>,
    /// Required when the evaluated generation was produced by a separate
    /// candidate-integration operation. Direct worker candidates omit it.
    #[serde(default)]
    integration: Option<CandidateIntegrationCoordinate>,
    launch_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateIntegrationCoordinate {
    chain_root_id: String,
    terminal_thread_id: String,
    capsule_hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartCandidateIntegrationRequest {
    chain_root_id: String,
    candidate_snapshot_hash: String,
    candidate_validation_hash: String,
    accepted_evaluation_hash: String,
    authoring_wrapper_item_ref: String,
    #[serde(default)]
    authoring_parameters: Value,
    #[serde(default)]
    authoring_ref_bindings: BTreeMap<String, String>,
    launch_id: String,
}

struct CandidateOperationLaunchRequest {
    chain_root_id: String,
    candidate_snapshot_hash: String,
    candidate_validation_hash: String,
    item_ref: String,
    parameters: Value,
    ref_bindings: BTreeMap<String, String>,
    launch_id: String,
    pre_reserved_thread_id: Option<String>,
    purpose: ryeos_app::thread_lifecycle::CandidateOperationPurpose,
    integration: Option<CandidateIntegrationCoordinate>,
    base_config_ref: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualifyCandidateRequest {
    chain_root_id: String,
    candidate_snapshot_hash: String,
    candidate_validation_hash: String,
    evaluator_chain_root_id: String,
    evaluator_terminal_thread_id: String,
    /// The evaluator is the person's choice, so it stays a request field and
    /// must equal the ref the daemon sealed for that thread. The capsule hash
    /// and the definition and parameters digests are not: the daemon holds
    /// them for the sealed evaluator thread and records what it derives.
    evaluator_item_ref: String,
    #[serde(default)]
    integration: Option<CandidateIntegrationCoordinate>,
    /// One pre-minted launch coordinate reserved by accepted source-candidate
    /// testimony for its sole integration attempt. Final integrated-candidate
    /// qualification omits it.
    #[serde(default)]
    integration_launch_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateEvaluationResult {
    schema_version: u32,
    candidate_snapshot_hash: String,
    base_snapshot_hash: String,
    accepted: bool,
    evidence: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateQualificationReservation {
    schema: String,
    previous_candidate_evaluation_hash: Option<String>,
    candidate_evaluation_hash: String,
    candidate_evaluation: Value,
    qualification_root_id: String,
    qualification_operation_id: String,
}

fn authorize_candidate_operation_refs(
    item_ref: &str,
    ref_bindings: &BTreeMap<String, String>,
    ctx: &HandlerContext,
    state: &AppState,
) -> Result<(), HandlerError> {
    let mut refs = Vec::with_capacity(ref_bindings.len() + 1);
    refs.push(item_ref);
    refs.extend(ref_bindings.values().map(String::as_str));
    for item_ref in refs {
        let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(item_ref)
            .map_err(|error| HandlerError::BadRequest(format!("invalid evaluator ref: {error}")))?;
        let capability = ryeos_runtime::authorizer::canonical_cap(
            &canonical.kind,
            &canonical.bare_id,
            "execute",
        );
        state
            .authorizer
            .authorize(
                &ctx.scopes,
                &ryeos_runtime::authorizer::AuthorizationPolicy::require(&capability),
            )
            .map_err(|_| {
                HandlerError::Forbidden(format!(
                    "candidate operation requires capability `{capability}`"
                ))
            })?;
    }
    Ok(())
}

const BOUNDED_CANDIDATE_NOT_COMPLETED: &str = "bounded_candidate_not_completed";

/// The structured refusal of a bounded candidate whose root records a command
/// past its completion fence that may have contacted the provider.
fn contact_after_bounded_terminal(command_sequence: u64, contact: &str) -> HandlerError {
    HandlerError::Structured {
        code: CONTACT_AFTER_BOUNDED_TERMINAL.to_owned(),
        status: 409,
        body: json!({
            "code": CONTACT_AFTER_BOUNDED_TERMINAL,
            "error": "a command past the bounded turn's completion fence may have contacted the provider; the candidate is kept for review and is never evaluated, integrated or qualified",
            "command_sequence": command_sequence,
            "contact": contact,
        }),
    }
}

/// Map a command's refusal: a new bounded route on a session that is not idle
/// is a structured refusal carrying its stable code and the session's state;
/// any other failure keeps its text.
fn command_refusal(error: anyhow::Error) -> HandlerError {
    if let Some(refusal) =
        error.downcast_ref::<ryeos_app::dedicated_session_service::WorkerCleanupUnproved>()
    {
        return HandlerError::Structured {
            code: ryeos_app::dedicated_session_service::WORKER_CLEANUP_UNPROVED.to_owned(),
            status: 409,
            body: json!({
                "code": ryeos_app::dedicated_session_service::WORKER_CLEANUP_UNPROVED,
                "error": refusal.to_string(),
                "session_state": refusal.session_state,
                "worker_instance_id": refusal.worker_instance_id,
                "missing_proof": refusal.missing_proof,
            }),
        };
    }
    match error.downcast_ref::<ryeos_app::dedicated_session_service::BoundedRouteSessionNotIdle>() {
        Some(refusal) => HandlerError::Structured {
            code: ryeos_app::dedicated_session_service::BOUNDED_ROUTE_SESSION_NOT_IDLE.to_owned(),
            status: 409,
            body: json!({
                "code": ryeos_app::dedicated_session_service::BOUNDED_ROUTE_SESSION_NOT_IDLE,
                "error": "a bounded worker route needs an approval-free idle session, and no provider contact was claimed",
                "session_state": refusal.session_state,
            }),
        },
        None => HandlerError::BadRequest(format!("{error:#}")),
    }
}
const CONTACT_AFTER_BOUNDED_TERMINAL: &str = "contact_after_bounded_terminal";

/// Refuse, with a stable code, a bounded worker's candidate whose turn did not
/// end `completed` with a completion fence: a turn that failed, ran out of
/// budget, or whose provider contact is unknown after a restart keeps its
/// candidate for review, but that candidate is never evaluated, integrated or
/// qualified. A completed turn whose root records a provider contact past its
/// completion fence is refused the same way, and the contact stays recorded.
/// Any other session is left to the caller's own refusal.
fn refuse_bounded_candidate_unqualifiable(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
) -> Result<(), HandlerError> {
    refuse_bounded_candidate_not_completed(session)?;
    if session.candidate_disposition
        != ryeos_app::runtime_db::DedicatedCandidateDisposition::RetainedForReview
    {
        return Ok(());
    }
    if let Some((command_sequence, contact)) =
        ryeos_app::dedicated_session_service::bounded_contact_after_completion_fence(state, session)
            .map_err(internal)?
    {
        return Err(contact_after_bounded_terminal(command_sequence, contact));
    }
    Ok(())
}

fn refuse_bounded_candidate_not_completed(
    session: &ryeos_app::state_store::DedicatedSessionRecord,
) -> Result<(), HandlerError> {
    if session.candidate_disposition
        != ryeos_app::runtime_db::DedicatedCandidateDisposition::RetainedForReview
        || (session.terminal_reason.as_deref() == Some("completed")
            && session.completion_fence.is_some())
    {
        return Ok(());
    }
    let outcome = session
        .bounded_outcome
        .as_ref()
        .and_then(|outcome| serde_json::to_value(outcome.kind).ok())
        .and_then(|kind| kind.as_str().map(str::to_owned))
        .unwrap_or_else(|| "none".to_owned());
    Err(HandlerError::Structured {
        code: BOUNDED_CANDIDATE_NOT_COMPLETED.to_owned(),
        status: 409,
        body: json!({
            "code": BOUNDED_CANDIDATE_NOT_COMPLETED,
            "error": "the bounded turn did not complete; its candidate is kept for review and is never evaluated, integrated or qualified",
            "terminal_reason": session.terminal_reason,
            "bounded_outcome": outcome,
        }),
    })
}

fn candidate_evaluation_source_ready(
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    candidate_snapshot_hash: &str,
    candidate_validation_hash: &str,
) -> bool {
    let owner_candidate = matches!(session.state.as_str(), "frozen" | "publish_ready")
        && session.publication_result.as_deref() == Some("retained");
    let bounded_candidate = matches!(session.state.as_str(), "terminal" | "publish_ready")
        && session.candidate_disposition
            == ryeos_app::runtime_db::DedicatedCandidateDisposition::RetainedForReview
        && session.publication_result.as_deref() == Some("retained_for_review")
        && session.terminal_reason.as_deref() == Some("completed")
        && session.completion_fence.is_some();
    (owner_candidate || bounded_candidate)
        && session.candidate_snapshot_hash.as_deref() == Some(candidate_snapshot_hash)
        && session.candidate_validation_hash.as_deref() == Some(candidate_validation_hash)
}

async fn start_candidate_evaluation(
    req: StartCandidateEvaluationRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    refuse_reserved_snapshot_parameters(&req.evaluator_parameters)?;
    start_candidate_operation(
        CandidateOperationLaunchRequest {
            chain_root_id: req.chain_root_id,
            candidate_snapshot_hash: req.candidate_snapshot_hash,
            candidate_validation_hash: req.candidate_validation_hash,
            item_ref: req.evaluator_item_ref,
            parameters: req.evaluator_parameters,
            ref_bindings: req.evaluator_ref_bindings,
            launch_id: req.launch_id,
            pre_reserved_thread_id: None,
            purpose: ryeos_app::thread_lifecycle::CandidateOperationPurpose::Evaluate,
            integration: req.integration,
            base_config_ref: req.evaluator_base_config_ref,
        },
        ctx,
        state,
    )
    .await
}

async fn start_candidate_integration(
    req: StartCandidateIntegrationRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    refuse_integration_caller_content(&req.authoring_parameters, &req.authoring_ref_bindings)?;
    let initial = owned_session(&state, &ctx, &req.chain_root_id)?;
    let placement_thread_id = initial.placement_thread_id.clone();
    let operation_lock = disposition_operation_lock(&placement_thread_id);
    let _operation_guard = operation_lock.lock_owned().await;
    let session = owned_session(&state, &ctx, &req.chain_root_id)?;
    if session.placement_thread_id != placement_thread_id {
        return Err(HandlerError::BadRequest(
            "hosted execution placement changed while candidate integration was reserved".into(),
        ));
    }
    let evaluation = session.candidate_evaluation.as_ref().ok_or_else(|| {
        HandlerError::BadRequest(
            "candidate integration requires accepted independent evaluator testimony".into(),
        )
    })?;
    if session.state != "publish_ready"
        || session.candidate_evaluation_hash.as_deref()
            != Some(req.accepted_evaluation_hash.as_str())
        || ryeos_state::objects::canonical_value_digest(evaluation).map_err(internal)?
            != req.accepted_evaluation_hash
        || evaluation
            .pointer("/candidate/candidate_snapshot_hash")
            .and_then(Value::as_str)
            != Some(req.candidate_snapshot_hash.as_str())
        || evaluation
            .pointer("/result/accepted")
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err(HandlerError::BadRequest(
            "candidate integration identity differs from its accepted evaluator testimony".into(),
        ));
    }
    verify_candidate_evaluation_testimony(
        &state,
        &session,
        &req.accepted_evaluation_hash,
        evaluation,
    )?;
    if evaluation
        .pointer("/qualification/reserved_integration_launch_id")
        .and_then(Value::as_str)
        != Some(req.launch_id.as_str())
    {
        return Err(HandlerError::BadRequest(
            "candidate integration launch differs from its one reserved coordinate".into(),
        ));
    }
    let reserved_thread_id = evaluation
        .pointer("/qualification/reserved_integration_thread_id")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            HandlerError::BadRequest(
                "candidate integration qualification has no pre-minted thread coordinate".into(),
            )
        })?
        .to_owned();
    start_candidate_operation(
        CandidateOperationLaunchRequest {
            chain_root_id: req.chain_root_id,
            candidate_snapshot_hash: req.candidate_snapshot_hash,
            candidate_validation_hash: req.candidate_validation_hash,
            item_ref: req.authoring_wrapper_item_ref,
            // The caller's parameters were refused above unless empty; the
            // wrapper is always launched with the empty object its schema holds.
            parameters: Value::Object(serde_json::Map::new()),
            ref_bindings: req.authoring_ref_bindings,
            launch_id: req.launch_id,
            pre_reserved_thread_id: Some(reserved_thread_id),
            purpose: ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate {
                accepted_evaluation_hash: req.accepted_evaluation_hash,
            },
            integration: None,
            base_config_ref: None,
        },
        ctx,
        state,
    )
    .await
}

/// The evaluator parameter the daemon alone sets beside `base_config`: the
/// paths the candidate changed against its base, as the daemon computed them
/// from the two verified snapshot trees. A caller cannot supply it.
const CHANGED_PATHS_PARAMETER: &str = "changed_paths";
/// A sealed list holds at most this many paths and this many bytes of path
/// text; past either, the list is sealed as null with its count and digest.
const CHANGED_PATHS_MAX_ENTRIES: usize = 10_000;
const CHANGED_PATHS_MAX_BYTES: usize = 1024 * 1024;

/// The paths whose entry differs between two project trees (added, changed or
/// deleted), sorted. The one place the changed set is computed: the hosted
/// candidate's closure evidence and the evaluator's sealed parameter both
/// call it.
fn changed_paths_between(
    base: &BTreeMap<String, String>,
    candidate: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut paths = BTreeSet::new();
    paths.extend(candidate.keys().cloned());
    paths.extend(base.keys().cloned());
    paths
        .into_iter()
        .filter(|path| candidate.get(path) != base.get(path))
        .collect()
}

fn changed_paths_digest(paths: &[String]) -> Result<String, HandlerError> {
    ryeos_state::objects::canonical_value_digest(&serde_json::to_value(paths).map_err(internal)?)
        .map_err(internal)
}

/// The sealed `changed_paths` value: the digest and exact count always, the
/// list itself only within the bounds, else null with the reason naming which
/// bound was passed.
fn changed_paths_testimony(paths: &[String]) -> Result<Value, HandlerError> {
    let digest = changed_paths_digest(paths)?;
    let bytes: usize = paths.iter().map(String::len).sum();
    let reason = if paths.len() > CHANGED_PATHS_MAX_ENTRIES {
        Some(format!(
            "more than {CHANGED_PATHS_MAX_ENTRIES} changed paths"
        ))
    } else if bytes > CHANGED_PATHS_MAX_BYTES {
        Some(format!(
            "more than {CHANGED_PATHS_MAX_BYTES} bytes of changed path text"
        ))
    } else {
        None
    };
    Ok(json!({
        "digest": digest,
        "count": paths.len(),
        "paths": if reason.is_some() { Value::Null } else { json!(paths) },
        "reason": reason,
    }))
}

/// The evaluator parameter the daemon alone sets: the base snapshot's config,
/// as the daemon read and judged it. A caller cannot supply it.
const BASE_CONFIG_PARAMETER: &str = "base_config";

/// What the daemon learned reading one config item from the base snapshot.
struct BaseConfigFacts {
    kind: String,
    /// Every contributor of the resolved item is a file of the base
    /// snapshot's own project space; an installed bundle's item under the same
    /// ref does not count.
    in_base_project: bool,
    /// The engine trusts the item and every contributor has project trust
    /// (the project's trusted key, or an authoring key's per-digest endorsement).
    trusted: bool,
    content_hash: String,
    composed_value: Value,
}

/// The sealed testimony for a base config. An unreadable, wrongly kinded or
/// untrusted config is sealed explicitly as untrusted with its reason, never
/// omitted, so the evaluator can only ever find "no checks declared".
fn base_config_testimony(config_ref: &str, read: Result<BaseConfigFacts, String>) -> Value {
    let untrusted = |reason: String| {
        json!({
            "ref": config_ref,
            "trusted": false,
            "digest": Value::Null,
            "value": Value::Null,
            "reason": reason,
        })
    };
    match read {
        Err(reason) => untrusted(reason),
        Ok(facts) if facts.kind != "config" => {
            untrusted("the ref does not name a config item".into())
        }
        Ok(facts) if !facts.in_base_project => untrusted(
            "the config is not the base snapshot's own project item (an installed bundle's item under the same ref does not count)"
                .into(),
        ),
        Ok(facts) if !facts.trusted => {
            untrusted("the config is not trusted under the project's signer rules".into())
        }
        Ok(facts) => json!({
            "ref": config_ref,
            "trusted": true,
            "digest": facts.content_hash,
            "value": facts.composed_value,
            "reason": Value::Null,
        }),
    }
}

/// A caller never names `base_config` or `changed_paths`; the daemon sets
/// them, or they are absent.
fn refuse_reserved_base_config(parameters: &Value) -> Result<(), HandlerError> {
    for reserved in [BASE_CONFIG_PARAMETER, CHANGED_PATHS_PARAMETER] {
        if parameters
            .as_object()
            .is_some_and(|object| object.contains_key(reserved))
        {
            return Err(HandlerError::BadRequest(format!(
                "evaluator parameters may not name `{reserved}`: the daemon alone seals it from the base snapshot"
            )));
        }
    }
    if !(parameters.is_null() || parameters.is_object()) {
        return Err(HandlerError::BadRequest(
            "evaluator parameters must be an object".into(),
        ));
    }
    Ok(())
}

/// The two snapshot hashes an evaluator judges: the daemon seals them from the
/// session's verified records (the evaluated generation and its recorded
/// base), so an evaluation's evidence names the trees that were evaluated, not
/// trees a caller named. A caller cannot supply either.
const CANDIDATE_SNAPSHOT_PARAMETER: &str = "candidate_snapshot_hash";
const BASE_SNAPSHOT_PARAMETER: &str = "base_snapshot_hash";

/// A caller of a candidate evaluation never names the snapshot hashes; the
/// daemon seals them. Refused before any state is read or anything launched.
fn refuse_reserved_snapshot_parameters(parameters: &Value) -> Result<(), HandlerError> {
    // Absent parameters are none; anything else that is not an object would
    // be dropped by sealing, so it is refused rather than silently lost.
    if !matches!(parameters, Value::Null | Value::Object(_)) {
        return Err(HandlerError::BadRequest(
            "evaluator parameters must be an object (or absent): the daemon seals its own values into that object".into(),
        ));
    }
    for reserved in [CANDIDATE_SNAPSHOT_PARAMETER, BASE_SNAPSHOT_PARAMETER] {
        if parameters
            .as_object()
            .is_some_and(|object| object.contains_key(reserved))
        {
            return Err(HandlerError::BadRequest(format!(
                "evaluator parameters may not name `{reserved}`: the daemon alone seals it from the session's verified records"
            )));
        }
    }
    Ok(())
}

/// Refusal code for a bounded candidate whose changes cannot be integrated.
const CANDIDATE_INTEGRATION_PATHS_REFUSED: &str = "candidate_integration_paths_refused";

/// What the caller does after an integration gate refuses. Every gate runs
/// after the qualification's one reserved integration launch was activated,
/// and the refusal settles that launch as `launch_admission_failed` with no
/// thread bound and nothing launched. A launch coordinate is used once, so
/// the only way on is a fresh qualification reserving a new one.
const CANDIDATE_INTEGRATION_REFUSED_NEXT: &str = "requalify the candidate with a fresh integration_launch_id: this refusal settled the reserved integration launch as launch_admission_failed, never bound, and a reserved launch is used once";

/// Why one changed path of a bounded candidate cannot be integrated, or `None`
/// when it can. A path in the node's live-execution control floor is refused,
/// and so is every path under the item directory: item bytes reach a published
/// head only through signed authoring, never as files a worker wrote. Where a
/// registered kind owns the directory, the refusal names that kind.
fn integration_path_refusal(
    path: &str,
    kinds: &ryeos_engine::kind_registry::KindRegistry,
) -> Option<Value> {
    if ryeos_state::project_sync::is_live_execution_denied_path(path) {
        return Some(json!({"path": path, "reason": "control_floor"}));
    }
    if path == ryeos_engine::AI_DIR {
        return Some(json!({"path": path, "reason": "item_root", "kind": Value::Null}));
    }
    let rest = path
        .strip_prefix(ryeos_engine::AI_DIR)
        .and_then(|rest| rest.strip_prefix('/'))?;
    let directory = rest.split('/').next().unwrap_or_default();
    let kind = kinds
        .kind_in_directory(directory)
        .map(|(kind, _)| kind.to_owned());
    Some(json!({"path": path, "reason": "item_root", "kind": kind}))
}

/// Judge a bounded candidate's changes before its integration launches. Both
/// trees are loaded through the verified snapshot closure, which admits only
/// regular files of the two normalized modes, so a tree that fails it is
/// refused. Every refused path is named at once; nothing is launched.
fn refuse_unadmissible_integration_paths(
    state: &AppState,
    base_snapshot_hash: &str,
    candidate_snapshot_hash: &str,
    kinds: &ryeos_engine::kind_registry::KindRegistry,
) -> Result<(), HandlerError> {
    let changed = {
        let cas_read = state.acquire_cas_read().map_err(internal)?;
        let cas = cas_read.cas();
        let load = |hash: &str| {
            ryeos_state::project_materialization::VerifiedProjectSnapshotClosure::load(cas, hash)
                .map_err(|error| HandlerError::Structured {
                    code: CANDIDATE_INTEGRATION_PATHS_REFUSED.to_owned(),
                    status: 409,
                    body: json!({
                        "code": CANDIDATE_INTEGRATION_PATHS_REFUSED,
                        "error": format!("snapshot {hash} is not a verified project tree: {error:#}"),
                        "paths": [],
                        "next": CANDIDATE_INTEGRATION_REFUSED_NEXT,
                    }),
                })
        };
        let base = load(base_snapshot_hash)?;
        let candidate = load(candidate_snapshot_hash)?;
        changed_paths_between(&base.tree().tree().files, &candidate.tree().tree().files)
    };
    let refused: Vec<Value> = changed
        .iter()
        .filter_map(|path| integration_path_refusal(path, kinds))
        .collect();
    if refused.is_empty() {
        return Ok(());
    }
    Err(HandlerError::Structured {
        code: CANDIDATE_INTEGRATION_PATHS_REFUSED.to_owned(),
        status: 409,
        body: json!({
            "code": CANDIDATE_INTEGRATION_PATHS_REFUSED,
            "error": "the candidate changes paths that integration never writes: the node's control floor, or the item directory, whose items reach a head only through signed authoring",
            "paths": refused,
            "next": CANDIDATE_INTEGRATION_REFUSED_NEXT,
        }),
    })
}

/// An integration takes no caller content: the wrapper's inputs are the
/// session's sealed records alone.
fn refuse_integration_caller_content(
    parameters: &Value,
    ref_bindings: &BTreeMap<String, String>,
) -> Result<(), HandlerError> {
    let empty_parameters = match parameters {
        Value::Null => true,
        Value::Object(object) => object.is_empty(),
        _ => false,
    };
    if !empty_parameters || !ref_bindings.is_empty() {
        return Err(HandlerError::BadRequest(
            "candidate integration takes no authoring_parameters or authoring_ref_bindings: the wrapper reads only the session's sealed records".into(),
        ));
    }
    Ok(())
}

/// Refusal code for an integration wrapper that holds more than the node's
/// candidate-integration ceiling.
const CANDIDATE_INTEGRATION_WRAPPER_EXCEEDS_CEILING: &str =
    "candidate_integration_wrapper_exceeds_ceiling";

/// Everything an integration wrapper holds that the node's ceiling does not
/// list, sorted. What it holds is its signed declared capabilities (the
/// composed `requires.capabilities.declared` list and the kind's effective
/// capability fact) and every manifest-backed runtime authority it requests,
/// as the capability strings a launch would mint for it. A state home whose
/// namespace cannot be resolved from the wrapper's empty parameters is held
/// under its family name and is always excess. A malformed `requires` block
/// is an error, as it is at launch.
fn integration_wrapper_excess(
    wrapper_ref: &str,
    requires: Option<&Value>,
    effective_caps: &[String],
    ceiling: &ryeos_node_runtime::node_policy::sections::candidate_integration::CandidateIntegrationPolicy,
) -> Result<Vec<String>, String> {
    let mut held: BTreeSet<String> = effective_caps.iter().cloned().collect();
    let mut unresolved = BTreeSet::new();
    if let Some(requires) = requires.filter(|value| !value.is_null()) {
        let requirements = ryeos_bundle::runtime_authority::parse_runtime_requires(requires)?;
        held.extend(requirements.declared.iter().cloned());
        let runtime_authority = &requirements.manifest.runtime_authority;
        if !runtime_authority.is_empty() {
            let bundle_id =
                ryeos_app::callback_token::effective_bundle_id_from_item_ref(wrapper_ref)
                    .unwrap_or_default();
            held.extend(runtime_authority.requested_caps(&bundle_id));
            match runtime_authority.requested_state_home_cap(&bundle_id, &Value::Null) {
                Ok(capability) => held.extend(capability),
                Err(_) => {
                    unresolved.insert("runtime_authority.state_home".to_owned());
                }
            }
        }
    }
    let mut excess: BTreeSet<String> = held
        .into_iter()
        .filter(|capability| !ceiling.permits(capability))
        .collect();
    excess.extend(unresolved);
    Ok(excess.into_iter().collect())
}

/// Refuse an integration wrapper whose composed item holds anything beyond
/// the node's `candidate_integration` ceiling, before anything is launched.
fn refuse_integration_wrapper_beyond_ceiling(
    state: &AppState,
    wrapper_ref: &str,
    composed: &ryeos_engine::resolution::KindComposedView,
) -> Result<(), HandlerError> {
    let ceiling = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::candidate_integration::CandidateIntegrationPolicy>()
        .map_err(internal)?;
    let refusal = |error: String, excess: Vec<String>| HandlerError::Structured {
        code: CANDIDATE_INTEGRATION_WRAPPER_EXCEEDS_CEILING.to_owned(),
        status: 403,
        body: json!({
            "code": CANDIDATE_INTEGRATION_WRAPPER_EXCEEDS_CEILING,
            "error": error,
            "wrapper_item_ref": wrapper_ref,
            "excess": excess,
            "next": CANDIDATE_INTEGRATION_REFUSED_NEXT,
        }),
    };
    let excess = integration_wrapper_excess(
        wrapper_ref,
        composed.composed.get("requires"),
        &composed
            .policy_fact_string_seq(ryeos_executor::execution::launch::POLICY_FACT_EFFECTIVE_CAPS),
        ceiling,
    )
    .map_err(|reason| {
        refusal(
            format!("the integration wrapper's requirements cannot be judged: {reason}"),
            Vec::new(),
        )
    })?;
    if excess.is_empty() {
        return Ok(());
    }
    Err(refusal(
        "the integration wrapper holds capabilities or runtime authority beyond the node's candidate_integration wrapper_ceiling".to_owned(),
        excess,
    ))
}

/// Refusal code for an integration whose captured generation is not exactly
/// the candidate it integrated.
const CANDIDATE_INTEGRATION_RESULT_DIFFERS: &str = "candidate_integration_result_differs";

/// An integration writes nothing into its workspace, so the generation it
/// captures is exactly the candidate it integrated. Integration testimony
/// whose result snapshot differs from its source candidate, or that names
/// either one not at all, is refused.
fn refuse_integration_result_differs(integration: &Value) -> Result<(), HandlerError> {
    let source = integration
        .get("source_candidate_snapshot_hash")
        .and_then(Value::as_str);
    let result = integration
        .get("result_candidate_snapshot_hash")
        .and_then(Value::as_str);
    if source.is_some() && source == result {
        return Ok(());
    }
    Err(HandlerError::Structured {
        code: CANDIDATE_INTEGRATION_RESULT_DIFFERS.to_owned(),
        status: 409,
        body: json!({
            "code": CANDIDATE_INTEGRATION_RESULT_DIFFERS,
            "error": "the integrated generation differs from the candidate it integrated: an integration writes nothing",
            "source_candidate_snapshot_hash": source,
            "result_candidate_snapshot_hash": result,
        }),
    })
}

/// Refusal code for an integrated candidate re-evaluated by another evaluator
/// or under another base config than the accepted evaluation it integrated.
const CANDIDATE_INTEGRATION_EVALUATOR_DIFFERS: &str = "candidate_integration_evaluator_differs";

/// The identity publication compares between the accepted evaluation an
/// integration named and the integrated re-evaluation: the evaluator item the
/// daemon sealed, and the digest of the `base_config` parameter it sealed
/// (null when the evaluation had none). Read from the evaluator's admitted
/// capsule, which must be the one the testimony names.
fn sealed_evaluator_identity(state: &AppState, evaluation: &Value) -> Result<Value, HandlerError> {
    let thread_id = evaluation
        .pointer("/evaluator/terminal_thread_id")
        .and_then(Value::as_str)
        .ok_or_else(|| internal("candidate evaluation names no evaluator thread"))?;
    let capsule_hash = evaluation
        .pointer("/evaluator/capsule_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| internal("candidate evaluation names no evaluator capsule"))?;
    let capsule = state
        .state_store
        .admitted_launch_capsule(thread_id)
        .map_err(internal)?
        .ok_or_else(|| internal("candidate evaluator capsule disappeared"))?;
    if capsule.content_hash().map_err(internal)? != capsule_hash {
        return Err(internal(
            "candidate evaluator capsule differs from its evaluation testimony",
        ));
    }
    let sealed =
        ryeos_app::thread_lifecycle::SealedRootExecutionRequest::decode_from_admitted_capsule(
            &capsule,
        )
        .map_err(internal)?;
    if evaluation
        .pointer("/evaluator/item_ref")
        .and_then(Value::as_str)
        != Some(sealed.item_ref())
    {
        return Err(internal(
            "candidate evaluation names another evaluator than its sealed capsule",
        ));
    }
    Ok(json!({
        "item_ref": sealed.item_ref(),
        "base_config_digest": sealed
            .admitted_parameter_digest(BASE_CONFIG_PARAMETER)
            .map_err(internal)?,
    }))
}

/// An integrated candidate is judged by the same evaluator, under the same
/// sealed base config, as the accepted evaluation its integration named.
/// Each side is a [`sealed_evaluator_identity`].
fn refuse_integrated_evaluator_differs(
    original: &Value,
    integrated: &Value,
) -> Result<(), HandlerError> {
    fn item_ref(identity: &Value) -> Option<&str> {
        identity.get("item_ref").and_then(Value::as_str)
    }
    let config = |identity: &Value| {
        identity
            .get("base_config_digest")
            .cloned()
            .unwrap_or(Value::Null)
    };
    if item_ref(original).is_some()
        && item_ref(original) == item_ref(integrated)
        && config(original) == config(integrated)
    {
        return Ok(());
    }
    Err(HandlerError::Structured {
        code: CANDIDATE_INTEGRATION_EVALUATOR_DIFFERS.to_owned(),
        status: 409,
        body: json!({
            "code": CANDIDATE_INTEGRATION_EVALUATOR_DIFFERS,
            "error": "the integrated candidate was evaluated by another evaluator or under another base config than the accepted evaluation its integration named",
            "accepted_evaluator": original,
            "integrated_evaluator": integrated,
        }),
    })
}

/// Before an integrated candidate publishes: its integration wrote nothing,
/// and its re-evaluation is the accepted evaluation's evaluator and base
/// config. A candidate published without integration is not judged here.
fn refuse_unpublishable_integration(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
) -> Result<(), HandlerError> {
    let Some(evaluation) = session.candidate_evaluation.as_ref() else {
        return Ok(());
    };
    let Some(integration) = evaluation
        .get("integration")
        .filter(|value| !value.is_null())
    else {
        return Ok(());
    };
    refuse_integration_result_differs(integration)?;
    let original = integration
        .get("source_evaluation")
        .filter(|value| !value.is_null())
        .ok_or_else(|| internal("integration testimony carries no source evaluation"))?;
    refuse_integrated_evaluator_differs(
        &sealed_evaluator_identity(state, original)?,
        &sealed_evaluator_identity(state, evaluation)?,
    )
}

fn seal_snapshot_hashes(parameters: Value, candidate: &str, base: &str) -> Value {
    let mut object = match parameters {
        Value::Object(object) => object,
        _ => serde_json::Map::new(),
    };
    object.insert(CANDIDATE_SNAPSHOT_PARAMETER.to_owned(), json!(candidate));
    object.insert(BASE_SNAPSHOT_PARAMETER.to_owned(), json!(base));
    Value::Object(object)
}

fn seal_base_config(parameters: Value, testimony: Value) -> Value {
    let mut object = match parameters {
        Value::Object(object) => object,
        _ => serde_json::Map::new(),
    };
    object.insert(BASE_CONFIG_PARAMETER.to_owned(), testimony);
    Value::Object(object)
}

fn seal_changed_paths(parameters: Value, testimony: Value) -> Value {
    let mut object = match parameters {
        Value::Object(object) => object,
        _ => serde_json::Map::new(),
    };
    object.insert(CHANGED_PATHS_PARAMETER.to_owned(), testimony);
    Value::Object(object)
}

async fn start_candidate_operation(
    req: CandidateOperationLaunchRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    ctx.require_verified()?;
    authorize_candidate_operation_refs(&req.item_ref, &req.ref_bindings, &ctx, &state)?;
    refuse_reserved_base_config(&req.parameters)?;
    if req.base_config_ref.is_some()
        && !matches!(
            &req.purpose,
            ryeos_app::thread_lifecycle::CandidateOperationPurpose::Evaluate
        )
    {
        return Err(HandlerError::BadRequest(
            "only a candidate evaluation reads a base config".into(),
        ));
    }
    let session = owned_session(&state, &ctx, &req.chain_root_id)?;
    let verified_source = match &req.purpose {
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Evaluate => {
            verified_candidate_source(
                &state,
                &session,
                &req.candidate_snapshot_hash,
                &req.candidate_validation_hash,
                req.integration.as_ref(),
            )?
        }
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate {
            accepted_evaluation_hash,
        } => {
            refuse_bounded_candidate_unqualifiable(&state, &session)?;
            if req.integration.is_some()
                || !candidate_evaluation_source_ready(
                    &session,
                    &req.candidate_snapshot_hash,
                    &req.candidate_validation_hash,
                )
                || session.candidate_evaluation_hash.as_deref()
                    != Some(accepted_evaluation_hash.as_str())
            {
                return Err(HandlerError::BadRequest(
                    "candidate integration requires the exact directly retained accepted candidate"
                        .into(),
                ));
            }
            let (base_snapshot_hash, closure_evidence) = frozen_candidate_closure_evidence(
                &state,
                &session,
                &req.candidate_snapshot_hash,
                &req.candidate_validation_hash,
            )?;
            VerifiedCandidateSource {
                base_snapshot_hash,
                closure_evidence,
                integration_evidence: None,
                integration_operation_hash: None,
            }
        }
    };
    let base_snapshot_hash = verified_source.base_snapshot_hash.clone();
    let evaluation_authority = ryeos_app::thread_lifecycle::CandidateEvaluationAuthority {
        schema_version: ryeos_app::thread_lifecycle::CandidateEvaluationAuthority::SCHEMA_VERSION,
        source_chain_root_id: session.chain_root_id.clone(),
        source_placement_thread_id: session.placement_thread_id.clone(),
        owner_principal: session.owner_principal.clone(),
        base_snapshot_hash: base_snapshot_hash.clone(),
        candidate_snapshot_hash: req.candidate_snapshot_hash.clone(),
        candidate_validation_hash: req.candidate_validation_hash.clone(),
        integration_operation_hash: verified_source.integration_operation_hash.clone(),
        integration_launch_id: matches!(
            &req.purpose,
            ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate { .. }
        )
        .then(|| req.launch_id.clone()),
        purpose: req.purpose.clone(),
    };
    let (source, _, _) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(
            &session.chain_root_id,
            &session.placement_thread_id,
        )
        .map_err(internal)?
        .ok_or_else(|| internal("dedicated candidate source disappeared"))?;
    let (stable_project_identity, original_project_path, source_base_snapshot_hash) = match &source
        .project_authority
    {
        ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            stable_project_identity,
            display_path: Some(display_path),
            base_snapshot_hash,
            ..
        } => (
            stable_project_identity.clone(),
            display_path.clone(),
            base_snapshot_hash.clone(),
        ),
        _ => {
            return Err(HandlerError::BadRequest(
                "candidate evaluator requires a pinned source with stable project identity".into(),
            ));
        }
    };
    if source.current_site_id != state.threads.site_id()
        || source_base_snapshot_hash != base_snapshot_hash
        || source.requested_by.as_deref() != Some(session.owner_principal.as_str())
    {
        return Err(HandlerError::BadRequest(
            "candidate evaluator source authority is not local and exact".into(),
        ));
    }

    let integration_head_destination = if matches!(
        &req.purpose,
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate { .. }
    ) {
        let head = owner_base_head_key(&state, &session.owner_principal, &base_snapshot_hash)?;
        require_sealed_identity_matches(&source.project_authority.signer_project(), &head)?;
        let principal_key = head.owner_component();
        let project_hash = head.name_hash().to_owned();
        let current = state
            .state_store
            .with_state_db(|db| db.read_project_head(&head))
            .map_err(internal)?;
        if current.as_deref() != Some(base_snapshot_hash.as_str()) {
            return Err(HandlerError::BadRequest(format!(
                "candidate integration base is stale: expected HEAD {}, current HEAD is {:?}",
                base_snapshot_hash, current
            )));
        }
        Some((principal_key, project_hash))
    } else {
        None
    };

    let reserved_thread_id = if let Some(reserved_thread_id) = &req.pre_reserved_thread_id {
        let planning = state
            .state_store
            .launch_planning_record_for_owner(&req.launch_id, &session.owner_principal)
            .map_err(internal)?
            .ok_or_else(|| {
                HandlerError::BadRequest(
                    "candidate integration lost its qualified launch reservation".into(),
                )
            })?;
        if planning.reserved_thread_id != *reserved_thread_id {
            return Err(HandlerError::BadRequest(
                "candidate integration launch reservation changed its pre-minted thread".into(),
            ));
        }
        match planning.state.as_str() {
            "qualified" => {
                state
                    .state_store
                    .activate_qualified_launch_planning(
                        &req.launch_id,
                        reserved_thread_id,
                        &session.owner_principal,
                    )
                    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
                reserved_thread_id.clone()
            }
            "planning" => reserved_thread_id.clone(),
            "bound" if planning.bound_thread_id.as_deref() == Some(reserved_thread_id.as_str()) => {
                let capsule = state
                    .state_store
                    .admitted_launch_capsule(reserved_thread_id)
                    .map_err(internal)?
                    .ok_or_else(|| {
                        internal("bound candidate integration has no admitted capsule")
                    })?;
                let sealed = ryeos_app::thread_lifecycle::SealedRootExecutionRequest::decode_from_admitted_capsule(&capsule)
                    .map_err(internal)?;
                if sealed.candidate_evaluation_authority() != Some(&evaluation_authority) {
                    return Err(internal(
                        "bound candidate integration capsule contradicts its qualified operation",
                    ));
                }
                return Ok(json!({
                    "launch_id":req.launch_id,
                    "thread_id":reserved_thread_id,
                    "chain_root_id":reserved_thread_id,
                    "candidate_operation":evaluation_authority,
                    "idempotent":true,
                }));
            }
            _ => {
                return Err(HandlerError::BadRequest(
                    "candidate integration launch reservation is no longer startable".into(),
                ));
            }
        }
    } else {
        let reserved_thread_id = ryeos_app::thread_lifecycle::new_thread_id();
        state
            .state_store
            .reserve_launch_planning_with_id(
                &req.launch_id,
                &reserved_thread_id,
                &session.owner_principal,
            )
            .map_err(|error| HandlerError::BadRequest(error.to_string()))?;
        reserved_thread_id
    };
    let mut launch_guard = CandidateEvaluationLaunchGuard {
        state: (*state).clone(),
        reserved_thread_id: reserved_thread_id.clone(),
        armed: true,
    };

    let base_checkout_id = format!("candidate-operation-base-{reserved_thread_id}");
    let candidate_checkout_id = format!("candidate-operation-view-{reserved_thread_id}");
    let base = crate::routes::response_modes::execute_mode::resolve_project_context_off_thread(
        crate::routes::response_modes::execute_mode::ResolveProjectContextRequest {
            state: (*state).clone(),
            source: ryeos_executor::execution::project_source::ProjectSource::Snapshot {
                hash: base_snapshot_hash.clone(),
            },
            project_path: original_project_path.clone(),
            principal_id: session.owner_principal.clone(),
            checkout_id: base_checkout_id,
            pinned_realization: Some(
                ryeos_executor::execution::project_source::PinnedContextRealization::ReadOnly,
            ),
            normalization:
                crate::routes::response_modes::execute_mode::ProjectRootNormalization::Preserve,
            launch_timings: None,
        },
    )
    .await
    .map_err(|error| HandlerError::BadRequest(error.to_string()))?;
    let candidate =
        crate::routes::response_modes::execute_mode::resolve_project_context_off_thread(
            crate::routes::response_modes::execute_mode::ResolveProjectContextRequest {
                state: (*state).clone(),
                source: ryeos_executor::execution::project_source::ProjectSource::Snapshot {
                    hash: req.candidate_snapshot_hash.clone(),
                },
                project_path: original_project_path.clone(),
                principal_id: session.owner_principal.clone(),
                checkout_id: candidate_checkout_id,
                pinned_realization: Some(match &req.purpose {
                    ryeos_app::thread_lifecycle::CandidateOperationPurpose::Evaluate => {
                        ryeos_executor::execution::project_source::PinnedContextRealization::ReadOnly
                    }
                    ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate { .. } => {
                        ryeos_executor::execution::project_source::PinnedContextRealization::Cow
                    }
                }),
                normalization: crate::routes::response_modes::execute_mode::ProjectRootNormalization::Preserve,
                launch_timings: None,
            },
        )
        .await
        .map_err(|error| HandlerError::BadRequest(error.to_string()))?;

    let mut effective_caps = ctx.scopes.clone();
    // Candidate operations never receive ambient live-filesystem publication
    // authority. Integration authoring is separately capsule-scoped to the
    // private COW workspace by runtime.author_item.
    effective_caps.retain(|capability| {
        capability != ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY
    });
    effective_caps.sort();
    effective_caps.dedup();
    let base_authority = ryeos_state::objects::ExecutionProjectAuthority::pinned(
        stable_project_identity.clone(),
        Some(original_project_path.clone()),
        base_snapshot_hash.clone(),
        ryeos_state::objects::PinnedProjectRealization::ReadOnly,
        ryeos_state::objects::EnvironmentAuthority::None,
        effective_caps.clone(),
    )
    .and_then(|authority| {
        authority.with_child_policy(ryeos_state::objects::ChildProjectAuthorityPolicy::Inherit)
    })
    // A candidate operation of the session's project carries the identity the
    // session sealed at admission; it is never re-derived.
    .and_then(|authority| authority.with_signer_project(source.project_authority.signer_project()))
    .map_err(internal)?;
    let base_lifeline = base
        .temp_dir
        .clone()
        .ok_or_else(|| internal("candidate evaluator base lost its materialization lease"))?;
    let base_materialization = base
        .pinned_materialization
        .clone()
        .ok_or_else(|| internal("candidate evaluator base has no materialization proof"))?;
    let base_provenance = ryeos_app::execution_provenance::ExecutionProvenance::root_pushed_head(
        original_project_path.clone(),
        base.request_engine.clone(),
        base_lifeline,
        base_materialization,
        base_authority,
    )
    .map_err(internal)?;
    let current_site_id = state.threads.site_id().to_string();
    let origin_site_id = source.origin_site_id.clone();
    let requested_by =
        ryeos_engine::contracts::EffectivePrincipal::Local(ryeos_engine::contracts::Principal {
            fingerprint: session.owner_principal.clone(),
            scopes: effective_caps.clone(),
        });
    let base_plan_context = ryeos_engine::contracts::PlanContext {
        logical_project: base_provenance.signer_project(),
        requested_by: requested_by.clone(),
        project_context: ryeos_engine::contracts::ProjectContext::LocalPath {
            path: base.effective_path.clone(),
        },
        subject_resolution_authority: base_provenance.subject_resolution_authority(),
        current_site_id: current_site_id.clone(),
        origin_site_id: origin_site_id.clone(),
        execution_hints: Default::default(),
        scheduled_fire: None,
        validate_only: false,
    };
    if matches!(
        &req.purpose,
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate { .. }
    ) {
        refuse_unadmissible_integration_paths(
            &state,
            &base_snapshot_hash,
            &req.candidate_snapshot_hash,
            &base.request_engine.kinds,
        )?;
        // The wrapper is judged against the node's ceiling before preflight
        // (which also validates its parameters), resolved from the base with
        // the base's own engine and plan context: the candidate changes no
        // path under the item directory, so the base resolves the same item.
        let wrapper_ref =
            ryeos_engine::canonical_ref::CanonicalRef::parse(&req.item_ref).map_err(|error| {
                HandlerError::BadRequest(format!("invalid integration wrapper ref: {error}"))
            })?;
        let (_, wrapper_resolution) = base
            .request_engine
            .effective_item_with_resolution(ryeos_engine::engine::EffectiveItemRequest {
                logical_project: base_plan_context.logical_project.clone(),
                item_ref: wrapper_ref,
                expected_kind: None,
                project_root: Some(base.effective_path.clone()),
                subject_resolution_authority: base_plan_context
                    .subject_resolution_authority
                    .clone(),
            })
            .map_err(|error| {
                HandlerError::BadRequest(format!(
                    "candidate integration wrapper does not resolve: {error}"
                ))
            })?;
        refuse_integration_wrapper_beyond_ceiling(
            &state,
            &req.item_ref,
            &wrapper_resolution.composed,
        )?;
    }
    // The checks come from the BASE generation only, resolved with the base's
    // own engine, plan context and signer project: a candidate that edits its
    // own copy of the config changes nothing the evaluator is given.
    let parameters = match &req.base_config_ref {
        None => req.parameters.clone(),
        Some(config_ref) => {
            let read = ryeos_engine::canonical_ref::CanonicalRef::parse(config_ref)
                .map_err(|error| error.to_string())
                .and_then(|item_ref| {
                    base.request_engine
                        .effective_item(ryeos_engine::engine::EffectiveItemRequest {
                            logical_project: base_plan_context.logical_project.clone(),
                            item_ref,
                            expected_kind: None,
                            project_root: Some(base.effective_path.clone()),
                            subject_resolution_authority: base_plan_context
                                .subject_resolution_authority
                                .clone(),
                        })
                        .map_err(|error| error.to_string())
                })
                .map(|item| {
                    use ryeos_engine::contracts::{ItemSourceRoot, ItemSpace};
                    use ryeos_engine::resolution::TrustClass;
                    let nodes: Vec<_> = std::iter::once(&item.provenance.root)
                        .chain(item.provenance.ancestors.iter())
                        .chain(item.provenance.referenced_items.iter())
                        .collect();
                    BaseConfigFacts {
                        in_base_project: nodes.iter().all(|node| {
                            node.source_space == ItemSpace::Project
                                && matches!(node.source_root, ItemSourceRoot::Project)
                        }),
                        trusted: item.trusted
                            && item.trust_class == TrustClass::TrustedProject
                            && nodes
                                .iter()
                                .all(|node| node.trust_class == TrustClass::TrustedProject),
                        kind: item.kind,
                        content_hash: item.source.content_hash,
                        composed_value: item.composed_value,
                    }
                });
            let changed_paths = {
                let cas_read = state.acquire_cas_read().map_err(internal)?;
                let cas = cas_read.cas();
                let candidate_closure =
                    ryeos_state::project_materialization::VerifiedProjectSnapshotClosure::load(
                        cas,
                        &req.candidate_snapshot_hash,
                    )
                    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
                let base_closure =
                    ryeos_state::project_materialization::VerifiedProjectSnapshotClosure::load(
                        cas,
                        &base_snapshot_hash,
                    )
                    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
                changed_paths_between(
                    &base_closure.tree().tree().files,
                    &candidate_closure.tree().tree().files,
                )
            };
            seal_changed_paths(
                seal_base_config(
                    req.parameters.clone(),
                    base_config_testimony(config_ref, read),
                ),
                changed_paths_testimony(&changed_paths)?,
            )
        }
    };
    // An evaluation always judges the verified generation against its recorded
    // base; both hashes are sealed here, never taken from the caller.
    let parameters = match &req.purpose {
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Evaluate => seal_snapshot_hashes(
            parameters,
            &req.candidate_snapshot_hash,
            &base_snapshot_hash,
        ),
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate { .. } => parameters,
    };
    let base_binding = ryeos_app::thread_lifecycle::AdmittedProjectBinding::from_provenance(
        &base.request_engine,
        &base_plan_context,
        &base_provenance,
    )
    .map_err(internal)?;
    let evaluation_scope = Arc::new(
        ryeos_app::thread_lifecycle::CandidateEvaluationExecutionScope::admit(
            evaluation_authority.clone(),
            base_plan_context,
            base_binding,
        )
        .map_err(internal)?,
    );
    let candidate_realization = match &req.purpose {
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Evaluate => {
            ryeos_state::objects::PinnedProjectRealization::ReadOnly
        }
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate { .. } => {
            let (principal_key, project_hash) = integration_head_destination
                .as_ref()
                .ok_or_else(|| internal("candidate integration lost its HEAD destination"))?;
            ryeos_state::objects::PinnedProjectRealization::Cow {
                terminal_publication:
                    ryeos_state::objects::PinnedTerminalPublication::RetainCurrentHead {
                        owner_component: principal_key.clone(),
                        project_hash: project_hash.clone(),
                        expected_hash: base_snapshot_hash.clone(),
                    },
            }
        }
    };
    let mut candidate_authority = ryeos_state::objects::ExecutionProjectAuthority::pinned(
        stable_project_identity,
        Some(original_project_path.clone()),
        match &req.purpose {
            ryeos_app::thread_lifecycle::CandidateOperationPurpose::Evaluate => {
                req.candidate_snapshot_hash.clone()
            }
            ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate { .. } => {
                base_snapshot_hash.clone()
            }
        },
        candidate_realization,
        ryeos_state::objects::EnvironmentAuthority::None,
        effective_caps.clone(),
    )
    .and_then(|authority| {
        authority.with_child_policy(ryeos_state::objects::ChildProjectAuthorityPolicy::Inherit)
    })
    // A candidate operation of the session's project carries the identity the
    // session sealed at admission; it is never re-derived.
    .and_then(|authority| authority.with_signer_project(source.project_authority.signer_project()))
    .map_err(internal)?;
    if matches!(
        &req.purpose,
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate { .. }
    ) {
        candidate_authority = candidate_authority
            .transition_operational_generation(
                ryeos_state::objects::OperationalProjectAuthorityTransition::AdvancePinnedCowContinuation {
                    result_snapshot_hash: &req.candidate_snapshot_hash,
                },
            )
            .map_err(internal)?;
    }
    let candidate_lifeline = candidate
        .temp_dir
        .clone()
        .ok_or_else(|| internal("candidate evaluator view lost its materialization lease"))?;
    let candidate_materialization = candidate
        .pinned_materialization
        .clone()
        .ok_or_else(|| internal("candidate evaluator view has no materialization proof"))?;
    let candidate_provenance =
        ryeos_app::execution_provenance::ExecutionProvenance::root_pushed_head(
            original_project_path,
            base.request_engine.clone(),
            candidate_lifeline,
            candidate_materialization,
            candidate_authority,
        )
        .and_then(|provenance| provenance.with_candidate_evaluation_scope(evaluation_scope))
        .map_err(internal)?;
    let parsed_item_ref = crate::routes::parsed_ref::ParsedItemRef::parse(&req.item_ref)
        .map_err(HandlerError::BadRequest)?;
    let preflight = crate::routes::launch::preflight_dispatch_launch_off_thread(
        crate::routes::launch::OwnedDispatchPreflight {
            state: (*state).clone(),
            item_ref: parsed_item_ref.clone(),
            project_path: candidate.effective_path.clone(),
            request_engine: base.request_engine.clone(),
            provenance: candidate_provenance.clone(),
            parameters: parameters.clone(),
            ref_bindings: req.ref_bindings.clone(),
            product_selections: Vec::new(),
            principal_id: session.owner_principal.clone(),
            principal_scopes: effective_caps.clone(),
            origin_site_id: origin_site_id.clone(),
            call: None,
            launch_mode: "detached".into(),
            validate_only: false,
            usage_subject: None,
            usage_subject_asserted_by: None,
            launch_timings: None,
            pinned_project_snapshot: None,
            remote_consumer: None,
        },
    )
    .await
    .map_err(|error| HandlerError::BadRequest(error.to_string()))?;
    let class_allowed = match &req.purpose {
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Evaluate => {
            preflight.class.produces_admitted_launch_capsule()
        }
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate { .. } => {
            preflight.class == ryeos_executor::dispatch::RootDispatchClass::TerminalSubprocess
        }
    };
    if !class_allowed {
        return Err(HandlerError::BadRequest(
            "candidate operation does not resolve to its required capsule-producing root class"
                .into(),
        ));
    }
    let root_admission = preflight
        .root_admission
        .ok_or_else(|| internal("candidate evaluator preflight returned no root admission"))?;
    // The exact admitted wrapper composition is judged again: it is what
    // launches, whatever the resolution before preflight saw.
    if matches!(
        &req.purpose,
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate { .. }
    ) {
        refuse_integration_wrapper_beyond_ceiling(
            &state,
            &req.item_ref,
            &root_admission.resolution_output().composed,
        )?;
    }
    let handler_context = ctx
        .narrowed_for_execution(effective_caps.clone(), &current_site_id, &origin_site_id)
        .map_err(internal)?;
    let lifecycle_authority = ryeos_state::objects::ExecutionLifecycleAuthority {
        ownership: ryeos_state::objects::ExecutionOwnershipAuthority::DaemonOwned,
        recovery: ryeos_state::objects::ExecutionRecoveryAuthority::RestartRecoverable,
    };
    let mut options = crate::routes::launch::DispatchLaunchOptions::admitted(
        root_admission,
        preflight.root_dispatch_evidence,
        &candidate.effective_path,
        req.ref_bindings.clone(),
        Vec::new(),
        lifecycle_authority,
        Some(handler_context),
    )
    .map_err(internal)?;
    options.launch_mode = "detached".into();
    let (mut task, ready) = crate::routes::launch::spawn_dispatch_launch_with_handoff(
        &state,
        parsed_item_ref,
        parameters,
        session.owner_principal.clone(),
        effective_caps,
        reserved_thread_id.clone(),
        candidate_provenance,
        options,
    );
    launch_guard.armed = false;
    let thread_id = tokio::select! {
        readiness = ready => match readiness {
            Ok(Ok(thread_id)) => thread_id,
            Ok(Err(failure)) => return Err(HandlerError::Structured {
                code: failure.code,
                status: failure.status,
                body: failure.body,
            }),
            Err(_) => match task.await {
                Ok(Err(error)) => return Err(HandlerError::BadRequest(error.to_string())),
                Ok(Ok(())) => return Err(internal("candidate evaluator completed without launch handoff")),
                Err(error) => return Err(internal(error)),
            },
        },
        result = &mut task => match result {
            Ok(Err(error)) => return Err(HandlerError::BadRequest(error.to_string())),
            Ok(Ok(())) => return Err(internal("candidate evaluator completed without launch handoff")),
            Err(error) => return Err(internal(error)),
        },
    };
    if thread_id != reserved_thread_id {
        return Err(internal(
            "candidate evaluator launch changed its reserved root identity",
        ));
    }
    Ok(json!({
        "launch_id":req.launch_id,
        "thread_id":thread_id,
        "chain_root_id":thread_id,
        "candidate_operation":evaluation_authority,
    }))
}

fn frozen_candidate_closure_evidence(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    candidate_snapshot_hash: &str,
    candidate_validation_hash: &str,
) -> Result<(String, Value), HandlerError> {
    if candidate_validation_identity(candidate_snapshot_hash)? != candidate_validation_hash {
        return Err(HandlerError::BadRequest(
            "candidate validation identity is not canonical for its snapshot".into(),
        ));
    }
    let (source, _, _) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(
            &session.chain_root_id,
            &session.placement_thread_id,
        )
        .map_err(internal)?
        .ok_or_else(|| internal("dedicated placement disappeared from its authoritative chain"))?;
    let ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
        base_snapshot_hash,
        ..
    } = source.project_authority
    else {
        return Err(internal("dedicated candidate authority is not pinned"));
    };
    let cas_read = state.acquire_cas_read().map_err(internal)?;
    let cas = cas_read.cas();
    let closure = ryeos_state::object_closure::collect_object_closure_with_cas_and_limits(
        cas,
        [candidate_snapshot_hash.to_owned()],
        ryeos_state::object_closure::ObjectClosureLimits::for_project_snapshot_transport(),
    )
    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    if !closure.is_complete() || !closure.large_object_hashes.is_empty() {
        return Err(HandlerError::BadRequest(
            "candidate snapshot closure is incomplete or unsupported".into(),
        ));
    }
    if !super::project_apply_snapshot::snapshot_history_contains(
        cas,
        candidate_snapshot_hash,
        &base_snapshot_hash,
    )
    .map_err(internal)?
    {
        return Err(HandlerError::BadRequest(
            "candidate does not descend from the admitted base generation".into(),
        ));
    }
    let candidate = ryeos_state::project_materialization::VerifiedProjectSnapshotClosure::load(
        cas,
        candidate_snapshot_hash,
    )
    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let base = ryeos_state::project_materialization::VerifiedProjectSnapshotClosure::load(
        cas,
        &base_snapshot_hash,
    )
    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let changed_paths =
        changed_paths_between(&base.tree().tree().files, &candidate.tree().tree().files);
    let changed_paths_digest = changed_paths_digest(&changed_paths)?;
    let evidence = json!({
        "schema":"ryeos.hosted_candidate_closure_and_base_validation.v2",
        "checks":{
            "canonical_snapshot_closure":true,
            "base_ancestry":true,
        },
        "candidate_snapshot_hash":candidate_snapshot_hash,
        "candidate_validation_hash":candidate_validation_hash,
        "base_snapshot_hash":base_snapshot_hash,
        "candidate_tree_hash":candidate.snapshot().project_tree_hash,
        "base_tree_hash":base.snapshot().project_tree_hash,
        "candidate_policy_hash":candidate.snapshot().effective_policy_hash,
        "changed_path_count":changed_paths.len(),
        "changed_paths_digest":changed_paths_digest,
        "object_count":closure.object_hashes.len(),
        "blob_count":closure.blob_hashes.len(),
    });
    Ok((base_snapshot_hash, evidence))
}

fn candidate_validation_identity(candidate_snapshot_hash: &str) -> Result<String, HandlerError> {
    ryeos_app::thread_lifecycle::candidate_validation_identity(candidate_snapshot_hash)
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))
}

struct VerifiedCandidateSource {
    base_snapshot_hash: String,
    closure_evidence: Value,
    integration_evidence: Option<Value>,
    integration_operation_hash: Option<String>,
}

/// Re-prove the immutable evaluator and the owner-authorized adoption fact
/// behind one mutable dedicated-session projection. Publication and recovery
/// call this every time; SQLite testimony alone is never publication
/// authority.
fn verify_candidate_evaluation_testimony(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    candidate_evaluation_hash: &str,
    evaluation: &Value,
) -> Result<(), HandlerError> {
    if ryeos_state::objects::canonical_value_digest(evaluation).map_err(internal)?
        != candidate_evaluation_hash
        || evaluation.get("schema").and_then(Value::as_str)
            != Some("ryeos.hosted_candidate_evaluation.v1")
        || evaluation
            .pointer("/result/accepted")
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err(internal(
            "retained candidate evaluation has invalid identity or is not accepted",
        ));
    }
    let candidate_snapshot_hash = evaluation
        .pointer("/candidate/candidate_snapshot_hash")
        .and_then(Value::as_str)
        .filter(|hash| lillux::valid_hash(hash))
        .ok_or_else(|| internal("candidate evaluation has no canonical candidate identity"))?;
    let base_snapshot_hash = evaluation
        .pointer("/candidate/base_snapshot_hash")
        .and_then(Value::as_str)
        .filter(|hash| lillux::valid_hash(hash))
        .ok_or_else(|| internal("candidate evaluation has no canonical base identity"))?;
    let qualification_root_id = evaluation
        .pointer("/qualification/root_thread_id")
        .and_then(Value::as_str)
        .ok_or_else(|| internal("candidate evaluation has no qualification root"))?;
    if qualification_root_id == session.chain_root_id {
        return Err(internal(
            "candidate qualification fact cannot reopen the terminal worker root",
        ));
    }
    let reserved_integration_launch_id = evaluation
        .pointer("/qualification/reserved_integration_launch_id")
        .and_then(Value::as_str);
    let reserved_integration_thread_id = evaluation
        .pointer("/qualification/reserved_integration_thread_id")
        .and_then(Value::as_str);
    if reserved_integration_launch_id.is_some() != reserved_integration_thread_id.is_some()
        || reserved_integration_launch_id
            .is_some_and(|launch_id| !ryeos_app::state_store::is_canonical_launch_id(launch_id))
        || (evaluation
            .get("integration")
            .is_some_and(|value| !value.is_null())
            && reserved_integration_launch_id.is_some())
    {
        return Err(internal(
            "candidate qualification carries an invalid integration reservation",
        ));
    }
    if let (Some(launch_id), Some(thread_id)) = (
        reserved_integration_launch_id,
        reserved_integration_thread_id,
    ) {
        let planning = state
            .state_store
            .launch_planning_record_for_owner(launch_id, &session.owner_principal)
            .map_err(internal)?
            .ok_or_else(|| {
                internal("qualified integration launch lost its durable planning reservation")
            })?;
        if planning.reserved_thread_id != thread_id
            || !matches!(
                planning.state.as_str(),
                "qualified" | "planning" | "bound" | "cancelled" | "failed" | "expired"
            )
        {
            return Err(internal(
                "qualified integration launch planning contradicts its pre-minted thread",
            ));
        }
    }

    let evaluator_chain_root_id = evaluation
        .pointer("/evaluator/chain_root_id")
        .and_then(Value::as_str)
        .ok_or_else(|| internal("candidate evaluation has no evaluator chain root"))?;
    let evaluator_terminal_thread_id = evaluation
        .pointer("/evaluator/terminal_thread_id")
        .and_then(Value::as_str)
        .ok_or_else(|| internal("candidate evaluation has no evaluator terminal"))?;
    let evaluator_capsule_hash = evaluation
        .pointer("/evaluator/capsule_hash")
        .and_then(Value::as_str)
        .filter(|hash| lillux::valid_hash(hash))
        .ok_or_else(|| internal("candidate evaluation has no canonical evaluator capsule"))?;
    if evaluator_chain_root_id == session.chain_root_id
        || qualification_root_id == evaluator_chain_root_id
    {
        return Err(internal(
            "candidate evaluation does not name independent operation roots",
        ));
    }

    let (source, _, _) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(
            &session.chain_root_id,
            &session.placement_thread_id,
        )
        .map_err(internal)?
        .ok_or_else(|| internal("candidate source root disappeared"))?;
    let source_project_identity = match &source.project_authority {
        ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            stable_project_identity,
            base_snapshot_hash: source_base,
            ..
        } if source_base == base_snapshot_hash => stable_project_identity,
        _ => {
            return Err(internal(
                "candidate evaluation base differs from source project authority",
            ));
        }
    };

    let (evaluator, evaluator_last_event, evaluator_chain_head_hash) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(
            evaluator_chain_root_id,
            evaluator_terminal_thread_id,
        )
        .map_err(internal)?
        .ok_or_else(|| internal("candidate evaluator terminal disappeared"))?;
    let evaluator_last_event = evaluator_last_event
        .ok_or_else(|| internal("candidate evaluator has no terminal event"))?;
    let evaluator_last_event_hash = evaluator_last_event
        .event_hash
        .as_deref()
        .ok_or_else(|| internal("candidate evaluator terminal event has no CAS hash"))?;
    if evaluator.thread_id != evaluator_terminal_thread_id
        || evaluator.chain_root_id != evaluator_chain_root_id
        || !candidate_execution_succeeded(&evaluator)
        || evaluator.requested_by.as_deref() != Some(session.owner_principal.as_str())
        || evaluator.current_site_id != source.current_site_id
        || evaluator.origin_site_id != source.origin_site_id
        || evaluator.admitted_launch_capsule_hash.as_deref() != Some(evaluator_capsule_hash)
        || evaluator_last_event.event_type != ryeos_state::event_types::THREAD_COMPLETED
        || evaluator_last_event.chain_root_id != evaluator_chain_root_id
        || evaluator_last_event.thread_id != evaluator_terminal_thread_id
        || evaluator.last_event_hash.as_deref() != Some(evaluator_last_event_hash)
        || u64::try_from(evaluator_last_event.chain_seq).ok() != Some(evaluator.last_chain_seq)
        || u64::try_from(evaluator_last_event.thread_seq).ok() != Some(evaluator.last_thread_seq)
    {
        return Err(internal(
            "retained evaluator coordinate no longer proves exact successful completion",
        ));
    }
    if evaluation
        .pointer("/evaluator/terminal_event_hash")
        .and_then(Value::as_str)
        != Some(evaluator_last_event_hash)
        || evaluation
            .pointer("/evaluator/authoritative_chain_head_hash")
            .and_then(Value::as_str)
            != Some(evaluator_chain_head_hash.as_str())
    {
        return Err(internal(
            "candidate evaluator terminal chain differs from retained testimony",
        ));
    }
    let evaluator_capsule = state
        .state_store
        .admitted_launch_capsule(evaluator_terminal_thread_id)
        .map_err(internal)?
        .ok_or_else(|| internal("candidate evaluator capsule disappeared"))?;
    if evaluator_capsule.content_hash().map_err(internal)? != evaluator_capsule_hash
        || evaluator_capsule.project_authority != evaluator.project_authority
    {
        return Err(internal(
            "candidate evaluator capsule contradicts its terminal authority",
        ));
    }
    require_evaluator_outside_session_lineage(state, &evaluator_capsule, &session.chain_root_id)?;
    let sealed =
        ryeos_app::thread_lifecycle::SealedRootExecutionRequest::decode_from_admitted_capsule(
            &evaluator_capsule,
        )
        .map_err(internal)?;
    let operation = sealed
        .candidate_evaluation_authority()
        .ok_or_else(|| internal("retained evaluator capsule has no candidate authority"))?;
    let integration_operation_hash = evaluation
        .get("integration_operation_hash")
        .and_then(Value::as_str);
    if operation.source_chain_root_id != session.chain_root_id
        || operation.source_placement_thread_id != session.placement_thread_id
        || operation.owner_principal != session.owner_principal
        || operation.base_snapshot_hash != base_snapshot_hash
        || operation.candidate_snapshot_hash != candidate_snapshot_hash
        || operation.candidate_validation_hash
            != evaluation
                .pointer("/candidate/candidate_validation_hash")
                .and_then(Value::as_str)
                .ok_or_else(|| internal("candidate evaluation has no validation identity"))?
        || operation.integration_operation_hash.as_deref() != integration_operation_hash
        || operation.integration_launch_id.is_some()
        || !matches!(
            &operation.purpose,
            ryeos_app::thread_lifecycle::CandidateOperationPurpose::Evaluate
        )
    {
        return Err(internal(
            "retained evaluator capsule is sealed to another candidate operation",
        ));
    }
    if sealed.item_ref()
        != evaluation
            .pointer("/evaluator/item_ref")
            .and_then(Value::as_str)
            .ok_or_else(|| internal("candidate evaluation has no evaluator item"))?
        || sealed.effective_definition_digest().as_str()
            != evaluation
                .pointer("/evaluator/effective_definition_digest")
                .and_then(Value::as_str)
                .ok_or_else(|| internal("candidate evaluation has no evaluator definition"))?
        || sealed.admitted_parameters_digest().map_err(internal)?
            != evaluation
                .pointer("/evaluator/parameters_digest")
                .and_then(Value::as_str)
                .ok_or_else(|| internal("candidate evaluation has no parameters digest"))?
    {
        return Err(internal(
            "retained evaluator invocation differs from its testimony",
        ));
    }
    let ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
        stable_project_identity,
        base_snapshot_hash: evaluator_base,
        snapshot_hash: evaluator_snapshot,
        realization,
        environment,
        capability_ceiling,
        ..
    } = &evaluator.project_authority
    else {
        return Err(internal("retained evaluator authority is not pinned"));
    };
    let realization_kind = match realization {
        ryeos_state::objects::PinnedProjectRealization::ReadOnly => "read_only",
        ryeos_state::objects::PinnedProjectRealization::Cow {
            terminal_publication: ryeos_state::objects::PinnedTerminalPublication::Discard,
        } => "cow_discard",
        _ => {
            return Err(internal(
                "retained evaluator has publishing workspace authority",
            ));
        }
    };
    let binding_matches = match (realization, sealed.project_binding_subject_authority()) {
        (
            ryeos_state::objects::PinnedProjectRealization::ReadOnly,
            ryeos_engine::contracts::SubjectResolutionAuthority::PinnedGeneration { snapshot_hash },
        ) => snapshot_hash.as_str() == candidate_snapshot_hash,
        (
            ryeos_state::objects::PinnedProjectRealization::Cow {
                terminal_publication: ryeos_state::objects::PinnedTerminalPublication::Discard,
            },
            ryeos_engine::contracts::SubjectResolutionAuthority::CowWorkspace {
                base_snapshot_hash,
                current_operational_generation,
            },
        ) => {
            base_snapshot_hash.as_str() == candidate_snapshot_hash
                && current_operational_generation.as_str() == candidate_snapshot_hash
        }
        _ => false,
    };
    if stable_project_identity != source_project_identity
        || evaluator.project_authority.signer_project() != source.project_authority.signer_project()
        || evaluator_base != candidate_snapshot_hash
        || evaluator_snapshot != candidate_snapshot_hash
        || !binding_matches
        || environment != &ryeos_state::objects::EnvironmentAuthority::None
        || capability_ceiling.iter().any(|capability| {
            capability == ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY
        })
        || evaluation
            .pointer("/evaluator/candidate_realization")
            .and_then(Value::as_str)
            != Some(realization_kind)
    {
        return Err(internal(
            "retained evaluator no longer proves an exact non-publishing candidate view",
        ));
    }
    let immutable_program = immutable_base_program_evidence(&sealed, base_snapshot_hash)?;
    if evaluation.pointer("/evaluator/immutable_definition_authority") != Some(&immutable_program) {
        return Err(internal(
            "retained evaluator immutable program testimony has diverged",
        ));
    }
    let evaluator_project_authority_digest = ryeos_state::objects::canonical_value_digest(
        &serde_json::to_value(&evaluator.project_authority).map_err(internal)?,
    )
    .map_err(internal)?;
    let evaluator_terminal_snapshot_digest = ryeos_state::objects::canonical_value_digest(
        &serde_json::to_value(&evaluator).map_err(internal)?,
    )
    .map_err(internal)?;
    if evaluation
        .pointer("/evaluator/project_authority_digest")
        .and_then(Value::as_str)
        != Some(evaluator_project_authority_digest.as_str())
        || evaluation
            .pointer("/evaluator/terminal_snapshot_digest")
            .and_then(Value::as_str)
            != Some(evaluator_terminal_snapshot_digest.as_str())
    {
        return Err(internal(
            "retained evaluator authority or terminal snapshot digest has diverged",
        ));
    }
    let evaluator_result_value = evaluator
        .result
        .as_ref()
        .ok_or_else(|| internal("retained successful evaluator has no result"))?;
    let evaluator_result = extract_candidate_evaluation_result(
        &sealed,
        &evaluator_capsule,
        &evaluator,
        candidate_snapshot_hash,
        base_snapshot_hash,
    )?;
    validate_retained_candidate_evaluator_result(
        evaluator_result_value,
        &evaluator_result,
        evaluation,
    )?;

    // The append-only adoption fact is the durable commit boundary. Do not
    // require this recorded-service root to have reached its later handler
    // terminal event: a daemon crash after fact+projection commit must remain
    // recoverable and idempotent.
    let qualification = state
        .state_store
        .get_thread(qualification_root_id)
        .map_err(internal)?
        .ok_or_else(|| internal("candidate qualification root disappeared"))?;
    let qualification_placement = state
        .state_store
        .recorded_thread_placement(qualification_root_id)
        .map_err(internal)?;
    if qualification.thread_id != qualification_root_id
        || !qualification_placement_admitted(
            qualification_root_id,
            &qualification.chain_root_id,
            &session.chain_root_id,
            &qualification_placement,
        )
        || qualification.item_ref != "service:worker-executions/qualify-candidate"
        || qualification.requested_by.as_deref() != Some(session.owner_principal.as_str())
        || qualification.current_site_id != source.current_site_id
        || qualification.origin_site_id != source.origin_site_id
    {
        return Err(internal(
            "candidate qualification root has contradictory owner authority",
        ));
    }
    let operation_id =
        candidate_qualification_operation_id(qualification_root_id, candidate_evaluation_hash)?;
    let mut expected_fact =
        candidate_qualification_fact_payload(session, candidate_evaluation_hash, evaluation);
    expected_fact
        .as_object_mut()
        .expect("candidate qualification fact is an object")
        .insert("operation_id".into(), Value::String(operation_id.clone()));
    let fact = ryeos_app::authoritative_root_fact::lookup(
        state,
        qualification_root_id,
        "hosted_candidate.qualified",
        &operation_id,
    )
    .map_err(internal)?;
    if fact.count != 1 || fact.payload.as_ref() != Some(&expected_fact) {
        return Err(internal(
            "candidate qualification projection has no exact append-only adoption fact",
        ));
    }
    Ok(())
}

fn candidate_publication_authority(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
) -> Result<CandidatePublicationAuthority, HandlerError> {
    let source_candidate_snapshot_hash = session
        .candidate_snapshot_hash
        .as_ref()
        .ok_or_else(|| HandlerError::BadRequest("session candidate is not ready".into()))?
        .clone();
    let source_candidate_validation_hash = session
        .candidate_validation_hash
        .as_ref()
        .ok_or_else(|| {
            HandlerError::BadRequest("session candidate has no validation identity".into())
        })?
        .clone();
    let candidate_evaluation_hash = session
        .candidate_evaluation_hash
        .as_ref()
        .ok_or_else(|| {
            HandlerError::BadRequest(
                "candidate publication requires accepted immutable evaluator testimony".into(),
            )
        })?
        .clone();
    let evaluation = session
        .candidate_evaluation
        .as_ref()
        .ok_or_else(|| internal("candidate evaluation identity has no retained testimony"))?;
    verify_candidate_evaluation_testimony(state, session, &candidate_evaluation_hash, evaluation)?;
    let candidate_snapshot_hash = evaluation
        .pointer("/candidate/candidate_snapshot_hash")
        .and_then(Value::as_str)
        .filter(|hash| lillux::valid_hash(hash))
        .ok_or_else(|| internal("candidate evaluation has no canonical candidate identity"))?
        .to_owned();
    let base_snapshot_hash = evaluation
        .pointer("/candidate/base_snapshot_hash")
        .and_then(Value::as_str)
        .filter(|hash| lillux::valid_hash(hash))
        .ok_or_else(|| internal("candidate evaluation has no canonical base identity"))?
        .to_owned();

    let (source, _, _) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(
            &session.chain_root_id,
            &session.placement_thread_id,
        )
        .map_err(internal)?
        .ok_or_else(|| internal("candidate source root disappeared"))?;
    let (source_base, source_realization) = match &source.project_authority {
        ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            base_snapshot_hash,
            realization,
            ..
        } => (base_snapshot_hash, realization),
        _ => return Err(internal("candidate source authority is not pinned")),
    };
    if source_base != &base_snapshot_hash {
        return Err(internal(
            "candidate evaluation base differs from source project authority",
        ));
    }

    let (candidate_validation_hash, principal_key, project_hash) = if let Some(integration) =
        evaluation
            .get("integration")
            .filter(|value| !value.is_null())
    {
        let integration_operation_hash = evaluation
            .get("integration_operation_hash")
            .and_then(Value::as_str)
            .filter(|hash| lillux::valid_hash(hash))
            .ok_or_else(|| internal("integrated evaluation has no operation identity"))?;
        if ryeos_state::objects::canonical_value_digest(integration).map_err(internal)?
            != integration_operation_hash
        {
            return Err(internal(
                "integrated evaluation operation identity is contradictory",
            ));
        }
        let coordinate: CandidateIntegrationCoordinate = serde_json::from_value(
            integration
                .pointer("/operation/coordinate")
                .cloned()
                .ok_or_else(|| internal("integrated evaluation has no operation coordinate"))?,
        )
        .map_err(internal)?;
        let candidate_validation_hash = integration
            .get("result_candidate_validation_hash")
            .and_then(Value::as_str)
            .filter(|hash| lillux::valid_hash(hash))
            .ok_or_else(|| internal("integrated evaluation has no validation identity"))?
            .to_owned();
        if integration
            .get("result_candidate_snapshot_hash")
            .and_then(Value::as_str)
            != Some(candidate_snapshot_hash.as_str())
        {
            return Err(internal(
                "integrated evaluation candidate identity is contradictory",
            ));
        }
        let observed = verify_candidate_integration_terminal(
            state,
            session,
            &coordinate,
            &candidate_snapshot_hash,
            &candidate_validation_hash,
            &base_snapshot_hash,
        )?;
        if &observed != integration {
            return Err(internal(
                "retained integration testimony differs from authoritative terminal facts",
            ));
        }
        let principal_key = integration
            .pointer("/publication_destination/principal_key")
            .and_then(Value::as_str)
            .ok_or_else(|| internal("integration has no principal HEAD destination"))?
            .to_owned();
        let project_hash = integration
            .pointer("/publication_destination/project_hash")
            .and_then(Value::as_str)
            .ok_or_else(|| internal("integration has no project HEAD destination"))?
            .to_owned();
        (candidate_validation_hash, principal_key, project_hash)
    } else {
        if evaluation
            .get("integration_operation_hash")
            .is_some_and(|value| !value.is_null())
            || candidate_snapshot_hash != source_candidate_snapshot_hash
            || session.candidate_disposition
                == ryeos_app::runtime_db::DedicatedCandidateDisposition::RetainedForReview
        {
            return Err(HandlerError::BadRequest(
                    "bounded retained candidates require isolated integration and re-evaluation before publication"
                        .into(),
                ));
        }
        let ryeos_state::objects::PinnedProjectRealization::Cow {
            terminal_publication:
                ryeos_state::objects::PinnedTerminalPublication::RetainCurrentHead {
                    owner_component: principal_key,
                    project_hash,
                    expected_hash,
                },
        } = source_realization
        else {
            return Err(internal(
                "direct candidate publication has no admitted HEAD destination",
            ));
        };
        if expected_hash != &base_snapshot_hash {
            return Err(internal(
                "direct candidate publication HEAD fence differs from its base",
            ));
        }
        (
            source_candidate_validation_hash,
            principal_key.clone(),
            project_hash.clone(),
        )
    };

    Ok(CandidatePublicationAuthority {
        source_candidate_snapshot_hash,
        candidate_snapshot_hash,
        candidate_validation_hash,
        base_snapshot_hash,
        principal_key,
        project_hash,
        candidate_evaluation_hash,
    })
}

fn accepted_source_evaluation(
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    evaluation_hash: &str,
    candidate_snapshot_hash: &str,
    base_snapshot_hash: &str,
) -> Result<Value, HandlerError> {
    let current = session.candidate_evaluation.as_ref().ok_or_else(|| {
        HandlerError::BadRequest("source candidate has no evaluator testimony".into())
    })?;
    let testimony = if session.candidate_evaluation_hash.as_deref() == Some(evaluation_hash) {
        current
    } else if current
        .pointer("/integration/source_evaluation_hash")
        .and_then(Value::as_str)
        == Some(evaluation_hash)
    {
        current
            .pointer("/integration/source_evaluation")
            .ok_or_else(|| internal("integrated evaluation lost its source testimony"))?
    } else {
        return Err(HandlerError::BadRequest(
            "candidate integration references unretained evaluator testimony".into(),
        ));
    };
    if ryeos_state::objects::canonical_value_digest(testimony).map_err(internal)? != evaluation_hash
        || testimony
            .pointer("/candidate/candidate_snapshot_hash")
            .and_then(Value::as_str)
            != Some(candidate_snapshot_hash)
        || testimony
            .pointer("/candidate/base_snapshot_hash")
            .and_then(Value::as_str)
            != Some(base_snapshot_hash)
        || testimony
            .pointer("/result/accepted")
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err(HandlerError::BadRequest(
            "candidate integration source evaluation is not exact accepted testimony".into(),
        ));
    }
    Ok(testimony.clone())
}

fn verify_candidate_integration_terminal(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    coordinate: &CandidateIntegrationCoordinate,
    candidate_snapshot_hash: &str,
    candidate_validation_hash: &str,
    base_snapshot_hash: &str,
) -> Result<Value, HandlerError> {
    if coordinate.chain_root_id == session.chain_root_id
        || !lillux::valid_hash(&coordinate.capsule_hash)
    {
        return Err(HandlerError::BadRequest(
            "candidate integration requires an exact independent terminal-root coordinate".into(),
        ));
    }
    if candidate_validation_identity(candidate_snapshot_hash)? != candidate_validation_hash {
        return Err(HandlerError::BadRequest(
            "integrated candidate validation identity is not canonical".into(),
        ));
    }
    let source_candidate = session
        .candidate_snapshot_hash
        .as_deref()
        .ok_or_else(|| internal("retained source candidate has no snapshot identity"))?;
    let source_validation = session
        .candidate_validation_hash
        .as_deref()
        .ok_or_else(|| internal("retained source candidate has no validation identity"))?;
    let cas_read = state.acquire_cas_read().map_err(internal)?;
    if !super::project_apply_snapshot::snapshot_history_contains(
        cas_read.cas(),
        candidate_snapshot_hash,
        source_candidate,
    )
    .map_err(internal)?
    {
        return Err(HandlerError::BadRequest(
            "integrated candidate does not descend from its exact frozen source candidate".into(),
        ));
    }
    drop(cas_read);
    let (source, _, _) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(
            &session.chain_root_id,
            &session.placement_thread_id,
        )
        .map_err(internal)?
        .ok_or_else(|| internal("candidate source disappeared"))?;
    let (source_project_identity, source_display_path, source_origin_site) =
        match &source.project_authority {
            ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                stable_project_identity,
                display_path: Some(display_path),
                base_snapshot_hash: source_base,
                ..
            } if source_base == base_snapshot_hash => (
                stable_project_identity,
                display_path,
                source.origin_site_id.as_str(),
            ),
            _ => {
                return Err(HandlerError::BadRequest(
                    "integration source has no exact pinned project authority".into(),
                ));
            }
        };

    let (integration, terminal_event, chain_head_hash) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(
            &coordinate.chain_root_id,
            &coordinate.terminal_thread_id,
        )
        .map_err(internal)?
        .ok_or(HandlerError::NotFound)?;
    let terminal_event = terminal_event
        .ok_or_else(|| HandlerError::BadRequest("integration has no terminal event".into()))?;
    let terminal_event_hash = terminal_event
        .event_hash
        .as_deref()
        .ok_or_else(|| internal("integration terminal event has no CAS hash"))?;
    if integration.thread_id != coordinate.terminal_thread_id
        || integration.chain_root_id != coordinate.chain_root_id
        || !candidate_execution_succeeded(&integration)
        || integration.requested_by.as_deref() != Some(session.owner_principal.as_str())
        || integration.current_site_id != source.current_site_id
        || integration.origin_site_id != source_origin_site
        || integration.result_project_snapshot_hash.as_deref() != Some(candidate_snapshot_hash)
        || terminal_event.event_type != ryeos_state::event_types::THREAD_COMPLETED
        || terminal_event.chain_root_id != coordinate.chain_root_id
        || terminal_event.thread_id != coordinate.terminal_thread_id
        || integration.last_event_hash.as_deref() != Some(terminal_event_hash)
        || u64::try_from(terminal_event.chain_seq).ok() != Some(integration.last_chain_seq)
        || u64::try_from(terminal_event.thread_seq).ok() != Some(integration.last_thread_seq)
    {
        return Err(HandlerError::BadRequest(
            "candidate integration terminal does not prove exact successful completion".into(),
        ));
    }
    if integration.admitted_launch_capsule_hash.as_deref() != Some(coordinate.capsule_hash.as_str())
    {
        return Err(HandlerError::BadRequest(
            "candidate integration capsule differs from its requested coordinate".into(),
        ));
    }
    let capsule = state
        .state_store
        .admitted_launch_capsule(&coordinate.terminal_thread_id)
        .map_err(internal)?
        .ok_or_else(|| internal("candidate integration capsule disappeared"))?;
    if capsule.content_hash().map_err(internal)? != coordinate.capsule_hash
        || capsule.project_authority != integration.project_authority
    {
        return Err(internal(
            "candidate integration capsule contradicts its terminal project authority",
        ));
    }
    let sealed =
        ryeos_app::thread_lifecycle::SealedRootExecutionRequest::decode_from_admitted_capsule(
            &capsule,
        )
        .map_err(internal)?;
    let operation = sealed.candidate_evaluation_authority().ok_or_else(|| {
        HandlerError::BadRequest(
            "integration was not launched through candidate-integration authority".into(),
        )
    })?;
    let accepted_evaluation_hash = match &operation.purpose {
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate {
            accepted_evaluation_hash,
        } => accepted_evaluation_hash,
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Evaluate => {
            return Err(HandlerError::BadRequest(
                "candidate integration coordinate names an evaluator operation".into(),
            ));
        }
    };
    let source_evaluation = accepted_source_evaluation(
        session,
        accepted_evaluation_hash,
        source_candidate,
        base_snapshot_hash,
    )?;
    verify_candidate_evaluation_testimony(
        state,
        session,
        accepted_evaluation_hash,
        &source_evaluation,
    )?;
    let reserved_integration_launch_id = source_evaluation
        .pointer("/qualification/reserved_integration_launch_id")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            HandlerError::BadRequest(
                "candidate integration source has no reserved launch identity".into(),
            )
        })?;
    let reserved_integration_thread_id = source_evaluation
        .pointer("/qualification/reserved_integration_thread_id")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            HandlerError::BadRequest(
                "candidate integration source has no pre-minted thread identity".into(),
            )
        })?;
    if operation.integration_operation_hash.is_some()
        || operation.integration_launch_id.as_deref() != Some(reserved_integration_launch_id)
        || coordinate.chain_root_id != reserved_integration_thread_id
        || operation.source_chain_root_id != session.chain_root_id
        || operation.source_placement_thread_id != session.placement_thread_id
        || operation.owner_principal != session.owner_principal
        || operation.base_snapshot_hash != base_snapshot_hash
        || operation.candidate_snapshot_hash != source_candidate
        || operation.candidate_validation_hash != source_validation
    {
        return Err(HandlerError::BadRequest(
            "candidate integration capsule is sealed to another source candidate".into(),
        ));
    }
    let (
        integration_project_identity,
        integration_display_path,
        integration_base,
        integration_snapshot,
        integration_realization,
        integration_environment,
        integration_capabilities,
    ) = match &integration.project_authority {
        ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            stable_project_identity,
            display_path: Some(display_path),
            base_snapshot_hash,
            snapshot_hash,
            realization,
            environment,
            capability_ceiling,
            ..
        } => (
            stable_project_identity,
            display_path,
            base_snapshot_hash,
            snapshot_hash,
            realization,
            environment,
            capability_ceiling,
        ),
        _ => {
            return Err(HandlerError::BadRequest(
                "candidate integration did not execute in a pinned retained workspace".into(),
            ));
        }
    };
    let expected_head = owner_base_head_key(state, &session.owner_principal, base_snapshot_hash)?;
    require_sealed_identity_matches(&source.project_authority.signer_project(), &expected_head)?;
    require_sealed_identity_matches(
        &integration.project_authority.signer_project(),
        &expected_head,
    )?;
    let expected_principal_key = expected_head.owner_component();
    let expected_project_hash = expected_head.name_hash().to_owned();
    let exact_realization = matches!(
        integration_realization,
        ryeos_state::objects::PinnedProjectRealization::Cow {
            terminal_publication:
                ryeos_state::objects::PinnedTerminalPublication::RetainCurrentHead {
                    owner_component: principal_key,
                    project_hash,
                    expected_hash,
                },
        } if *principal_key == expected_principal_key
            && project_hash == &expected_project_hash
            && expected_hash == base_snapshot_hash
    );
    let binding_matches = matches!(
        sealed.project_binding_subject_authority(),
        ryeos_engine::contracts::SubjectResolutionAuthority::CowWorkspace {
            base_snapshot_hash: binding_base,
            current_operational_generation,
        } if binding_base == base_snapshot_hash
            && current_operational_generation == source_candidate
    );
    if integration_project_identity != source_project_identity
        || integration.project_authority.signer_project()
            != source.project_authority.signer_project()
        || integration_display_path != source_display_path
        || integration_base != base_snapshot_hash
        || integration_snapshot != source_candidate
        || !exact_realization
        || !binding_matches
        || integration_environment != &ryeos_state::objects::EnvironmentAuthority::None
        || integration_capabilities.iter().any(|capability| {
            capability == ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY
        })
    {
        return Err(HandlerError::BadRequest(
            "candidate integration authority is not the exact isolated retained workspace".into(),
        ));
    }
    let completion_operation_id =
        ryeos_app::thread_lifecycle::CandidateIntegrationProcessCompletionFact::operation_id(
            operation,
            &coordinate.chain_root_id,
            &coordinate.capsule_hash,
        )
        .map_err(internal)?;
    let completion_fact = ryeos_app::authoritative_root_fact::lookup(
        state,
        &coordinate.chain_root_id,
        ryeos_app::thread_lifecycle::CANDIDATE_INTEGRATION_PROCESS_COMPLETED_EVENT,
        &completion_operation_id,
    )
    .map_err(internal)?;
    if completion_fact.count != 1 {
        return Err(internal(
            "candidate integration has no unique durable process-completion fact",
        ));
    }
    let completion_fact: ryeos_app::thread_lifecycle::CandidateIntegrationProcessCompletionFact =
        serde_json::from_value(
            completion_fact.payload.ok_or_else(|| {
                internal("candidate integration completion payload is unavailable")
            })?,
        )
        .map_err(internal)?;
    completion_fact
        .validate_for(
            operation,
            &coordinate.chain_root_id,
            &coordinate.capsule_hash,
        )
        .map_err(internal)?;
    let canonical_completion = completion_fact
        .canonical_completion(candidate_snapshot_hash)
        .map_err(internal)?;
    if integration.result.as_ref() != canonical_completion.result.as_ref() {
        return Err(internal(
            "candidate integration terminal result is not the daemon-canonical frozen-generation testimony",
        ));
    }
    let immutable_program = immutable_base_program_evidence(&sealed, base_snapshot_hash)?;
    let result_digest = integration
        .result
        .as_ref()
        .map(ryeos_state::objects::canonical_value_digest)
        .transpose()
        .map_err(internal)?;
    let terminal_snapshot_digest = ryeos_state::objects::canonical_value_digest(
        &serde_json::to_value(&integration).map_err(internal)?,
    )
    .map_err(internal)?;
    let project_authority_digest = ryeos_state::objects::canonical_value_digest(
        &serde_json::to_value(&integration.project_authority).map_err(internal)?,
    )
    .map_err(internal)?;
    Ok(json!({
        "schema":"ryeos.hosted_candidate_integration.v1",
        "source_candidate_snapshot_hash":source_candidate,
        "source_candidate_validation_hash":source_validation,
        "source_evaluation_hash":accepted_evaluation_hash,
        "source_evaluation":source_evaluation,
        "operation":{
            "coordinate":{
                "chain_root_id":coordinate.chain_root_id,
                "terminal_thread_id":coordinate.terminal_thread_id,
                "capsule_hash":coordinate.capsule_hash,
            },
            "chain_root_id":coordinate.chain_root_id,
            "terminal_thread_id":coordinate.terminal_thread_id,
            "capsule_hash":coordinate.capsule_hash,
            "item_ref":sealed.item_ref(),
            "effective_definition_digest":sealed.effective_definition_digest(),
            "parameters_digest":sealed.admitted_parameters_digest().map_err(internal)?,
            "immutable_definition_authority":immutable_program,
            "project_authority_digest":project_authority_digest,
            "terminal_snapshot_digest":terminal_snapshot_digest,
            "terminal_event_hash":terminal_event_hash,
            "authoritative_chain_head_hash":chain_head_hash,
            "result_digest":result_digest,
        },
        "publication_destination":{
            "principal_key":expected_principal_key,
            "project_hash":expected_project_hash,
            "expected_hash":base_snapshot_hash,
        },
        "result_candidate_snapshot_hash":candidate_snapshot_hash,
        "result_candidate_validation_hash":candidate_validation_hash,
    }))
}

fn verified_candidate_source(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    candidate_snapshot_hash: &str,
    candidate_validation_hash: &str,
    integration: Option<&CandidateIntegrationCoordinate>,
) -> Result<VerifiedCandidateSource, HandlerError> {
    let (base_snapshot_hash, closure_evidence) = frozen_candidate_closure_evidence(
        state,
        session,
        candidate_snapshot_hash,
        candidate_validation_hash,
    )?;
    let direct = session.candidate_snapshot_hash.as_deref() == Some(candidate_snapshot_hash)
        && session.candidate_validation_hash.as_deref() == Some(candidate_validation_hash);
    if integration.is_none() && direct {
        refuse_bounded_candidate_unqualifiable(state, session)?;
        if !candidate_evaluation_source_ready(
            session,
            candidate_snapshot_hash,
            candidate_validation_hash,
        ) {
            return Err(HandlerError::BadRequest(
                "direct retained candidate is not available for independent evaluation".into(),
            ));
        }
        return Ok(VerifiedCandidateSource {
            base_snapshot_hash,
            closure_evidence,
            integration_evidence: None,
            integration_operation_hash: None,
        });
    }
    let integration = integration.ok_or_else(|| {
        HandlerError::BadRequest(
            "integrated candidate requires its exact integration terminal coordinate".into(),
        )
    })?;
    let source_candidate = session
        .candidate_snapshot_hash
        .as_deref()
        .ok_or_else(|| internal("retained source candidate has no snapshot identity"))?;
    let source_validation = session
        .candidate_validation_hash
        .as_deref()
        .ok_or_else(|| internal("retained source candidate has no validation identity"))?;
    refuse_bounded_candidate_unqualifiable(state, session)?;
    if !candidate_evaluation_source_ready(session, source_candidate, source_validation) {
        return Err(HandlerError::BadRequest(
            "integration source is no longer an exact retained candidate".into(),
        ));
    }
    let integration_evidence = verify_candidate_integration_terminal(
        state,
        session,
        integration,
        candidate_snapshot_hash,
        candidate_validation_hash,
        &base_snapshot_hash,
    )?;
    let integration_operation_hash =
        ryeos_state::objects::canonical_value_digest(&integration_evidence).map_err(internal)?;
    Ok(VerifiedCandidateSource {
        base_snapshot_hash,
        closure_evidence,
        integration_evidence: Some(integration_evidence),
        integration_operation_hash: Some(integration_operation_hash),
    })
}

/// An evaluator the person names by a bundle's ref must be that bundle's item.
/// A project may carry its own evaluator under its own ref, but a project file
/// that took a bundle item's ref (so `tool:ryeos/core/evaluate/unchecked` would
/// run the project's file instead) is refused, whatever its trust.
fn refuse_project_item_standing_for_a_bundle_item(
    authority_kind: &str,
    shadows_bundle_item: bool,
) -> Result<(), HandlerError> {
    if authority_kind == "base_project_generation" && shadows_bundle_item {
        return Err(HandlerError::BadRequest(
            "candidate operation program is a project item standing in for an installed bundle item under the same ref"
                .into(),
        ));
    }
    Ok(())
}

fn immutable_base_program_evidence(
    sealed: &ryeos_app::thread_lifecycle::SealedRootExecutionRequest,
    base_snapshot_hash: &str,
) -> Result<Value, HandlerError> {
    use ryeos_engine::contracts::{ItemSourceRoot, ItemSpace};
    use ryeos_engine::resolution::TrustClass;

    let resolution = sealed.admitted_effective_resolution().map_err(internal)?;
    if !matches!(
        sealed.resolution_subject_authority(),
        ryeos_engine::contracts::SubjectResolutionAuthority::PinnedGeneration {
            snapshot_hash,
        } if snapshot_hash == base_snapshot_hash
    ) {
        return Err(HandlerError::BadRequest(
            "candidate operation program was not resolved in the exact immutable base context"
                .into(),
        ));
    }
    // A bundle-owned root remains bundle authority even though resolution ran
    // with the exact base overlay available. A project-owned root is admitted
    // from that base. The distinction follows the resolved root, not merely
    // the surrounding project context.
    let authority_kind = match (&resolution.root.source_space, &resolution.root.source_root) {
        (ItemSpace::Bundle, ItemSourceRoot::Bundle { .. }) => "installed_bundle",
        (ItemSpace::Project, ItemSourceRoot::Project) => "base_project_generation",
        _ => {
            return Err(HandlerError::BadRequest(
                "candidate operation root is outside immutable bundle/base authority".into(),
            ));
        }
    };
    refuse_project_item_standing_for_a_bundle_item(
        authority_kind,
        sealed.admitted_subject_shadows_bundle_item(),
    )?;
    let trusted_effective = match authority_kind {
        "installed_bundle" => resolution.effective_trust_class == TrustClass::TrustedBundle,
        "base_project_generation" => matches!(
            resolution.effective_trust_class,
            TrustClass::TrustedBundle | TrustClass::TrustedProject
        ),
        _ => unreachable!("evaluator authority kind is selected above"),
    };
    if !trusted_effective {
        return Err(HandlerError::BadRequest(
            "candidate operation definition is not trusted by its immutable authority".into(),
        ));
    }
    let contributors = std::iter::once(&resolution.root)
        .chain(resolution.ancestors.iter())
        .chain(resolution.referenced_items.iter())
        .collect::<Vec<_>>();
    let mut bundles = BTreeSet::new();
    let mut signers = BTreeSet::new();
    for contributor in &contributors {
        match (
            &contributor.source_space,
            &contributor.source_root,
            contributor.trust_class,
        ) {
            (ItemSpace::Bundle, ItemSourceRoot::Bundle { name }, TrustClass::TrustedBundle) => {
                bundles.insert(name.clone());
            }
            (ItemSpace::Project, ItemSourceRoot::Project, TrustClass::TrustedProject)
                if authority_kind == "base_project_generation" => {}
            _ => {
                return Err(HandlerError::BadRequest(
                    "candidate operation closure contains content outside its immutable trusted authority"
                        .into(),
                ));
            }
        }
        let signer = contributor.signer_fingerprint.as_deref().ok_or_else(|| {
            HandlerError::BadRequest(
                "trusted candidate-operation contributor has no signer identity".into(),
            )
        })?;
        if !lillux::valid_hash(signer) {
            return Err(HandlerError::BadRequest(
                "trusted candidate-operation contributor has a non-canonical signer identity"
                    .into(),
            ));
        }
        signers.insert(signer.to_owned());
    }
    if authority_kind == "installed_bundle"
        && resolution
            .references_edges
            .iter()
            .any(|edge| edge.to_source_space != ItemSpace::Bundle)
    {
        return Err(HandlerError::BadRequest(
            "candidate operation resolution edge escapes immutable bundle content".into(),
        ));
    }
    if resolution.references_edges.iter().any(|edge| {
        !matches!(
            edge.trust_class,
            TrustClass::TrustedBundle | TrustClass::TrustedProject
        ) || (authority_kind == "installed_bundle" && edge.trust_class != TrustClass::TrustedBundle)
            || !matches!(edge.to_source_space, ItemSpace::Bundle | ItemSpace::Project)
    }) {
        return Err(HandlerError::BadRequest(
            "candidate operation references content outside its immutable trusted authority".into(),
        ));
    }
    Ok(json!({
        "authority_kind":authority_kind,
        "resolution_subject_authority":sealed.resolution_subject_authority(),
        "resolution_digest":ryeos_state::objects::canonical_value_digest(
            &serde_json::to_value(resolution).map_err(internal)?,
        )
            .map_err(internal)?,
        "contributor_count":contributors.len(),
        "bundles":bundles,
        "signer_fingerprints":signers,
    }))
}

/// Select the result contract from the admitted root, never from output shape.
/// Both fresh qualification and retained-integrity verification use this join.
/// The callers continue to digest the complete Thread.result, including the
/// Graph wrapper; only its authored return is interpreted as evaluator output.
fn extract_candidate_evaluation_result(
    sealed: &ryeos_app::thread_lifecycle::SealedRootExecutionRequest,
    capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
    evaluator: &ryeos_state::objects::ThreadSnapshot,
    candidate_snapshot_hash: &str,
    base_snapshot_hash: &str,
) -> Result<CandidateEvaluationResult, HandlerError> {
    let subject = sealed.admitted_program_subject().map_err(internal)?;
    let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(&subject.canonical_ref)
        .map_err(internal)?;
    if canonical.kind != subject.kind
        || subject.canonical_ref != sealed.item_ref()
        || evaluator.item_ref != sealed.item_ref()
        || evaluator.kind_name != sealed.thread_profile()
        || evaluator.executor_ref != sealed.executor_ref()
    {
        return Err(internal(
            "evaluator result contract differs from its admitted root",
        ));
    }
    sealed.admitted_effective_resolution().map_err(internal)?;
    let contract = match canonical.kind.as_str() {
        "graph" => {
            use ryeos_state::objects::{
                AdmittedExecutionClosure, AdmittedLaunchArtifactIdentity, ExecutionLaunchDriver,
            };
            if capsule.launch_driver != ExecutionLaunchDriver::ManagedRuntime
                || !matches!(&capsule.artifact_identity,
                    AdmittedLaunchArtifactIdentity::ManagedRuntime { runtime_ref, executor_ref, .. }
                    if runtime_ref == sealed.runtime_ref() && executor_ref == sealed.executor_ref())
                || !matches!(
                    &capsule.execution_closure,
                    AdmittedExecutionClosure::ManagedRuntime { .. }
                )
                || !evaluator
                    .managed_runtime_terminal
                    .as_ref()
                    .is_some_and(|terminal| terminal.outputs.is_null())
            {
                return Err(internal(
                    "Graph evaluator lacks its admitted managed runtime terminal",
                ));
            }
            CandidateEvaluatorResultContract::Graph {
                definition_ref: sealed.item_ref(),
                effective_definition_digest: sealed.effective_definition_digest().as_str(),
            }
        }
        // Every other admitted root retains its existing flat result contract.
        // Candidate launch admission, not this result reader, selects kinds.
        _ => CandidateEvaluatorResultContract::Flat,
    };
    let value = evaluator
        .result
        .as_ref()
        .ok_or_else(|| HandlerError::BadRequest("successful evaluator has no result".into()))?;
    validate_candidate_evaluation_payload(
        contract,
        value.clone(),
        candidate_snapshot_hash,
        base_snapshot_hash,
    )
}

enum CandidateEvaluatorResultContract<'a> {
    Flat,
    Graph {
        definition_ref: &'a str,
        effective_definition_digest: &'a str,
    },
}

/// Recheck the same full-result and authored-evidence identities retained at
/// initial qualification. Projection never changes the meaning of result_digest.
fn validate_retained_candidate_evaluator_result(
    evaluator_result_value: &Value,
    evaluator_result: &CandidateEvaluationResult,
    evaluation: &Value,
) -> Result<(), HandlerError> {
    let evaluator_result_digest =
        ryeos_state::objects::canonical_value_digest(evaluator_result_value).map_err(internal)?;
    let evaluator_claim_evidence_digest =
        ryeos_state::objects::canonical_value_digest(&evaluator_result.evidence)
            .map_err(internal)?;
    if !evaluator_result.accepted
        || evaluation
            .pointer("/result/result_digest")
            .and_then(Value::as_str)
            != Some(evaluator_result_digest.as_str())
        || evaluation
            .pointer("/result/claim_evidence_digest")
            .and_then(Value::as_str)
            != Some(evaluator_claim_evidence_digest.as_str())
    {
        return Err(internal(
            "retained evaluator result differs from accepted testimony",
        ));
    }
    Ok(())
}

fn validate_candidate_evaluation_payload(
    contract: CandidateEvaluatorResultContract<'_>,
    value: Value,
    candidate_snapshot_hash: &str,
    base_snapshot_hash: &str,
) -> Result<CandidateEvaluationResult, HandlerError> {
    let payload = match contract {
        CandidateEvaluatorResultContract::Flat => value,
        CandidateEvaluatorResultContract::Graph {
            definition_ref,
            effective_definition_digest,
        } => {
            let graph: ryeos_runtime::graph_result::GraphResult = serde_json::from_value(value)
                .map_err(|error| {
                    HandlerError::BadRequest(format!("invalid Graph evaluator result: {error}"))
                })?;
            if graph.definition_ref != definition_ref
                || graph.effective_definition_digest != effective_definition_digest
                || !graph.success
                || graph.status != ryeos_runtime::graph_result::GraphRunStatus::Completed
                || graph.errors_suppressed.unwrap_or(0) != 0
                || graph
                    .errors
                    .as_ref()
                    .is_some_and(|errors| !errors.is_empty())
                || graph.error.is_some()
            {
                return Err(HandlerError::BadRequest(
                    "Graph evaluator did not complete its exact admitted definition without errors"
                        .into(),
                ));
            }
            graph.result.ok_or_else(|| {
                HandlerError::BadRequest("Graph evaluator has no authored return payload".into())
            })?
        }
    };
    validate_candidate_evaluation_result(payload, candidate_snapshot_hash, base_snapshot_hash)
}

fn validate_candidate_evaluation_result(
    value: Value,
    candidate_snapshot_hash: &str,
    base_snapshot_hash: &str,
) -> Result<CandidateEvaluationResult, HandlerError> {
    let result: CandidateEvaluationResult = serde_json::from_value(value)
        .map_err(|error| HandlerError::BadRequest(format!("invalid evaluator result: {error}")))?;
    if result.schema_version != 1
        || result.candidate_snapshot_hash != candidate_snapshot_hash
        || result.base_snapshot_hash != base_snapshot_hash
        || !result.evidence.is_object()
    {
        return Err(HandlerError::BadRequest(
            "evaluator result contradicts the exact frozen candidate or base".into(),
        ));
    }
    Ok(result)
}

fn candidate_qualification_operation_id(
    qualification_root_id: &str,
    candidate_evaluation_hash: &str,
) -> Result<String, HandlerError> {
    ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_candidate_qualification_operation.v1",
        "qualification_root_id":qualification_root_id,
        "candidate_evaluation_hash":candidate_evaluation_hash,
    }))
    .map_err(internal)
}

fn candidate_qualification_fact_payload(
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    candidate_evaluation_hash: &str,
    candidate_evaluation: &Value,
) -> Value {
    json!({
        "schema":1,
        "origin":"owner_authorized",
        "source_chain_root_id":session.chain_root_id,
        "source_placement_thread_id":session.placement_thread_id,
        "candidate_evaluation_hash":candidate_evaluation_hash,
        "candidate_evaluation":candidate_evaluation,
    })
}

fn candidate_qualification_reservation(
    session: &ryeos_app::state_store::DedicatedSessionRecord,
) -> Result<CandidateQualificationReservation, HandlerError> {
    let value = session
        .candidate_qualification
        .clone()
        .ok_or_else(|| internal("qualifying candidate has no durable reservation"))?;
    let reservation: CandidateQualificationReservation =
        serde_json::from_value(value).map_err(internal)?;
    if reservation.schema != "ryeos.hosted_candidate_qualification_reservation.v1"
        || !lillux::valid_hash(&reservation.candidate_evaluation_hash)
        || !lillux::valid_hash(&reservation.qualification_operation_id)
        || reservation
            .previous_candidate_evaluation_hash
            .as_deref()
            .is_some_and(|hash| !lillux::valid_hash(hash))
        || ryeos_state::objects::canonical_value_digest(&reservation.candidate_evaluation)
            .map_err(internal)?
            != reservation.candidate_evaluation_hash
        || session.candidate_disposition_root_id.as_deref()
            != Some(reservation.qualification_root_id.as_str())
        || session.candidate_disposition_operation_id.as_deref()
            != Some(reservation.qualification_operation_id.as_str())
        || session.candidate_evaluation_hash.as_deref()
            != reservation.previous_candidate_evaluation_hash.as_deref()
        || candidate_qualification_operation_id(
            &reservation.qualification_root_id,
            &reservation.candidate_evaluation_hash,
        )? != reservation.qualification_operation_id
    {
        return Err(internal(
            "candidate qualification reservation contradicts its durable projection",
        ));
    }
    Ok(reservation)
}

/// Settle an exact rooted qualification after a crash, or roll back only when
/// complete root replay proves the append-only fact was never contacted. The
/// caller holds the candidate disposition lock, so no live handler can race
/// this decision.
fn reconcile_candidate_qualification(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
) -> Result<bool, HandlerError> {
    if session.state != "qualifying" {
        return Ok(false);
    }
    let reservation = candidate_qualification_reservation(session)?;
    let fact = ryeos_app::authoritative_root_fact::lookup(
        state,
        &reservation.qualification_root_id,
        "hosted_candidate.qualified",
        &reservation.qualification_operation_id,
    )
    .map_err(internal)?;
    if fact.count == 0 {
        let reserved_launch_id = reservation
            .candidate_evaluation
            .pointer("/qualification/reserved_integration_launch_id")
            .and_then(Value::as_str);
        let reserved_thread_id = reservation
            .candidate_evaluation
            .pointer("/qualification/reserved_integration_thread_id")
            .and_then(Value::as_str);
        let reserved_integration_launch = match (reserved_launch_id, reserved_thread_id) {
            (Some(launch_id), Some(thread_id)) => {
                Some((launch_id, thread_id, session.owner_principal.as_str()))
            }
            (None, None) => None,
            _ => {
                return Err(internal(
                    "uncommitted candidate qualification has a partial integration reservation",
                ));
            }
        };
        state
            .state_store
            .rollback_dedicated_candidate_evaluation(
                &session.placement_thread_id,
                &reservation.qualification_root_id,
                &reservation.qualification_operation_id,
                reserved_integration_launch,
            )
            .map_err(internal)?;
        return Ok(false);
    }
    verify_candidate_evaluation_testimony(
        state,
        session,
        &reservation.candidate_evaluation_hash,
        &reservation.candidate_evaluation,
    )?;
    let candidate_snapshot_hash = session
        .candidate_snapshot_hash
        .as_deref()
        .ok_or_else(|| internal("qualifying candidate has no source snapshot"))?;
    let candidate_validation_hash = session
        .candidate_validation_hash
        .as_deref()
        .ok_or_else(|| internal("qualifying candidate has no validation identity"))?;
    state
        .state_store
        .settle_dedicated_candidate_evaluation(
            &session.placement_thread_id,
            candidate_snapshot_hash,
            candidate_validation_hash,
            reservation.previous_candidate_evaluation_hash.as_deref(),
            &reservation.candidate_evaluation_hash,
            &reservation.candidate_evaluation,
            &reservation.qualification_root_id,
            &reservation.qualification_operation_id,
        )
        .map_err(internal)?;
    Ok(true)
}

fn append_root_fact_once(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    event_type: &str,
    operation_id: &str,
    payload: Value,
) -> Result<(), HandlerError> {
    ryeos_app::authoritative_root_fact::append_once(
        state,
        &session.placement_thread_id,
        event_type,
        operation_id,
        payload,
    )
    .map_err(internal)
}

async fn validate_candidate_closure_and_base(
    req: ValidateCandidateRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let session = owned_session(&state, &ctx, &req.chain_root_id)?;
    refuse_bounded_candidate_unqualifiable(&state, &session)?;
    if !candidate_evaluation_source_ready(
        &session,
        &req.candidate_snapshot_hash,
        &req.candidate_validation_hash,
    ) {
        return Err(HandlerError::BadRequest(
            "validation identity differs from the exact retained candidate".into(),
        ));
    }
    let (_base_snapshot_hash, evidence) = frozen_candidate_closure_evidence(
        &state,
        &session,
        &req.candidate_snapshot_hash,
        &req.candidate_validation_hash,
    )?;
    Ok(json!({
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "state":"frozen",
        "candidate_snapshot_hash":req.candidate_snapshot_hash,
        "candidate_validation_hash":req.candidate_validation_hash,
        "qualification":"closure_verified",
        "publication_authority":false,
        "evidence":evidence,
    }))
}

fn candidate_qualification_request_matches(
    evaluation: &Value,
    req: &QualifyCandidateRequest,
    compare_reserved_launch: bool,
) -> bool {
    let integration_matches = match &req.integration {
        None => evaluation.get("integration").is_none_or(Value::is_null),
        Some(coordinate) => {
            evaluation
                .pointer("/integration/operation/coordinate/chain_root_id")
                .and_then(Value::as_str)
                == Some(coordinate.chain_root_id.as_str())
                && evaluation
                    .pointer("/integration/operation/coordinate/terminal_thread_id")
                    .and_then(Value::as_str)
                    == Some(coordinate.terminal_thread_id.as_str())
                && evaluation
                    .pointer("/integration/operation/coordinate/capsule_hash")
                    .and_then(Value::as_str)
                    == Some(coordinate.capsule_hash.as_str())
        }
    };
    integration_matches
        && evaluation
            .pointer("/candidate/candidate_snapshot_hash")
            .and_then(Value::as_str)
            == Some(req.candidate_snapshot_hash.as_str())
        && evaluation
            .pointer("/candidate/candidate_validation_hash")
            .and_then(Value::as_str)
            == Some(req.candidate_validation_hash.as_str())
        && evaluation
            .pointer("/evaluator/chain_root_id")
            .and_then(Value::as_str)
            == Some(req.evaluator_chain_root_id.as_str())
        && evaluation
            .pointer("/evaluator/terminal_thread_id")
            .and_then(Value::as_str)
            == Some(req.evaluator_terminal_thread_id.as_str())
        && evaluation
            .pointer("/evaluator/item_ref")
            .and_then(Value::as_str)
            == Some(req.evaluator_item_ref.as_str())
        && (!compare_reserved_launch
            || evaluation
                .pointer("/qualification/reserved_integration_launch_id")
                .and_then(Value::as_str)
                == req.integration_launch_id.as_deref())
}

async fn qualify_candidate(
    req: QualifyCandidateRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let qualification_root_id = ctx
        .recorded_service_root_id()
        .ok_or_else(|| {
            internal("candidate qualification requires its recorded service invocation root")
        })?
        .to_owned();
    let initial = owned_session(&state, &ctx, &req.chain_root_id)?;
    let placement_thread_id = initial.placement_thread_id.clone();
    let operation_lock = disposition_operation_lock(&placement_thread_id);
    let _operation_guard = operation_lock.lock_owned().await;
    let mut session = owned_session(&state, &ctx, &req.chain_root_id)?;
    if session.placement_thread_id != placement_thread_id {
        return Err(HandlerError::BadRequest(
            "hosted execution placement changed while candidate qualification was reserved".into(),
        ));
    }
    // Judge the invocation's placement before any reservation, reconcile or
    // fact append, so a refused caller leaves the session exactly as it was.
    require_disposition_placement(
        &state,
        &qualification_root_id,
        &session.chain_root_id,
        DispositionOperation::Qualification,
    )?;
    if req.evaluator_chain_root_id == session.chain_root_id {
        return Err(HandlerError::BadRequest(
            "candidate qualification requires an independent evaluator execution chain".into(),
        ));
    }
    if req
        .integration_launch_id
        .as_deref()
        .is_some_and(|launch_id| !ryeos_app::state_store::is_canonical_launch_id(launch_id))
    {
        return Err(HandlerError::BadRequest(
            "reserved candidate-integration launch id is not canonical".into(),
        ));
    }
    if req.integration.is_some() && req.integration_launch_id.is_some() {
        return Err(HandlerError::BadRequest(
            "final integrated-candidate qualification cannot reserve another integration".into(),
        ));
    }
    if req.integration.is_none()
        && session.candidate_disposition
            == ryeos_app::runtime_db::DedicatedCandidateDisposition::RetainedForReview
        && req.integration_launch_id.is_none()
    {
        return Err(HandlerError::BadRequest(
            "bounded retained candidate qualification must reserve its sole integration launch"
                .into(),
        ));
    }
    if session.state == "qualifying" {
        reconcile_candidate_qualification(&state, &session)?;
        session = owned_session(&state, &ctx, &req.chain_root_id)?;
    }
    if let (Some(incumbent_hash), Some(incumbent)) = (
        session.candidate_evaluation_hash.as_deref(),
        session.candidate_evaluation.as_ref(),
    ) {
        verify_candidate_evaluation_testimony(&state, &session, incumbent_hash, incumbent)?;
        let incumbent_launch_id = incumbent
            .pointer("/qualification/reserved_integration_launch_id")
            .and_then(Value::as_str);
        if candidate_qualification_request_matches(incumbent, &req, true) {
            return Ok(json!({
                "chain_root_id":session.chain_root_id,
                "placement_thread_id":session.placement_thread_id,
                "state":"publish_ready",
                "candidate_snapshot_hash":req.candidate_snapshot_hash,
                "candidate_validation_hash":req.candidate_validation_hash,
                "candidate_evaluation_hash":incumbent_hash,
                "qualification_root_id":incumbent
                    .pointer("/qualification/root_thread_id")
                    .and_then(Value::as_str),
                "accepted":true,
                "idempotent":true,
            }));
        }
        let incumbent_is_integrated = incumbent
            .get("integration")
            .is_some_and(|value| !value.is_null());
        if req.integration.is_some() {
            if incumbent_is_integrated || incumbent_launch_id.is_none() {
                return Err(HandlerError::BadRequest(
                    "accepted candidate qualification is immutable; only its already-reserved integration result may replace it".into(),
                ));
            }
        } else {
            let old_launch_id = incumbent_launch_id.ok_or_else(|| {
                HandlerError::BadRequest(
                    "accepted candidate qualification cannot acquire or change integration intent"
                        .into(),
                )
            })?;
            if !candidate_qualification_request_matches(incumbent, &req, false)
                || req.integration_launch_id.is_none()
                || req.integration_launch_id.as_deref() == Some(old_launch_id)
            {
                return Err(HandlerError::BadRequest(
                    "replacement integration reservation must preserve the accepted evaluator and use one fresh launch coordinate".into(),
                ));
            }
            let old = state
                .state_store
                .launch_planning_status(old_launch_id, &session.owner_principal)
                .map_err(internal)?
                .ok_or_else(|| {
                    HandlerError::BadRequest(
                        "reserved integration launch no longer has authoritative pre-birth state"
                            .into(),
                    )
                })?;
            let proved_never_bound = old.thread_id.is_none()
                && matches!(old.status.as_str(), "cancelled" | "failed" | "expired")
                && matches!(
                    old.outcome_code.as_deref(),
                    Some("cancelled_by_requester")
                        | Some("thread_creation_failed")
                        | Some("launch_admission_failed")
                        | Some("daemon_restarted_before_thread_bind")
                );
            if !proved_never_bound {
                return Err(HandlerError::BadRequest(
                    "accepted candidate integration reservation is immutable after launch planning may have contacted execution"
                        .into(),
                ));
            }
        }
    }

    let verified_source = verified_candidate_source(
        &state,
        &session,
        &req.candidate_snapshot_hash,
        &req.candidate_validation_hash,
        req.integration.as_ref(),
    )?;
    if let Some(integration) = verified_source.integration_evidence.as_ref() {
        refuse_integration_result_differs(integration)?;
    }
    let base_snapshot_hash = verified_source.base_snapshot_hash.clone();
    let closure_evidence = verified_source.closure_evidence.clone();

    let (source, _, _) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(
            &session.chain_root_id,
            &session.placement_thread_id,
        )
        .map_err(internal)?
        .ok_or_else(|| internal("dedicated placement disappeared from its authoritative chain"))?;
    let ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
        stable_project_identity: source_project_identity,
        base_snapshot_hash: source_base,
        ..
    } = &source.project_authority
    else {
        return Err(internal("dedicated candidate authority is not pinned"));
    };
    if source_base != &base_snapshot_hash {
        return Err(internal(
            "candidate closure base differs from its admitted project authority",
        ));
    }

    let (evaluator, evaluator_last_event, evaluator_chain_head_hash) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(
            &req.evaluator_chain_root_id,
            &req.evaluator_terminal_thread_id,
        )
        .map_err(internal)?
        .ok_or(HandlerError::NotFound)?;
    let evaluator_last_event = evaluator_last_event
        .ok_or_else(|| HandlerError::BadRequest("evaluator has no terminal event".into()))?;
    let evaluator_last_event_hash = evaluator_last_event
        .event_hash
        .as_deref()
        .ok_or_else(|| internal("evaluator terminal event has no CAS hash"))?;
    if evaluator.thread_id != req.evaluator_terminal_thread_id
        || evaluator.chain_root_id != req.evaluator_chain_root_id
        || !candidate_execution_succeeded(&evaluator)
        || evaluator.requested_by.as_deref() != Some(session.owner_principal.as_str())
        || evaluator_last_event.event_type != ryeos_state::event_types::THREAD_COMPLETED
        || evaluator_last_event.chain_root_id != req.evaluator_chain_root_id
        || evaluator_last_event.thread_id != req.evaluator_terminal_thread_id
        || evaluator.last_event_hash.as_deref() != Some(evaluator_last_event_hash)
        || u64::try_from(evaluator_last_event.chain_seq).ok() != Some(evaluator.last_chain_seq)
        || u64::try_from(evaluator_last_event.thread_seq).ok() != Some(evaluator.last_thread_seq)
    {
        return Err(HandlerError::BadRequest(
            "evaluator terminal does not prove exact successful owner-authorized completion".into(),
        ));
    }
    let evaluator_capsule_hash = evaluator
        .admitted_launch_capsule_hash
        .as_deref()
        .ok_or_else(|| HandlerError::BadRequest("evaluator has no admitted capsule".into()))?;
    let evaluator_capsule = state
        .state_store
        .admitted_launch_capsule(&req.evaluator_terminal_thread_id)
        .map_err(internal)?
        .ok_or_else(|| internal("evaluator admitted capsule disappeared"))?;
    if evaluator_capsule.content_hash().map_err(internal)? != evaluator_capsule_hash
        || evaluator_capsule.project_authority != evaluator.project_authority
    {
        return Err(internal(
            "evaluator capsule contradicts its authoritative terminal snapshot",
        ));
    }
    require_evaluator_outside_session_lineage(&state, &evaluator_capsule, &session.chain_root_id)?;
    let sealed =
        ryeos_app::thread_lifecycle::SealedRootExecutionRequest::decode_from_admitted_capsule(
            &evaluator_capsule,
        )
        .map_err(internal)?;
    let evaluator_operation = sealed.candidate_evaluation_authority().ok_or_else(|| {
        HandlerError::BadRequest(
            "evaluator was not launched through exact candidate-evaluation authority".into(),
        )
    })?;
    if evaluator_operation.source_chain_root_id != session.chain_root_id
        || evaluator_operation.source_placement_thread_id != session.placement_thread_id
        || evaluator_operation.owner_principal != session.owner_principal
        || evaluator_operation.base_snapshot_hash != base_snapshot_hash
        || evaluator_operation.candidate_snapshot_hash != req.candidate_snapshot_hash
        || evaluator_operation.candidate_validation_hash != req.candidate_validation_hash
        || evaluator_operation.integration_operation_hash.as_deref()
            != verified_source.integration_operation_hash.as_deref()
        || !matches!(
            &evaluator_operation.purpose,
            ryeos_app::thread_lifecycle::CandidateOperationPurpose::Evaluate
        )
    {
        return Err(HandlerError::BadRequest(
            "evaluator capsule is sealed to another retained candidate operation".into(),
        ));
    }
    if sealed.item_ref() != req.evaluator_item_ref || evaluator.item_ref != req.evaluator_item_ref {
        return Err(HandlerError::BadRequest(
            "evaluator invocation differs from the requested evaluator item".into(),
        ));
    }
    // What the sealed evaluator thread was admitted with. The daemon derives
    // these; a caller never carries them. They are written into the
    // qualification record and returned, so the testimony names exactly which
    // definition and parameters were evaluated.
    let evaluator_definition_digest = sealed.effective_definition_digest().as_str().to_owned();
    let evaluator_parameters_digest = sealed.admitted_parameters_digest().map_err(internal)?;

    let ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
        stable_project_identity,
        base_snapshot_hash: evaluator_base,
        snapshot_hash: evaluator_snapshot,
        realization,
        capability_ceiling,
        ..
    } = &evaluator.project_authority
    else {
        return Err(HandlerError::BadRequest(
            "candidate evaluator did not execute against an immutable candidate generation".into(),
        ));
    };
    let realization_kind = match realization {
        ryeos_state::objects::PinnedProjectRealization::ReadOnly => "read_only",
        ryeos_state::objects::PinnedProjectRealization::Cow {
            terminal_publication: ryeos_state::objects::PinnedTerminalPublication::Discard,
        } => "cow_discard",
        _ => {
            return Err(HandlerError::BadRequest(
                "candidate evaluator may not retain or publish evaluator workspace changes".into(),
            ));
        }
    };
    let binding_matches = match (realization, sealed.project_binding_subject_authority()) {
        (
            ryeos_state::objects::PinnedProjectRealization::ReadOnly,
            ryeos_engine::contracts::SubjectResolutionAuthority::PinnedGeneration { snapshot_hash },
        ) => snapshot_hash == &req.candidate_snapshot_hash,
        (
            ryeos_state::objects::PinnedProjectRealization::Cow {
                terminal_publication: ryeos_state::objects::PinnedTerminalPublication::Discard,
            },
            ryeos_engine::contracts::SubjectResolutionAuthority::CowWorkspace {
                base_snapshot_hash,
                current_operational_generation,
            },
        ) => {
            base_snapshot_hash == &req.candidate_snapshot_hash
                && current_operational_generation == &req.candidate_snapshot_hash
        }
        _ => false,
    };
    if stable_project_identity != source_project_identity
        || evaluator.project_authority.signer_project() != source.project_authority.signer_project()
        || evaluator_base != &req.candidate_snapshot_hash
        || evaluator_snapshot != &req.candidate_snapshot_hash
        || !binding_matches
        || capability_ceiling.iter().any(|capability| {
            capability == ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY
        })
    {
        return Err(HandlerError::BadRequest(
            "evaluator execution authority is not the exact read-only/discard candidate view"
                .into(),
        ));
    }
    let immutable_evaluator = immutable_base_program_evidence(&sealed, &base_snapshot_hash)?;
    let evaluator_result_value = evaluator
        .result
        .clone()
        .ok_or_else(|| HandlerError::BadRequest("successful evaluator has no result".into()))?;
    let evaluator_result = extract_candidate_evaluation_result(
        &sealed,
        &evaluator_capsule,
        &evaluator,
        &req.candidate_snapshot_hash,
        &base_snapshot_hash,
    )?;
    let evaluator_result_digest =
        ryeos_state::objects::canonical_value_digest(&evaluator_result_value).map_err(internal)?;
    let evaluator_claim_evidence_digest =
        ryeos_state::objects::canonical_value_digest(&evaluator_result.evidence)
            .map_err(internal)?;
    let evaluator_terminal_snapshot_digest = ryeos_state::objects::canonical_value_digest(
        &serde_json::to_value(&evaluator).map_err(internal)?,
    )
    .map_err(internal)?;
    let evaluator_project_authority_digest = ryeos_state::objects::canonical_value_digest(
        &serde_json::to_value(&evaluator.project_authority).map_err(internal)?,
    )
    .map_err(internal)?;
    let reserved_integration_launch_id = evaluator_result
        .accepted
        .then(|| req.integration_launch_id.clone())
        .flatten();
    let reserved_integration_thread_id = reserved_integration_launch_id
        .as_ref()
        .map(|_| ryeos_app::thread_lifecycle::new_thread_id());
    // What the evaluator says it checked, kept short and printable so the
    // person deciding sees it (an evaluator that ran nothing says so).
    let evidence_scope = evaluator_result
        .evidence
        .get("scope")
        .and_then(Value::as_str)
        .filter(|scope| scope.len() <= 200 && !scope.chars().any(char::is_control))
        .map(str::to_owned);
    let evaluator_coordinate = json!({
        "chain_root_id":req.evaluator_chain_root_id,
        "terminal_thread_id":req.evaluator_terminal_thread_id,
        "capsule_hash":evaluator_capsule_hash,
        "item_ref":req.evaluator_item_ref,
        "effective_definition_digest":evaluator_definition_digest,
        "parameters_digest":evaluator_parameters_digest,
    });
    let evaluation_evidence = json!({
        "schema":"ryeos.hosted_candidate_evaluation.v1",
        "candidate":closure_evidence,
        "integration":verified_source.integration_evidence,
        "integration_operation_hash":verified_source.integration_operation_hash,
        "evaluator":{
            "chain_root_id":req.evaluator_chain_root_id,
            "terminal_thread_id":req.evaluator_terminal_thread_id,
            "capsule_hash":evaluator_capsule_hash,
            "item_ref":req.evaluator_item_ref,
            "effective_definition_digest":evaluator_definition_digest,
            "parameters_digest":evaluator_parameters_digest,
            "immutable_definition_authority":immutable_evaluator,
            "project_authority_digest":evaluator_project_authority_digest,
            "candidate_realization":realization_kind,
            "terminal_snapshot_digest":evaluator_terminal_snapshot_digest,
            "terminal_event_hash":evaluator_last_event_hash,
            "authoritative_chain_head_hash":evaluator_chain_head_hash,
        },
        "result":{
            "accepted":evaluator_result.accepted,
            "result_digest":evaluator_result_digest,
            "claim_evidence_digest":evaluator_claim_evidence_digest,
            "evidence_scope":evidence_scope,
        },
        "qualification":{
            "root_thread_id":qualification_root_id,
            "reserved_integration_launch_id":reserved_integration_launch_id,
            "reserved_integration_thread_id":reserved_integration_thread_id,
        },
    });
    let candidate_evaluation_hash =
        ryeos_state::objects::canonical_value_digest(&evaluation_evidence).map_err(internal)?;
    if !evaluator_result.accepted {
        return Ok(json!({
            "chain_root_id":session.chain_root_id,
            "placement_thread_id":session.placement_thread_id,
            "state":session.state,
            "candidate_snapshot_hash":req.candidate_snapshot_hash,
            "candidate_validation_hash":req.candidate_validation_hash,
            "candidate_evaluation_hash":candidate_evaluation_hash,
            "evaluator":evaluator_coordinate,
            "evidence_scope":evidence_scope,
            "accepted":false,
        }));
    }
    let qualification_operation_id =
        candidate_qualification_operation_id(&qualification_root_id, &candidate_evaluation_hash)?;
    let source_candidate_snapshot_hash = session
        .candidate_snapshot_hash
        .as_deref()
        .ok_or_else(|| internal("retained source candidate has no snapshot identity"))?;
    let source_candidate_validation_hash = session
        .candidate_validation_hash
        .as_deref()
        .ok_or_else(|| internal("retained source candidate has no validation identity"))?;
    let reserved_integration_launch = match (
        reserved_integration_launch_id.as_deref(),
        reserved_integration_thread_id.as_deref(),
    ) {
        (Some(launch_id), Some(thread_id)) => {
            Some((launch_id, thread_id, session.owner_principal.as_str()))
        }
        (None, None) => None,
        _ => return Err(internal("candidate integration reservation is partial")),
    };
    state
        .state_store
        .reserve_dedicated_candidate_evaluation(
            &session.placement_thread_id,
            source_candidate_snapshot_hash,
            source_candidate_validation_hash,
            session.candidate_evaluation_hash.as_deref(),
            &candidate_evaluation_hash,
            &evaluation_evidence,
            &qualification_root_id,
            &qualification_operation_id,
            reserved_integration_launch,
        )
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    ryeos_app::authoritative_root_fact::append_once(
        &state,
        &qualification_root_id,
        "hosted_candidate.qualified",
        &qualification_operation_id,
        candidate_qualification_fact_payload(
            &session,
            &candidate_evaluation_hash,
            &evaluation_evidence,
        ),
    )
    .map_err(internal)?;
    verify_candidate_evaluation_testimony(
        &state,
        &session,
        &candidate_evaluation_hash,
        &evaluation_evidence,
    )?;
    state
        .state_store
        .settle_dedicated_candidate_evaluation(
            &session.placement_thread_id,
            source_candidate_snapshot_hash,
            source_candidate_validation_hash,
            session.candidate_evaluation_hash.as_deref(),
            &candidate_evaluation_hash,
            &evaluation_evidence,
            &qualification_root_id,
            &qualification_operation_id,
        )
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    ryeos_app::dedicated_session_service::notify_projection_change(&session.placement_thread_id);
    Ok(json!({
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "state":"publish_ready",
        "candidate_snapshot_hash":req.candidate_snapshot_hash,
        "candidate_validation_hash":req.candidate_validation_hash,
        "candidate_evaluation_hash":candidate_evaluation_hash,
        "qualification_root_id":qualification_root_id,
        "qualification_operation_id":qualification_operation_id,
        "evaluator":evaluator_coordinate,
        "evidence_scope":evidence_scope,
        "accepted":true,
        "idempotent":false,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscardRequest {
    chain_root_id: String,
    candidate_snapshot_hash: String,
}

fn candidate_discard_operation_id(
    disposition_root_id: &str,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    candidate_snapshot_hash: &str,
) -> Result<String, HandlerError> {
    ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_candidate_discard_operation.v2",
        "disposition_root_id":disposition_root_id,
        "source_chain_root_id":session.chain_root_id,
        "source_placement_thread_id":session.placement_thread_id,
        "candidate_snapshot_hash":candidate_snapshot_hash,
    }))
    .map_err(internal)
}

fn candidate_discard_payload(
    disposition_root_id: &str,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    candidate_snapshot_hash: &str,
) -> Value {
    json!({
        "schema":2,
        "origin":"owner_authorized",
        "owner_principal":session.owner_principal,
        "disposition_root_id":disposition_root_id,
        "source_chain_root_id":session.chain_root_id,
        "source_placement_thread_id":session.placement_thread_id,
        "candidate_snapshot_hash":candidate_snapshot_hash,
    })
}

fn expected_candidate_discard_fact(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    disposition_root_id: &str,
    operation_id: &str,
    candidate_snapshot_hash: &str,
) -> Result<Value, HandlerError> {
    if session.candidate_snapshot_hash.as_deref() != Some(candidate_snapshot_hash)
        || candidate_discard_operation_id(disposition_root_id, session, candidate_snapshot_hash)?
            != operation_id
    {
        return Err(internal(
            "candidate discard operation identity is contradictory",
        ));
    }
    let disposition = state
        .state_store
        .get_thread(disposition_root_id)
        .map_err(internal)?
        .ok_or_else(|| internal("candidate discard operation root disappeared"))?;
    let (source, _, _) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(
            &session.chain_root_id,
            &session.placement_thread_id,
        )
        .map_err(internal)?
        .ok_or_else(|| internal("candidate source root disappeared"))?;
    let disposition_placement = state
        .state_store
        .recorded_thread_placement(disposition_root_id)
        .map_err(internal)?;
    if disposition.thread_id != disposition_root_id
        || !discard_placement_admitted(
            disposition_root_id,
            &disposition.chain_root_id,
            &session.chain_root_id,
            &disposition_placement,
        )
        || disposition.item_ref != "service:worker-executions/discard"
        || disposition.requested_by.as_deref() != Some(session.owner_principal.as_str())
        || disposition.current_site_id != source.current_site_id
        || disposition.origin_site_id != source.origin_site_id
    {
        return Err(internal(
            "candidate discard root has contradictory authority",
        ));
    }
    let mut expected =
        candidate_discard_payload(disposition_root_id, session, candidate_snapshot_hash);
    expected
        .as_object_mut()
        .expect("candidate discard fact is an object")
        .insert(
            "operation_id".into(),
            Value::String(operation_id.to_owned()),
        );
    Ok(expected)
}

fn verify_candidate_discard_fact(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    disposition_root_id: &str,
    operation_id: &str,
    candidate_snapshot_hash: &str,
) -> Result<(), HandlerError> {
    let expected = expected_candidate_discard_fact(
        state,
        session,
        disposition_root_id,
        operation_id,
        candidate_snapshot_hash,
    )?;
    let fact = ryeos_app::authoritative_root_fact::lookup(
        state,
        disposition_root_id,
        "hosted_candidate.discarded",
        operation_id,
    )
    .map_err(internal)?;
    if fact.count != 1 || fact.payload.as_ref() != Some(&expected) {
        return Err(internal(
            "candidate discard projection has no exact owner fact",
        ));
    }
    Ok(())
}

/// The caller holds the disposition lock. Absence is accepted only after a
/// complete replay of the exact reserved root; a unique owner fact commits
/// the discard regardless of whether the service root itself was settled.
fn reconcile_candidate_discard(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
) -> Result<bool, HandlerError> {
    if session.state != "discarding" {
        return Ok(false);
    }
    let candidate = session
        .candidate_snapshot_hash
        .as_deref()
        .ok_or_else(|| internal("discarding candidate has no snapshot identity"))?;
    let root_id = session
        .candidate_disposition_root_id
        .as_deref()
        .ok_or_else(|| internal("discarding candidate has no disposition root"))?;
    let operation_id = session
        .candidate_disposition_operation_id
        .as_deref()
        .ok_or_else(|| internal("discarding candidate has no disposition operation"))?;
    let expected =
        expected_candidate_discard_fact(state, session, root_id, operation_id, candidate)?;
    let fact = ryeos_app::authoritative_root_fact::lookup(
        state,
        root_id,
        "hosted_candidate.discarded",
        operation_id,
    )
    .map_err(internal)?;
    if !candidate_discard_fact_committed(fact.count, fact.payload.as_ref(), &expected)? {
        state
            .state_store
            .rollback_dedicated_candidate_discard(
                &session.placement_thread_id,
                candidate,
                root_id,
                operation_id,
            )
            .map_err(internal)?;
        return Ok(false);
    }
    state
        .state_store
        .settle_dedicated_candidate_discard(
            &session.placement_thread_id,
            candidate,
            root_id,
            operation_id,
        )
        .map_err(internal)?;
    Ok(true)
}

fn candidate_discard_fact_committed(
    count: u8,
    payload: Option<&Value>,
    expected: &Value,
) -> Result<bool, HandlerError> {
    match (count, payload) {
        (0, None) => Ok(false),
        (1, Some(payload)) if payload == expected => Ok(true),
        _ => Err(internal(
            "candidate discard journal has contradictory rooted facts",
        )),
    }
}

async fn discard(
    req: DiscardRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let initial = owned_session(&state, &ctx, &req.chain_root_id)?;
    let disposition_root_id = ctx
        .recorded_service_root_id()
        .ok_or_else(|| internal("candidate discard requires a recorded service root"))?
        .to_owned();
    let placement_thread_id = initial.placement_thread_id.clone();
    let operation_lock = disposition_operation_lock(&placement_thread_id);
    let _operation_guard = operation_lock.lock_owned().await;
    let mut session = owned_session(&state, &ctx, &req.chain_root_id)?;
    if session.placement_thread_id != placement_thread_id {
        return Err(HandlerError::BadRequest(
            "hosted execution placement changed while candidate discard was reserved".into(),
        ));
    }
    // Judge the invocation's placement before any reservation, reconcile or
    // fact append, so a refused caller leaves the session exactly as it was.
    require_disposition_placement(
        &state,
        &disposition_root_id,
        &session.chain_root_id,
        DispositionOperation::Discard,
    )?;
    if session.state == "discarding"
        && session
            .publication_result
            .as_deref()
            .is_some_and(|result| matches!(result, "retained" | "retained_for_review"))
    {
        if session.candidate_snapshot_hash.as_deref() != Some(req.candidate_snapshot_hash.as_str())
        {
            return Err(HandlerError::BadRequest(
                "discard retry changed candidate identity".into(),
            ));
        }
        let committed = reconcile_candidate_discard(&state, &session)?;
        ryeos_app::dedicated_session_service::notify_projection_change(
            &session.placement_thread_id,
        );
        if committed {
            return Ok(json!({
                "chain_root_id":session.chain_root_id,
                "placement_thread_id":session.placement_thread_id,
                "discarded":true,
                "idempotent":true,
            }));
        }
        session = owned_session(&state, &ctx, &req.chain_root_id)?;
    }
    if session.publication_result.as_deref() == Some("discarded") {
        if session.candidate_snapshot_hash.as_deref() != Some(req.candidate_snapshot_hash.as_str())
        {
            return Err(HandlerError::BadRequest(
                "discard retry changed candidate identity".into(),
            ));
        }
        let retained_root_id = session
            .candidate_disposition_root_id
            .as_deref()
            .ok_or_else(|| internal("discarded candidate has no disposition root"))?;
        let retained_operation_id = session
            .candidate_disposition_operation_id
            .as_deref()
            .ok_or_else(|| internal("discarded candidate has no disposition operation"))?;
        verify_candidate_discard_fact(
            &state,
            &session,
            retained_root_id,
            retained_operation_id,
            &req.candidate_snapshot_hash,
        )?;
        // The first response may have crashed after the terminal disposition
        // commit but before best-effort kernel-resource retirement. Re-drive
        // the existing closed-workspace journal only after the exact owner
        // fact above is reverified; this does not make a read path mutating.
        state
            .state_store
            .resume_closed_worker_scope_retirement_for_session(&session.placement_thread_id)
            .map_err(internal)?;
        return Ok(json!({
            "chain_root_id":session.chain_root_id,
            "placement_thread_id":session.placement_thread_id,
            "discarded":true,
            "idempotent":true,
        }));
    }
    let operation_id = candidate_discard_operation_id(
        &disposition_root_id,
        &session,
        &req.candidate_snapshot_hash,
    )?;
    // Persist the exact root coordinate, and reject a wrong candidate or
    // disposition, before the owner fact becomes an irreversible commit.
    state
        .state_store
        .reserve_dedicated_candidate_discard(
            &session.placement_thread_id,
            &req.candidate_snapshot_hash,
            &disposition_root_id,
            &operation_id,
        )
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    ryeos_app::authoritative_root_fact::append_once(
        &state,
        &disposition_root_id,
        "hosted_candidate.discarded",
        &operation_id,
        candidate_discard_payload(&disposition_root_id, &session, &req.candidate_snapshot_hash),
    )
    .map_err(internal)?;
    verify_candidate_discard_fact(
        &state,
        &session,
        &disposition_root_id,
        &operation_id,
        &req.candidate_snapshot_hash,
    )?;
    state
        .state_store
        .settle_dedicated_candidate_discard(
            &session.placement_thread_id,
            &req.candidate_snapshot_hash,
            &disposition_root_id,
            &operation_id,
        )
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    ryeos_app::dedicated_session_service::notify_projection_change(&session.placement_thread_id);
    Ok(json!({
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "discarded":true,
    }))
}

/// Typed refusal for a candidate whose admitted base HEAD was superseded.
/// It names the expected and observed HEAD and what the owner can do next.
fn base_superseded_refusal(
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    authority: &CandidatePublicationAuthority,
    observed_head: Option<&str>,
) -> HandlerError {
    HandlerError::Structured {
        code: "base_superseded".to_string(),
        status: 409,
        body: json!({
            "code": "base_superseded",
            "message": format!(
                "the project HEAD moved from the candidate's admitted base {} to {}; this \
                 candidate can never publish against its base and the session is terminal \
                 `base_superseded`",
                authority.base_snapshot_hash,
                observed_head.unwrap_or("no HEAD"),
            ),
            "chain_root_id": session.chain_root_id,
            "placement_thread_id": session.placement_thread_id,
            "candidate_snapshot_hash": authority.candidate_snapshot_hash,
            "expected_previous_hash": authority.base_snapshot_hash,
            "observed_head": observed_head,
            "publication_result": format!("base_superseded:{}", authority.candidate_snapshot_hash),
            "next_steps": [
                format!(
                    "inspect the retained candidate snapshot {} (kept as evidence)",
                    authority.candidate_snapshot_hash
                ),
                "start a new session from the current project HEAD and redo the work there",
            ],
        }),
    }
}

/// Record a publication whose admitted base HEAD was superseded and settle
/// the session terminal `base_superseded:<candidate>`, keeping the candidate
/// as evidence. The rooted fact precedes the settlement, so startup recovery
/// settles an interrupted supersede from it.
fn supersede_candidate_publication(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    authority: &CandidatePublicationAuthority,
    publication_root_id: &str,
    publication_operation_id: &str,
    observed_head: Option<&str>,
) -> Result<HandlerError, HandlerError> {
    ryeos_app::authoritative_root_fact::append_once(
        state,
        publication_root_id,
        CANDIDATE_PUBLICATION_SUPERSEDED_EVENT,
        publication_operation_id,
        candidate_publication_superseded_payload(
            session,
            authority,
            publication_root_id,
            publication_operation_id,
            observed_head,
        ),
    )
    .map_err(internal)?;
    state
        .state_store
        .settle_dedicated_candidate_publication(
            &session.placement_thread_id,
            &authority.source_candidate_snapshot_hash,
            publication_root_id,
            publication_operation_id,
            &format!("base_superseded:{}", authority.candidate_snapshot_hash),
        )
        .map_err(internal)?;
    ryeos_app::dedicated_session_service::notify_projection_change(&session.placement_thread_id);
    Ok(base_superseded_refusal(session, authority, observed_head))
}

/// Record a publication refused before any HEAD write for a reason that does
/// not supersede the base (a handoff fence, an untrusted signer, an invalid
/// or unreadable ref) and return the session to `publish_ready`, so the
/// owner can retry once the cause is gone.
fn publication_not_applied(
    state: &AppState,
    session: &ryeos_app::state_store::DedicatedSessionRecord,
    authority: &CandidatePublicationAuthority,
    publication_root_id: &str,
    publication_operation_id: &str,
    refusal: &ProjectHeadAdvanceRefusal,
) -> Result<HandlerError, HandlerError> {
    ryeos_app::authoritative_root_fact::append_once(
        state,
        publication_root_id,
        "hosted_candidate.publication_not_applied",
        publication_operation_id,
        candidate_publication_result_payload(
            session,
            authority,
            publication_root_id,
            publication_operation_id,
            "not_applied",
            false,
        ),
    )
    .map_err(internal)?;
    state
        .state_store
        .fail_dedicated_candidate_disposition(&session.placement_thread_id, "publishing")
        .map_err(internal)?;
    ryeos_app::dedicated_session_service::notify_projection_change(&session.placement_thread_id);
    Ok(HandlerError::Structured {
        code: "publication_not_applied".to_string(),
        status: 409,
        body: json!({
            "code": "publication_not_applied",
            "reason": refusal.reason(),
            "message": format!(
                "candidate publication was refused before any HEAD write: {refusal}; the \
                 candidate is still publish_ready, retry once the cause is resolved"
            ),
            "chain_root_id": session.chain_root_id,
            "candidate_snapshot_hash": authority.candidate_snapshot_hash,
            "expected_previous_hash": authority.base_snapshot_hash,
        }),
    })
}

async fn publish(
    req: PublishRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    state
        .authorizer
        .authorize(
            &ctx.scopes,
            &ryeos_runtime::authorizer::AuthorizationPolicy::require(
                ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY,
            ),
        )
        .map_err(|_| {
            HandlerError::Forbidden(format!(
                "candidate publication requires fixed capability `{}`",
                ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY
            ))
        })?;
    let initial = owned_session(&state, &ctx, &req.chain_root_id)?;
    let invocation_root_id = ctx
        .recorded_service_root_id()
        .ok_or_else(|| internal("candidate publication requires a recorded service root"))?
        .to_owned();
    let placement_thread_id = initial.placement_thread_id.clone();
    let operation_lock = disposition_operation_lock(&placement_thread_id);
    let _operation_guard = operation_lock.lock_owned().await;
    let session = owned_session(&state, &ctx, &req.chain_root_id)?;
    if session.placement_thread_id != placement_thread_id {
        return Err(HandlerError::BadRequest(
            "hosted execution placement changed while candidate publication was reserved".into(),
        ));
    }
    let owner_publishable = session.candidate_disposition
        == ryeos_app::runtime_db::DedicatedCandidateDisposition::OwnerDecision
        && matches!(
            session.state.as_str(),
            "publish_ready" | "publishing" | "terminal"
        );
    let bounded_publishable = session.candidate_disposition
        == ryeos_app::runtime_db::DedicatedCandidateDisposition::RetainedForReview
        && matches!(
            session.state.as_str(),
            "publish_ready" | "publishing" | "terminal"
        )
        && session.terminal_reason.as_deref() == Some("completed");
    if !owner_publishable && !bounded_publishable {
        return Err(HandlerError::BadRequest(
            "session has no unpublished retained candidate".into(),
        ));
    }
    let publication_authority = candidate_publication_authority(&state, &session)?;
    let source_candidate = publication_authority
        .source_candidate_snapshot_hash
        .as_str();
    let candidate = publication_authority.candidate_snapshot_hash.as_str();
    let candidate_validation_hash = publication_authority.candidate_validation_hash.as_str();
    let base_snapshot_hash = publication_authority.base_snapshot_hash.as_str();
    let head_key = ryeos_state::project_identity::ProjectHeadKey::from_sealed(
        publication_authority.principal_key.as_str(),
        publication_authority.project_hash.as_str(),
    )
    .map_err(internal)?;
    let candidate_evaluation_hash = publication_authority.candidate_evaluation_hash.as_str();
    let published_result = format!("published:{candidate}");
    let already_published =
        session.publication_result.as_deref() == Some(published_result.as_str());
    let retained = match session.candidate_disposition {
        ryeos_app::runtime_db::DedicatedCandidateDisposition::OwnerDecision => "retained",
        ryeos_app::runtime_db::DedicatedCandidateDisposition::RetainedForReview => {
            "retained_for_review"
        }
    };
    if session.publication_result.as_deref()
        == Some(format!("base_superseded:{candidate}").as_str())
    {
        let current = state
            .state_store
            .with_state_db(|db| db.read_project_head(&head_key))
            .map_err(internal)?;
        return Err(base_superseded_refusal(
            &session,
            &publication_authority,
            current.as_deref(),
        ));
    }
    if session.publication_result.as_deref() != Some(retained) && !already_published {
        return Err(HandlerError::BadRequest(
            "session has no publishable retained candidate".into(),
        ));
    }
    if !ryeos_app::project_owner::speaks_for(&state, &ctx.fingerprint, head_key.owner()) {
        return Err(HandlerError::Forbidden(
            "publication caller differs from the admitted principal HEAD authority".into(),
        ));
    }
    if req.expected_previous_hash != base_snapshot_hash {
        return Err(HandlerError::BadRequest(
            "publication expected hash differs from the admitted base generation".into(),
        ));
    }
    if already_published {
        let publication_root_id = session
            .candidate_disposition_root_id
            .as_deref()
            .ok_or_else(|| internal("published candidate has no publication root"))?;
        let publication_operation_id = session
            .candidate_disposition_operation_id
            .as_deref()
            .ok_or_else(|| internal("published candidate has no publication operation"))?;
        verify_candidate_publication_reservation(
            &state,
            &session,
            &publication_authority,
            publication_root_id,
            publication_operation_id,
        )?;
        let has_result = verify_candidate_publication_result(
            &state,
            &session,
            &publication_authority,
            publication_root_id,
            publication_operation_id,
            "hosted_candidate.published",
            "published",
        )?;
        if !has_result {
            return Err(internal(
                "published candidate has no exact rooted publication result",
            ));
        }
        return Ok(json!({
            "chain_root_id":session.chain_root_id,
            "placement_thread_id":session.placement_thread_id,
            "snapshot_hash":candidate,
            "previous_hash":base_snapshot_hash,
            "candidate_validation_hash":candidate_validation_hash,
            "candidate_evaluation_hash":candidate_evaluation_hash,
            "published":true,
            "idempotent":true,
        }));
    }
    refuse_unpublishable_integration(&state, &session)?;
    let project_lock = super::project_apply_snapshot::project_apply_lock(&head_key.ref_path());
    let _project_guard = project_lock.lock_owned().await;
    let pinned = state
        .state_store
        .with_state_db(|db| db.pinned_authority())
        .map_err(internal)?;
    let cas_guard = pinned.acquire_shared_guard().map_err(internal)?;
    let cas = pinned.cas_store().map_err(internal)?;
    if !super::project_apply_snapshot::snapshot_history_contains(
        &cas,
        candidate,
        base_snapshot_hash,
    )
    .map_err(internal)?
    {
        return Err(HandlerError::BadRequest(
            "candidate does not descend from the admitted base generation".into(),
        ));
    }
    let publication_operation_id =
        candidate_publication_operation_id(&invocation_root_id, &session, &publication_authority)?;
    ryeos_app::authoritative_root_fact::append_once(
        &state,
        &invocation_root_id,
        "hosted_candidate.publication_reserved",
        &publication_operation_id,
        candidate_publication_reservation_payload(
            &session,
            &publication_authority,
            &invocation_root_id,
        ),
    )
    .map_err(internal)?;
    verify_candidate_publication_reservation(
        &state,
        &session,
        &publication_authority,
        &invocation_root_id,
        &publication_operation_id,
    )?;
    let _permit = state
        .write_barrier
        .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(internal)?;
    state
        .state_store
        .reserve_dedicated_candidate_publication(
            &session.placement_thread_id,
            source_candidate,
            &invocation_root_id,
            &publication_operation_id,
        )
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    let signer = ryeos_app::state_store::NodeIdentitySigner::from_identity(&state.identity);
    let current = state
        .state_store
        .with_state_db(|db| db.read_project_head(&head_key))
        .map_err(internal)?;
    if current.as_deref() != Some(candidate) && current.as_deref() != Some(base_snapshot_hash) {
        return Err(supersede_candidate_publication(
            &state,
            &session,
            &publication_authority,
            &invocation_root_id,
            &publication_operation_id,
            current.as_deref(),
        )?);
    }
    let publication = if current.as_deref() == Some(candidate) {
        Ok(())
    } else {
        let advancer =
            ryeos_app::project_owner::head_advancer(&state, &ctx.fingerprint, head_key.owner())
                .map_err(|error| HandlerError::Forbidden(format!("{error:#}")))?;
        state.state_store.advance_project_head_ref(
            &head_key,
            candidate,
            base_snapshot_hash,
            &advancer,
            &signer,
            &cas_guard,
        )
    };
    if let Err(error) = publication {
        // A refusal proven to precede any HEAD write is never an unknown
        // outcome. A moved HEAD supersedes the admitted base for good; every
        // other pre-write refusal leaves the candidate publishable.
        match error.downcast_ref::<ProjectHeadAdvanceRefusal>() {
            Some(ProjectHeadAdvanceRefusal::Conflict { observed, .. }) => {
                return Err(supersede_candidate_publication(
                    &state,
                    &session,
                    &publication_authority,
                    &invocation_root_id,
                    &publication_operation_id,
                    observed.as_deref(),
                )?);
            }
            Some(refusal) => {
                return Err(publication_not_applied(
                    &state,
                    &session,
                    &publication_authority,
                    &invocation_root_id,
                    &publication_operation_id,
                    refusal,
                )?);
            }
            None => {}
        }
        ryeos_app::authoritative_root_fact::append_once(
            &state,
            &invocation_root_id,
            "hosted_candidate.publication_unknown",
            &publication_operation_id,
            candidate_publication_result_payload(
                &session,
                &publication_authority,
                &invocation_root_id,
                &publication_operation_id,
                "unknown",
                false,
            ),
        )
        .map_err(internal)?;
        state
            .state_store
            .settle_dedicated_candidate_publication(
                &session.placement_thread_id,
                source_candidate,
                &invocation_root_id,
                &publication_operation_id,
                &format!("publication_unknown:{candidate}"),
            )
            .map_err(internal)?;
        ryeos_app::dedicated_session_service::notify_projection_change(
            &session.placement_thread_id,
        );
        return Err(HandlerError::Internal(format!(
            "candidate publication outcome is unknown after HEAD contact: {error}"
        )));
    }
    ryeos_app::authoritative_root_fact::append_once(
        &state,
        &invocation_root_id,
        "hosted_candidate.published",
        &publication_operation_id,
        candidate_publication_result_payload(
            &session,
            &publication_authority,
            &invocation_root_id,
            &publication_operation_id,
            "published",
            false,
        ),
    )
    .map_err(internal)?;
    state
        .state_store
        .settle_dedicated_candidate_publication(
            &session.placement_thread_id,
            source_candidate,
            &invocation_root_id,
            &publication_operation_id,
            &format!("published:{candidate}"),
        )
        .map_err(internal)?;
    ryeos_app::dedicated_session_service::notify_projection_change(&session.placement_thread_id);
    Ok(json!({
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "snapshot_hash":candidate,
        "previous_hash":base_snapshot_hash,
        "candidate_validation_hash":candidate_validation_hash,
        "candidate_evaluation_hash":candidate_evaluation_hash,
        "published":true,
    }))
}

/// Whether a disposition operation (qualification or discard) runs inside
/// the session it disposes of: the session root itself or any member of the
/// session's chain, inline callback children included. Work inside a
/// session never qualifies or discards that session's candidate.
fn disposition_inside_session(
    thread_id: &str,
    chain_root_id: &str,
    session_chain_root_id: &str,
) -> bool {
    chain_root_id == session_chain_root_id || thread_id == session_chain_root_id
}

/// A candidate qualification is a direct invocation: its own chain root,
/// outside the session's chain and never the session itself. An inline
/// callback child of a thread in the session's own chain is refused exactly
/// as discard refuses it, and a member of any other chain is refused.
fn qualification_placement_admitted(
    thread_id: &str,
    chain_root_id: &str,
    session_chain_root_id: &str,
    placement: &ryeos_app::state_store::RecordedThreadPlacement,
) -> bool {
    use ryeos_app::state_store::RecordedThreadPlacement;
    if disposition_inside_session(thread_id, chain_root_id, session_chain_root_id) {
        return false;
    }
    match placement {
        RecordedThreadPlacement::Root => chain_root_id == thread_id,
        RecordedThreadPlacement::InProcessMember {
            chain_root_id: _,
            upstream_thread_id: _,
        } => false,
        RecordedThreadPlacement::OtherMember { chain_root_id: _ } => false,
    }
}

/// A candidate discard is a direct invocation (its own chain root, never the
/// session itself) or an inline callback child, with proven in-process
/// lineage, of a thread outside the session's chain. Work inside the session
/// cannot discard its own session, and a member without in-process lineage
/// is refused.
fn discard_placement_admitted(
    thread_id: &str,
    chain_root_id: &str,
    session_chain_root_id: &str,
    placement: &ryeos_app::state_store::RecordedThreadPlacement,
) -> bool {
    use ryeos_app::state_store::RecordedThreadPlacement;
    if disposition_inside_session(thread_id, chain_root_id, session_chain_root_id) {
        return false;
    }
    match placement {
        RecordedThreadPlacement::Root => chain_root_id == thread_id,
        RecordedThreadPlacement::InProcessMember {
            chain_root_id: born_in,
            upstream_thread_id: _,
        } => born_in == chain_root_id,
        RecordedThreadPlacement::OtherMember { chain_root_id: _ } => false,
    }
}

/// The candidate disposition operation whose invocation placement is judged.
#[derive(Debug, Clone, Copy)]
enum DispositionOperation {
    Qualification,
    Discard,
}

impl DispositionOperation {
    fn label(self) -> &'static str {
        match self {
            Self::Qualification => "candidate qualification",
            Self::Discard => "candidate discard",
        }
    }

    fn admitted(
        self,
        thread_id: &str,
        chain_root_id: &str,
        session_chain_root_id: &str,
        placement: &ryeos_app::state_store::RecordedThreadPlacement,
    ) -> bool {
        match self {
            Self::Qualification => qualification_placement_admitted(
                thread_id,
                chain_root_id,
                session_chain_root_id,
                placement,
            ),
            Self::Discard => discard_placement_admitted(
                thread_id,
                chain_root_id,
                session_chain_root_id,
                placement,
            ),
        }
    }
}

/// Refuse a disposition whose recorded invocation root sits in a placement
/// the operation does not admit. Reads only; callers run it before any
/// durable write so a refusal never leaves a reservation or a fact behind.
fn require_disposition_placement(
    state: &AppState,
    root_id: &str,
    session_chain_root_id: &str,
    operation: DispositionOperation,
) -> Result<(), HandlerError> {
    let label = operation.label();
    let invocation = state
        .state_store
        .get_thread(root_id)
        .map_err(internal)?
        .ok_or_else(|| internal(format!("{label} invocation root is not recorded")))?;
    let placement = state
        .state_store
        .recorded_thread_placement(root_id)
        .map_err(internal)?;
    if invocation.thread_id != root_id {
        return Err(internal(format!(
            "{label} invocation root has a contradictory identity"
        )));
    }
    if disposition_inside_session(root_id, &invocation.chain_root_id, session_chain_root_id) {
        return Err(HandlerError::BadRequest(format!(
            "{label} refused: invocation `{root_id}` runs inside the session's own chain \
             `{session_chain_root_id}`; a session's candidate is disposed of only from outside \
             that session"
        )));
    }
    if !operation.admitted(
        root_id,
        &invocation.chain_root_id,
        session_chain_root_id,
        &placement,
    ) {
        return Err(HandlerError::BadRequest(format!(
            "{label} refused: invocation `{root_id}` in chain `{}` is not a placement admitted \
             for {label}",
            invocation.chain_root_id
        )));
    }
    Ok(())
}

fn internal(error: impl std::fmt::Display) -> HandlerError {
    HandlerError::Internal(error.to_string())
}

pub const STATUS_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:worker-executions/status",
    endpoint: "worker-executions.status",
    availability: ServiceAvailability::Both,
    required_caps: &["ryeos.execute.service.worker-executions/status"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: StatusRequest = crate::handler_error::parse_request(params)?;
            status(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const CANDIDATE_RESULT_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:worker-executions/candidate-result",
    endpoint: "worker-executions.candidate-result",
    availability: ServiceAvailability::Both,
    required_caps: &["ryeos.execute.service.worker-executions/candidate-result"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: ryeos_app::hosted_candidate_result::HostedCandidateResultRequest =
                crate::handler_error::parse_request(params)?;
            candidate_result(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const CHECKPOINT_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:worker-executions/checkpoint",
    endpoint: "worker-executions.checkpoint",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.worker-executions/checkpoint"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: CheckpointRequest = crate::handler_error::parse_request(params)?;
            checkpoint(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const RESUME_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:worker-executions/resume",
    endpoint: "worker-executions.resume",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.worker-executions/resume"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: ResumeRequest = crate::handler_error::parse_request(params)?;
            resume(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const HANDOFF_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:worker-executions/handoff",
    endpoint: "worker-executions.handoff",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.worker-executions/handoff"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: HandoffRequest = crate::handler_error::parse_request(params)?;
            handoff(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const HANDOFF_PREFLIGHT_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:worker-executions/handoff-preflight",
    endpoint: "worker-executions.handoff-preflight",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.worker-executions/handoff-preflight"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: HandoffPreflightRequest = crate::handler_error::parse_request(params)?;
            handoff_preflight(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const COMMAND_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:worker-executions/command",
    endpoint: "worker-executions.command",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.worker-executions/command"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: CommandRequest = crate::handler_error::parse_request(params)?;
            command(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const COMMAND_OBSERVATION_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:worker-executions/command-observation",
    endpoint: "worker-executions.command-observation",
    availability: ServiceAvailability::Both,
    required_caps: &["ryeos.execute.service.worker-executions/command-observation"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: CommandObservationRequest = crate::handler_error::parse_request(params)?;
            command_observation(req, ctx, state)
                .await
                .map_err(Into::into)
        })
    },
};

pub const APPROVALS_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:worker-executions/approvals",
    endpoint: "worker-executions.approvals",
    availability: ServiceAvailability::Both,
    required_caps: &["ryeos.execute.service.worker-executions/approvals"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: ApprovalListRequest = crate::handler_error::parse_request(params)?;
            approvals(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const RESOLVE_APPROVAL_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:worker-executions/resolve-approval",
    endpoint: "worker-executions.resolve-approval",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.worker-executions/resolve-approval"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: ApprovalResolveRequest = crate::handler_error::parse_request(params)?;
            resolve_approval(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const TERMINATE_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:worker-executions/terminate",
    endpoint: "worker-executions.terminate",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.worker-executions/terminate"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: TerminateRequest = crate::handler_error::parse_request(params)?;
            terminate(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const PUBLISH_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:worker-executions/publish",
    endpoint: "worker-executions.publish",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &[
        "ryeos.execute.service.worker-executions/publish",
        ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY,
    ],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: PublishRequest = crate::handler_error::parse_request(params)?;
            publish(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const VALIDATE_CANDIDATE_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:worker-executions/validate-candidate-closure-and-base",
    endpoint: "worker-executions.validate-candidate-closure-and-base",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.worker-executions/validate-candidate-closure-and-base"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: ValidateCandidateRequest = crate::handler_error::parse_request(params)?;
            validate_candidate_closure_and_base(req, ctx, state)
                .await
                .map_err(Into::into)
        })
    },
};

pub const START_CANDIDATE_EVALUATION_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:worker-executions/start-candidate-evaluation",
    endpoint: "worker-executions.start-candidate-evaluation",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.worker-executions/start-candidate-evaluation"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: StartCandidateEvaluationRequest = crate::handler_error::parse_request(params)?;
            start_candidate_evaluation(req, ctx, state)
                .await
                .map_err(Into::into)
        })
    },
};

pub const START_CANDIDATE_INTEGRATION_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:worker-executions/start-candidate-integration",
    endpoint: "worker-executions.start-candidate-integration",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.worker-executions/start-candidate-integration"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: StartCandidateIntegrationRequest =
                crate::handler_error::parse_request(params)?;
            start_candidate_integration(req, ctx, state)
                .await
                .map_err(Into::into)
        })
    },
};

pub const QUALIFY_CANDIDATE_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:worker-executions/qualify-candidate",
    endpoint: "worker-executions.qualify-candidate",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.worker-executions/qualify-candidate"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: QualifyCandidateRequest = crate::handler_error::parse_request(params)?;
            qualify_candidate(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const DISCARD_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:worker-executions/discard",
    endpoint: "worker-executions.discard",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.worker-executions/discard"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: DiscardRequest = crate::handler_error::parse_request(params)?;
            discard(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
#[path = "dedicated_sessions/evaluator_contract_tests.rs"]
mod evaluator_contract_tests;

#[cfg(test)]
mod tests {
    use super::{
        BaseConfigFacts, CHANGED_PATHS_MAX_BYTES, CHANGED_PATHS_MAX_ENTRIES,
        StartCandidateEvaluationRequest, base_config_testimony, changed_paths_between,
        changed_paths_digest, changed_paths_testimony, refuse_reserved_base_config,
        refuse_reserved_snapshot_parameters, seal_base_config, seal_changed_paths,
        seal_snapshot_hashes, start_candidate_evaluation,
    };

    fn facts(kind: &str, trusted: bool, hash: &str) -> BaseConfigFacts {
        BaseConfigFacts {
            kind: kind.to_owned(),
            in_base_project: true,
            trusted,
            content_hash: hash.to_owned(),
            composed_value: json!({"checks": [{"id": "a", "kind": "path_exists", "path": "x"}]}),
        }
    }

    #[test]
    fn a_trusted_base_config_is_sealed_with_its_digest_and_value() {
        let testimony = base_config_testimony(
            "config:p/checks",
            Ok(facts("config", true, &"d".repeat(64))),
        );
        assert_eq!(testimony["trusted"], json!(true));
        assert_eq!(testimony["digest"], json!("d".repeat(64)));
        assert_eq!(testimony["ref"], json!("config:p/checks"));
        assert!(testimony["value"]["checks"].is_array());
    }

    #[test]
    fn an_untrusted_unreadable_or_wrongly_kinded_base_config_seals_no_checks() {
        for read in [
            Ok(facts("config", false, &"d".repeat(64))),
            Ok(facts("tool", true, &"d".repeat(64))),
            Err("the item was not found".to_owned()),
        ] {
            let testimony = base_config_testimony("config:p/checks", read);
            assert_eq!(testimony["trusted"], json!(false));
            assert!(testimony["digest"].is_null());
            assert!(testimony["value"].is_null());
            assert!(
                testimony["reason"]
                    .as_str()
                    .is_some_and(|reason| !reason.is_empty())
            );
        }
    }

    #[test]
    fn a_bundle_supplied_config_under_the_same_ref_seals_untrusted() {
        let mut bundle_item = facts("config", true, &"d".repeat(64));
        bundle_item.in_base_project = false;
        let testimony = base_config_testimony("config:p/checks", Ok(bundle_item));
        assert_eq!(testimony["trusted"], json!(false));
        assert!(testimony["value"].is_null());
        assert!(
            testimony["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("installed bundle"))
        );
    }

    #[test]
    fn the_sealed_parameters_change_when_the_base_config_changes() {
        let parameters = json!({"candidate_snapshot_hash": "a", "base_snapshot_hash": "b"});
        let first = seal_base_config(
            parameters.clone(),
            base_config_testimony(
                "config:p/checks",
                Ok(facts("config", true, &"1".repeat(64))),
            ),
        );
        let second = seal_base_config(
            parameters.clone(),
            base_config_testimony(
                "config:p/checks",
                Ok(facts("config", true, &"2".repeat(64))),
            ),
        );
        let untrusted = seal_base_config(
            parameters,
            base_config_testimony(
                "config:p/checks",
                Ok(facts("config", false, &"1".repeat(64))),
            ),
        );
        // The admitted parameters digest is a function of these exact values.
        assert_ne!(first, second);
        assert_ne!(first, untrusted);
        assert_eq!(first["candidate_snapshot_hash"], json!("a"));
    }

    #[test]
    fn a_caller_cannot_supply_the_base_config_parameter() {
        assert!(refuse_reserved_base_config(&json!({"base_config": {"trusted": true}})).is_err());
        assert!(refuse_reserved_base_config(&json!(["not", "an", "object"])).is_err());
        refuse_reserved_base_config(&json!({"candidate_snapshot_hash": "a"})).unwrap();
        refuse_reserved_base_config(&serde_json::Value::Null).unwrap();
    }

    #[test]
    fn a_caller_cannot_supply_either_snapshot_hash() {
        for name in ["candidate_snapshot_hash", "base_snapshot_hash"] {
            let mut parameters = serde_json::Map::new();
            parameters.insert(name.to_owned(), json!("a".repeat(64)));
            let error = refuse_reserved_snapshot_parameters(&serde_json::Value::Object(parameters))
                .expect_err("a caller-named snapshot hash is refused");
            assert!(format!("{error:?}").contains(name), "{error:?}");
        }
        refuse_reserved_snapshot_parameters(&json!({"accept_unchecked": true})).unwrap();
        refuse_reserved_snapshot_parameters(&serde_json::Value::Null).unwrap();
    }

    #[test]
    fn evaluator_parameters_that_are_not_an_object_are_refused_not_dropped() {
        for parameters in [
            json!(["accept_unchecked"]),
            json!("accept_unchecked"),
            json!(true),
            json!(7),
        ] {
            let error = refuse_reserved_snapshot_parameters(&parameters)
                .expect_err("a non-object is refused before sealing");
            assert!(
                matches!(&error, crate::handler_error::HandlerError::BadRequest(message) if message.contains("must be an object")),
                "{parameters}: {error:?}"
            );
        }
    }

    #[test]
    fn the_sealed_snapshot_hashes_are_the_daemons_values() {
        let sealed = seal_snapshot_hashes(json!({"accept_unchecked": true}), "c", "b");
        assert_eq!(
            sealed,
            json!({"accept_unchecked": true, "candidate_snapshot_hash": "c", "base_snapshot_hash": "b"})
        );
        assert_eq!(
            seal_snapshot_hashes(serde_json::Value::Null, "c", "b"),
            json!({"candidate_snapshot_hash": "c", "base_snapshot_hash": "b"})
        );
    }

    /// A caller passing another snapshot as the candidate or the base is
    /// refused by the evaluation service itself, and nothing is launched.
    #[tokio::test]
    async fn an_evaluation_naming_its_own_snapshot_hash_is_refused_and_launches_nothing() {
        let (_tmp, _owner, state) = crate::test_support::build_test_state();
        let state = std::sync::Arc::new(state);
        for name in ["candidate_snapshot_hash", "base_snapshot_hash"] {
            let mut parameters = serde_json::Map::new();
            parameters.insert(name.to_owned(), json!("c".repeat(64)));
            let request: StartCandidateEvaluationRequest = serde_json::from_value(json!({
                "chain_root_id": "T-source",
                "candidate_snapshot_hash": "a".repeat(64),
                "candidate_validation_hash": "b".repeat(64),
                "evaluator_item_ref": "tool:ryeos/core/evaluate/declared",
                "evaluator_parameters": serde_json::Value::Object(parameters),
                "launch_id": "L-0123456789abcdef0123456789abcdef",
            }))
            .unwrap();
            let context = crate::handler_context::HandlerContext::new_with_authority(
                "fp:owner".to_owned(),
                vec!["*".to_owned()],
                true,
                None,
                None,
            );
            let error = start_candidate_evaluation(request, context, state.clone())
                .await
                .expect_err("a caller-named snapshot hash is refused");
            assert!(
                matches!(&error, crate::handler_error::HandlerError::BadRequest(message) if message.contains(name)),
                "{error:?}"
            );
        }
        assert!(
            state.state_store.list_threads(100).unwrap().is_empty(),
            "a refused evaluation launches no thread"
        );
    }

    #[test]
    fn a_caller_cannot_supply_the_changed_paths_parameter() {
        assert!(refuse_reserved_base_config(&json!({"changed_paths": {"paths": []}})).is_err());
        assert!(
            refuse_reserved_base_config(&json!({"base_config": {}, "changed_paths": []})).is_err()
        );
    }

    fn tree(entries: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
        entries
            .iter()
            .map(|(path, hash)| ((*path).to_owned(), (*hash).to_owned()))
            .collect()
    }

    #[test]
    fn the_changed_set_holds_added_changed_and_deleted_paths_sorted() {
        let base = tree(&[
            ("a.txt", "1"),
            ("b.txt", "2"),
            ("c.txt", "3"),
            ("same", "9"),
        ]);
        let candidate = tree(&[
            ("a.txt", "1"),
            ("b.txt", "22"),
            ("d.txt", "4"),
            ("same", "9"),
        ]);
        assert_eq!(
            changed_paths_between(&base, &candidate),
            vec!["b.txt".to_owned(), "c.txt".to_owned(), "d.txt".to_owned()]
        );
        // A rename is a delete and an add.
        let renamed = tree(&[
            ("new.txt", "1"),
            ("b.txt", "2"),
            ("c.txt", "3"),
            ("same", "9"),
        ]);
        assert_eq!(
            changed_paths_between(&base, &renamed),
            vec!["a.txt".to_owned(), "new.txt".to_owned()]
        );
        assert!(changed_paths_between(&base, &base).is_empty());
    }

    #[test]
    fn both_callers_of_the_shared_function_give_one_digest_for_one_pair() {
        let base = tree(&[("a.txt", "1"), ("b.txt", "2")]);
        let candidate = tree(&[("a.txt", "1"), ("b.txt", "3"), ("c.txt", "4")]);
        // The closure evidence digests the list it computed; the evaluator's
        // sealed parameter carries the digest of the list it computed. Both
        // come from changed_paths_between over the same pair.
        let evidence_digest =
            changed_paths_digest(&changed_paths_between(&base, &candidate)).unwrap();
        let sealed = changed_paths_testimony(&changed_paths_between(&base, &candidate)).unwrap();
        assert_eq!(sealed["digest"], json!(evidence_digest));
        assert_eq!(sealed["count"], json!(2));
        assert_eq!(sealed["paths"], json!(["b.txt", "c.txt"]));
        assert_eq!(sealed["reason"], Value::Null);
        let other = changed_paths_between(&base, &tree(&[("a.txt", "1")]));
        assert_ne!(changed_paths_digest(&other).unwrap(), evidence_digest);
    }

    #[test]
    fn a_changed_set_past_the_entry_or_byte_bound_seals_null_with_its_exact_count() {
        let many: Vec<String> = (0..=CHANGED_PATHS_MAX_ENTRIES)
            .map(|n| format!("f{n}"))
            .collect();
        let sealed = changed_paths_testimony(&many).unwrap();
        assert_eq!(sealed["paths"], Value::Null);
        assert_eq!(sealed["count"], json!(many.len()));
        assert_eq!(
            sealed["digest"],
            json!(changed_paths_digest(&many).unwrap())
        );
        assert!(sealed["reason"].as_str().unwrap().contains("changed paths"));
        let long = vec!["x".repeat(CHANGED_PATHS_MAX_BYTES + 1)];
        let sealed = changed_paths_testimony(&long).unwrap();
        assert_eq!(sealed["paths"], Value::Null);
        assert_eq!(sealed["count"], json!(1));
        assert!(sealed["reason"].as_str().unwrap().contains("bytes"));
        let at_the_bound: Vec<String> = (0..CHANGED_PATHS_MAX_ENTRIES)
            .map(|n| format!("f{n}"))
            .collect();
        assert!(changed_paths_testimony(&at_the_bound).unwrap()["paths"].is_array());
    }

    #[test]
    fn sealing_changed_paths_replaces_a_stale_value_and_keeps_the_other_parameters() {
        let sealed = seal_changed_paths(
            json!({"candidate_snapshot_hash": "a", "base_config": {"ref": "x"}}),
            json!({"count": 0}),
        );
        assert_eq!(sealed["candidate_snapshot_hash"], json!("a"));
        assert_eq!(sealed["base_config"]["ref"], json!("x"));
        assert_eq!(sealed["changed_paths"]["count"], json!(0));
    }

    #[test]
    fn candidate_publication_pairing_accepts_each_admitted_pairing_and_only_exact_fences() {
        use ryeos_app::runtime_db::DedicatedCandidateDisposition::{
            OwnerDecision, RetainedForReview,
        };
        use ryeos_state::objects::PinnedTerminalPublication::{
            Discard, RetainCurrentHead, RetainResult,
        };
        let owner: ryeos_state::principal_id::PrincipalId =
            format!("pid:v1:{}", "a".repeat(64)).parse().unwrap();
        let name = |value: &str| ryeos_state::project_identity::ProjectName::new(value).unwrap();
        let expected =
            ryeos_state::project_identity::ProjectHeadKey::owned_by(&owner, &name("demo"));
        let base = "b".repeat(64);
        let pin = |principal_key: &str, project: &str, expected: &str| RetainCurrentHead {
            owner_component: principal_key.to_owned(),
            project_hash: lillux::sha256_hex(project.as_bytes()),
            expected_hash: expected.to_owned(),
        };
        let owner_key = owner.storage_component();
        let owner_key = owner_key.as_str();
        let path = "demo";
        let good = pin(owner_key, path, &base);
        let check = |disposition, publication: &_| {
            super::candidate_publication_pairing_matches(disposition, publication, &expected, &base)
                .unwrap()
        };
        // Interactive: the destination is required, exactly.
        assert!(check(&OwnerDecision, &good));
        assert!(!check(&OwnerDecision, &RetainResult));
        // Bounded review: a bare retained result, or a destination that is exact.
        assert!(check(&RetainedForReview, &RetainResult));
        assert!(check(&RetainedForReview, &good));
        // A carried destination that names another owner, project or base is
        // refused under either disposition.
        for disposition in [&OwnerDecision, &RetainedForReview] {
            let other_owner = format!("pid-v1-{}", "d".repeat(64));
            assert!(!check(disposition, &pin(&other_owner, path, &base)));
            assert!(!check(disposition, &pin(owner_key, "other", &base)));
            assert!(!check(disposition, &pin(owner_key, path, &"c".repeat(64))));
            assert!(!check(disposition, &Discard));
        }
    }
    #[test]
    fn a_project_item_standing_in_for_a_bundle_item_is_not_an_accepted_evaluator() {
        // A project's own evaluator, under its own ref, is fine.
        super::refuse_project_item_standing_for_a_bundle_item("base_project_generation", false)
            .unwrap();
        // The bundle's own item is fine.
        super::refuse_project_item_standing_for_a_bundle_item("installed_bundle", false).unwrap();
        // A project file that took a bundle item's ref is refused.
        let refused =
            super::refuse_project_item_standing_for_a_bundle_item("base_project_generation", true)
                .unwrap_err();
        assert!(
            format!("{refused:?}").contains("standing in for an installed bundle item"),
            "{refused:?}"
        );
    }

    #[test]
    fn a_sealed_identity_must_name_the_targeted_head() {
        use ryeos_state::project_identity::{
            LogicalProject, LogicalProjectAbsence, ProjectHeadKey, ProjectIdentity, ProjectName,
        };
        let owner: ryeos_state::principal_id::PrincipalId =
            format!("pid:v1:{}", "a".repeat(64)).parse().unwrap();
        let other: ryeos_state::principal_id::PrincipalId =
            format!("pid:v1:{}", "c".repeat(64)).parse().unwrap();
        let name = |value: &str| ProjectName::new(value).unwrap();
        let head = ProjectHeadKey::owned_by(&owner, &name("demo"));
        let sealed = |owner: &ryeos_state::principal_id::PrincipalId, project: &str| {
            LogicalProject::Stated(ProjectIdentity::new(owner.clone(), name(project)))
        };
        super::require_sealed_identity_matches(&sealed(&owner, "demo"), &head).unwrap();
        super::require_sealed_identity_matches(
            &LogicalProject::Absent(LogicalProjectAbsence::ForeignHeadNotHeld),
            &head,
        )
        .unwrap();
        for mismatch in [sealed(&owner, "renamed"), sealed(&other, "demo")] {
            match super::require_sealed_identity_matches(&mismatch, &head) {
                Err(super::HandlerError::Conflict(message)) => assert!(
                    message.starts_with("candidate_project_identity_mismatch:"),
                    "{message}"
                ),
                other => panic!("a sealed mismatch must refuse by code: {other:?}"),
            }
        }
    }

    use super::{discard_placement_admitted, qualification_placement_admitted};

    #[test]
    fn qualification_admits_only_direct_roots_outside_the_session_chain() {
        use ryeos_app::state_store::RecordedThreadPlacement;
        let member = |chain: &str| RecordedThreadPlacement::InProcessMember {
            chain_root_id: chain.to_owned(),
            upstream_thread_id: "T-placement".to_owned(),
        };
        let check = |thread: &str, chain: &str, placement: &RecordedThreadPlacement| {
            qualification_placement_admitted(thread, chain, "T-session", placement)
        };
        assert!(check(
            "T-qualify",
            "T-qualify",
            &RecordedThreadPlacement::Root
        ));
        // The session itself and an inline child of the session's own chain
        // are refused, as discard refuses them.
        assert!(!check(
            "T-session",
            "T-session",
            &RecordedThreadPlacement::Root
        ));
        assert!(!check("T-qualify", "T-session", &member("T-session")));
        assert!(!discard_placement_admitted(
            "T-qualify",
            "T-session",
            "T-session",
            &member("T-session")
        ));
        // Stricter than discard: an inline child of another chain, which
        // discard admits, is refused for qualification.
        assert!(discard_placement_admitted(
            "T-qualify",
            "T-operator",
            "T-session",
            &member("T-operator")
        ));
        assert!(!check("T-qualify", "T-operator", &member("T-operator")));
        // Members of other chains, and members without proven lineage.
        assert!(!check("T-qualify", "T-unrelated", &member("T-unrelated")));
        assert!(!check("T-qualify", "T-session", &member("T-unrelated")));
        assert!(!check(
            "T-qualify",
            "T-session",
            &RecordedThreadPlacement::OtherMember {
                chain_root_id: "T-session".to_owned()
            }
        ));
    }

    fn placement_thread(
        thread_id: &str,
        chain_root_id: &str,
    ) -> ryeos_app::state_store::NewThreadRecord {
        let captured_history_policy = (thread_id == chain_root_id).then(|| {
            let hash = "a".repeat(64);
            ryeos_state::objects::CapturedThreadHistoryPolicy {
                retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
                canonical_item_ref: "directive:test".to_owned(),
                item_content_hash: hash.clone(),
                item_signer_fingerprint: Some(hash.clone()),
                item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
                kind_schema_content_hash: hash,
                resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                    node_policy:
                        ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(),
                },
            }
        });
        ryeos_app::state_store::NewThreadRecord {
            thread_id: thread_id.to_owned(),
            chain_root_id: chain_root_id.to_owned(),
            kind: "directive".to_owned(),
            item_ref: "directive:test".to_owned(),
            executor_ref: "native:test".to_owned(),
            launch_mode: "wait".to_owned(),
            current_site_id: "site:test".to_owned(),
            origin_site_id: "site:test".to_owned(),
            upstream_thread_id: (thread_id != chain_root_id).then(|| chain_root_id.to_owned()),
            requested_by: Some("fp:test".to_owned()),
            backend_kind: None,
            project_root: None,
            project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
            base_project_snapshot_hash: None,
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy,
            owner: None,
        }
    }

    /// Birth `child_id` as an inline in-process child of the root
    /// `parent_id`, with the lineage the placement judgement proves.
    fn birth_inline_child(
        store: &ryeos_app::state_store::StateStore,
        parent_id: &str,
        child_id: &str,
    ) -> ryeos_app::state_store::InProcessHandlerControl {
        let owner = store
            .register_in_process_handler(child_id)
            .expect("register in-process child owner");
        let metadata = ryeos_app::launch_metadata::RuntimeLaunchMetadata::default()
            .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::InProcessHandler)
            .with_in_process_lifecycle_authority(
                ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_NON_RECOVERABLE,
            );
        let _birth = store
            .create_in_process_child_with_events_and_launch_metadata(
                &placement_thread(child_id, parent_id),
                vec![ryeos_app::state_store::NewEventRecord {
                    event_type: ryeos_state::event_types::THREAD_STARTED.to_owned(),
                    storage_class: "indexed".to_owned(),
                    payload: serde_json::json!({}),
                }],
                &metadata,
                &owner,
            )
            .expect("publish in-process child");
        owner
    }

    #[test]
    fn disposition_placement_is_refused_before_any_durable_write() {
        use super::{DispositionOperation, require_disposition_placement};
        use ryeos_app::state_store::RecordedThreadPlacement;
        let root = tempfile::tempdir().expect("tempdir");
        let (store_owner, state) =
            ryeos_app::state::test_support::build(root.path()).expect("test application");
        let store = &state.state_store;
        for root_id in ["T-session", "T-operator", "T-qualify"] {
            store
                .create_thread_for_test(&placement_thread(root_id, root_id))
                .expect("root thread");
        }
        let _session_child = birth_inline_child(store, "T-session", "T-session-child");
        let _operator_child = birth_inline_child(store, "T-operator", "T-operator-child");
        assert!(matches!(
            store
                .recorded_thread_placement("T-session-child")
                .expect("placement"),
            RecordedThreadPlacement::InProcessMember {
                chain_root_id: _,
                upstream_thread_id: _
            }
        ));
        let judge = |root_id: &str, operation: DispositionOperation| {
            require_disposition_placement(&state, root_id, "T-session", operation)
        };
        let refusal = |result: Result<(), crate::handler_error::HandlerError>| match result {
            Err(crate::handler_error::HandlerError::BadRequest(message)) => message,
            other => panic!("expected a BadRequest refusal, got {other:?}"),
        };
        // A direct root outside the session is admitted for both.
        judge("T-qualify", DispositionOperation::Qualification).expect("direct qualification");
        judge("T-qualify", DispositionOperation::Discard).expect("direct discard");

        // An inline child of the session's own chain is refused by both,
        // naming the reason. The judgement only reads, and both handlers run
        // it before their reservation, reconcile and fact append.
        for operation in [
            DispositionOperation::Qualification,
            DispositionOperation::Discard,
        ] {
            let message = refusal(judge("T-session-child", operation));
            assert!(
                message.contains("runs inside the session's own chain `T-session`"),
                "{message}"
            );
            let message = refusal(judge("T-session", operation));
            assert!(
                message.contains("inside the session's own chain"),
                "{message}"
            );
        }

        // An inline child of another chain: discard admits it, qualification
        // refuses it.
        judge("T-operator-child", DispositionOperation::Discard).expect("inline discard");
        let message = refusal(judge(
            "T-operator-child",
            DispositionOperation::Qualification,
        ));
        assert!(
            message.contains("is not a placement admitted for candidate qualification"),
            "{message}"
        );
        drop(state);
        drop(store_owner);
    }

    #[test]
    fn discard_admits_roots_and_inline_children_outside_the_session_chain() {
        use ryeos_app::state_store::RecordedThreadPlacement;
        let member = |chain: &str| RecordedThreadPlacement::InProcessMember {
            chain_root_id: chain.to_owned(),
            upstream_thread_id: "T-operator-graph".to_owned(),
        };
        let check = |thread: &str, chain: &str, placement: &RecordedThreadPlacement| {
            discard_placement_admitted(thread, chain, "T-session", placement)
        };
        assert!(check(
            "T-discard",
            "T-discard",
            &RecordedThreadPlacement::Root
        ));
        assert!(check("T-discard", "T-operator", &member("T-operator")));
        // The session itself and work inside the session's chain.
        assert!(!check(
            "T-session",
            "T-session",
            &RecordedThreadPlacement::Root
        ));
        assert!(!check("T-discard", "T-session", &member("T-session")));
        // A chain other than the one its lineage proves.
        assert!(!check("T-discard", "T-unrelated", &member("T-operator")));
        assert!(!check(
            "T-discard",
            "T-operator",
            &RecordedThreadPlacement::OtherMember {
                chain_root_id: "T-operator".to_owned()
            }
        ));
    }
    use serde_json::{Value, json};

    use super::{
        BOUNDED_CANDIDATE_NOT_COMPLETED, CandidatePublicationRecovery, CheckpointRequest,
        CommandObservationRequest, CommandRequest, HandlerError, HandoffPreflightRequest,
        HandoffRequest, QualifyCandidateRequest, ResumeRequest, StartCandidateIntegrationRequest,
        classify_candidate_publication_recovery, decode_worker_handoff_service_response,
        exact_reaped_source_worker_authority, handoff_status_value, latest_handoff_job_for_chain,
        refuse_bounded_candidate_not_completed, validate_source_handoff_job_coordinates,
    };
    use ryeos_app::worker_handoff::{
        WORKER_SESSION_HANDOFF_OPERATION, WorkerHandoffJobRole, WorkerSessionHandoffJobOperation,
    };
    use ryeos_state::{NewSyncJob, TrustStore};

    #[test]
    fn candidate_return_preserves_interactive_and_completed_bounded_root_lifecycles() {
        use ryeos_app::runtime_db::DedicatedCandidateDisposition::{
            OwnerDecision, RetainedForReview,
        };
        use ryeos_state::objects::ThreadStatus;
        for session_state in ["frozen", "publish_ready"] {
            assert_eq!(
                super::candidate_result_root_status(
                    &OwnerDecision,
                    session_state,
                    Some("completed"),
                    Some("retained"),
                )
                .unwrap(),
                ThreadStatus::Running
            );
        }
        for session_state in ["terminal", "publish_ready"] {
            assert_eq!(
                super::candidate_result_root_status(
                    &RetainedForReview,
                    session_state,
                    Some("completed"),
                    Some("retained_for_review"),
                )
                .unwrap(),
                ThreadStatus::Completed
            );
        }
        for (disposition, state, reason, publication) in [
            (OwnerDecision, "terminal", "completed", "retained"),
            (
                OwnerDecision,
                "publish_ready",
                "completed",
                "retained_for_review",
            ),
            (
                RetainedForReview,
                "terminal",
                "cancelled",
                "retained_for_review",
            ),
            (RetainedForReview, "terminal", "completed", "retained"),
            (
                RetainedForReview,
                "outcome_unknown",
                "completed",
                "retained_for_review",
            ),
            (
                RetainedForReview,
                "qualifying",
                "completed",
                "retained_for_review",
            ),
            (
                RetainedForReview,
                "terminal",
                "completed",
                "publication_unknown",
            ),
            (RetainedForReview, "terminal", "completed", "discarded"),
        ] {
            assert!(
                super::candidate_result_root_status(
                    &disposition,
                    state,
                    Some(reason),
                    Some(publication),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn bounded_candidate_return_rejects_changed_or_unrooted_terminal_testimony() {
        let mut testimony = serde_json::json!({
            "schema":"ryeos.bounded_worker_outcome.v1",
            "workspace":{"candidate_snapshot_hash":"c".repeat(64)},
            "outcome":{"kind":"completed","dimension":null,"approval":null},
        });
        let operation_id = ryeos_state::objects::canonical_value_digest(&testimony).unwrap();
        assert!(
            super::verify_candidate_result_terminal_fact_digest(&testimony, &operation_id).is_err()
        );
        testimony["operation_id"] = operation_id.clone().into();
        super::verify_candidate_result_terminal_fact_digest(&testimony, &operation_id).unwrap();
        let mut changed = testimony.clone();
        changed["workspace"]["candidate_snapshot_hash"] = "d".repeat(64).into();
        assert!(
            super::verify_candidate_result_terminal_fact_digest(&changed, &operation_id).is_err()
        );
        changed = testimony;
        changed["outcome"]["kind"] = "outcome_unknown".into();
        assert!(
            super::verify_candidate_result_terminal_fact_digest(&changed, &operation_id).is_err()
        );
    }

    #[test]
    fn candidate_terminal_uses_lifecycle_status_not_execution_outcome_labels() {
        use ryeos_state::objects::{ThreadSnapshotBuilder, ThreadStatus};
        let mut terminal = ThreadSnapshotBuilder::new(
            "T-evaluator",
            "T-evaluator",
            "tool",
            "tool:test/evaluate",
            "runtime:test",
        )
        .status(ThreadStatus::Completed)
        .build();
        // The installed subprocess evaluator reported this exact terminal
        // combination. No outcome-code allowlist belongs at this boundary.
        for outcome in [
            None,
            Some("success"),
            Some("exit:0"),
            Some("verifier_complete"),
        ] {
            terminal.outcome_code = outcome.map(str::to_owned);
            assert!(super::candidate_execution_succeeded(&terminal));
        }
        terminal.outcome_code = Some("exit:0".to_owned());
        for status in [
            ThreadStatus::Created,
            ThreadStatus::Running,
            ThreadStatus::Failed,
            ThreadStatus::Cancelled,
            ThreadStatus::Killed,
            ThreadStatus::TimedOut,
            ThreadStatus::Continued,
        ] {
            terminal.status = status;
            assert!(!super::candidate_execution_succeeded(&terminal));
        }
        terminal.status = ThreadStatus::Completed;
        terminal.error = Some(serde_json::json!({"code":"execution_failed"}));
        assert!(!super::candidate_execution_succeeded(&terminal));
    }

    #[test]
    fn candidate_evaluator_completion_does_not_override_negative_acceptance() {
        let candidate = "c".repeat(64);
        let base = "b".repeat(64);
        for accepted in [true, false] {
            let value = serde_json::json!({
                "schema_version":1,
                "candidate_snapshot_hash":candidate,
                "base_snapshot_hash":base,
                "accepted":accepted,
                "evidence":{},
            });
            let result =
                super::validate_candidate_evaluation_result(value.clone(), &candidate, &base)
                    .unwrap();
            assert_eq!(result.accepted, accepted);
            // A rejected candidate remains a valid negative evaluation, never
            // positive testimony merely because its evaluator completed.
            assert!(
                super::validate_candidate_evaluation_result(value.clone(), &base, &base).is_err()
            );
            assert!(
                super::validate_candidate_evaluation_result(value, &candidate, &candidate).is_err()
            );
        }
    }

    fn graph_evaluator_result(accepted: bool) -> Value {
        json!({
            "success": true,
            "graph_id": "candidate-evaluator",
            "definition_ref": "graph:test/candidate-evaluator",
            "effective_definition_digest": "d".repeat(64),
            "graph_run_id": "run-evaluator",
            "status": "completed",
            "steps": 2,
            "state": {"private_intermediate": 7},
            "result": {
                "schema_version": 1,
                "candidate_snapshot_hash": "c".repeat(64),
                "base_snapshot_hash": "b".repeat(64),
                "accepted": accepted,
                "evidence": {"fixture_count": 20},
            },
        })
    }

    #[test]
    fn candidate_evaluator_contract_selects_flat_or_exact_graph_return() {
        use super::{CandidateEvaluatorResultContract, validate_candidate_evaluation_payload};
        let candidate = "c".repeat(64);
        let base = "b".repeat(64);
        let definition = "d".repeat(64);
        for accepted in [true, false] {
            let graph = graph_evaluator_result(accepted);
            let payload = graph["result"].clone();
            let flat = validate_candidate_evaluation_payload(
                CandidateEvaluatorResultContract::Flat,
                payload.clone(),
                &candidate,
                &base,
            )
            .unwrap();
            let projected = validate_candidate_evaluation_payload(
                CandidateEvaluatorResultContract::Graph {
                    definition_ref: "graph:test/candidate-evaluator",
                    effective_definition_digest: &definition,
                },
                graph.clone(),
                &candidate,
                &base,
            )
            .unwrap();
            assert_eq!(flat.accepted, accepted);
            assert_eq!(projected.accepted, accepted);
            assert_eq!(flat.evidence, projected.evidence);
            assert_ne!(
                ryeos_state::objects::canonical_value_digest(&graph).unwrap(),
                ryeos_state::objects::canonical_value_digest(&payload).unwrap(),
            );
            // Neither lane guesses a different contract from the value shape.
            assert!(
                validate_candidate_evaluation_payload(
                    CandidateEvaluatorResultContract::Flat,
                    graph,
                    &candidate,
                    &base,
                )
                .is_err()
            );
            assert!(
                validate_candidate_evaluation_payload(
                    CandidateEvaluatorResultContract::Graph {
                        definition_ref: "graph:test/candidate-evaluator",
                        effective_definition_digest: &definition,
                    },
                    payload,
                    &candidate,
                    &base,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn candidate_graph_evaluator_refuses_nonterminal_errors_and_identity_substitution() {
        use super::{CandidateEvaluatorResultContract, validate_candidate_evaluation_payload};
        let candidate = "c".repeat(64);
        let base = "b".repeat(64);
        let definition = "d".repeat(64);
        let validate = |value| {
            validate_candidate_evaluation_payload(
                CandidateEvaluatorResultContract::Graph {
                    definition_ref: "graph:test/candidate-evaluator",
                    effective_definition_digest: &definition,
                },
                value,
                &candidate,
                &base,
            )
        };
        for status in [
            "valid",
            "invalid",
            "completed_with_errors",
            "continued",
            "error",
            "max_steps_exceeded",
            "cancelled",
            "killed",
        ] {
            let mut value = graph_evaluator_result(true);
            value["status"] = json!(status);
            assert!(validate(value).is_err(), "{status}");
        }
        for (field, replacement) in [
            ("success", json!(false)),
            ("definition_ref", json!("graph:test/other")),
            ("effective_definition_digest", json!("e".repeat(64))),
            ("errors_suppressed", json!(1)),
            (
                "errors",
                json!([{"step":1,"node":"probe","error":"failed"}]),
            ),
            ("error", json!("")),
            ("result", Value::Null),
            ("unknown_field", json!(true)),
        ] {
            let mut value = graph_evaluator_result(true);
            value[field] = replacement;
            assert!(validate(value).is_err(), "{field}");
        }
        let mut missing = graph_evaluator_result(true);
        missing.as_object_mut().unwrap().remove("result");
        assert!(validate(missing).is_err());
        for field in ["candidate_snapshot_hash", "base_snapshot_hash"] {
            let mut changed = graph_evaluator_result(true);
            changed["result"][field] = json!("f".repeat(64));
            assert!(validate(changed).is_err(), "{field}");
        }
    }

    #[test]
    fn graph_evaluator_full_result_identity_includes_unprojected_runtime_state() {
        use super::{CandidateEvaluatorResultContract, validate_candidate_evaluation_payload};
        let candidate = "c".repeat(64);
        let base = "b".repeat(64);
        let definition = "d".repeat(64);
        let original = graph_evaluator_result(true);
        let original_digest = ryeos_state::objects::canonical_value_digest(&original).unwrap();
        let mut changed = original.clone();
        changed["state"]["private_intermediate"] = json!(8);
        assert_eq!(original["result"], changed["result"]);
        let payload = validate_candidate_evaluation_payload(
            CandidateEvaluatorResultContract::Graph {
                definition_ref: "graph:test/candidate-evaluator",
                effective_definition_digest: &definition,
            },
            changed.clone(),
            &candidate,
            &base,
        )
        .unwrap();
        assert!(payload.accepted);
        // Fresh and retained testimony digest the complete Thread.result.
        // Authored-payload equivalence cannot substitute for that identity.
        assert_ne!(
            original_digest,
            ryeos_state::objects::canonical_value_digest(&changed).unwrap(),
        );
    }

    #[test]
    fn bounded_candidate_return_waits_for_exact_root_finalization() {
        use ryeos_state::objects::{ThreadSnapshotBuilder, ThreadStatus};
        let candidate = "c".repeat(64);
        let mut root = ThreadSnapshotBuilder::new(
            "T-root",
            "T-root",
            "worker_execution",
            "worker_execution:test",
            "runtime:test",
        )
        .status(ThreadStatus::Running)
        .build();
        // A crash can leave the session retained/terminal before the runner
        // finalizes its root. A read must not manufacture that finalization.
        assert!(super::require_bounded_candidate_result_terminal(&root, &candidate).is_err());
        root.status = ThreadStatus::Completed;
        root.outcome_code = Some("success".to_owned());
        root.result_project_snapshot_hash = Some(candidate.clone());
        super::require_bounded_candidate_result_terminal(&root, &candidate).unwrap();
        root.outcome_code = Some("exit:0".to_owned());
        super::require_bounded_candidate_result_terminal(&root, &candidate).unwrap();
        root.result_project_snapshot_hash = Some("d".repeat(64));
        assert!(super::require_bounded_candidate_result_terminal(&root, &candidate).is_err());
        root.result_project_snapshot_hash = Some(candidate.clone());
        root.error = Some(serde_json::json!({"error":"outcome_unknown"}));
        assert!(super::require_bounded_candidate_result_terminal(&root, &candidate).is_err());
    }

    #[test]
    fn discard_recovery_requires_exact_absence_or_unique_committed_fact() {
        let expected = serde_json::json!({
            "operation_id":"a".repeat(64),
            "candidate_snapshot_hash":"c".repeat(64),
        });
        assert!(!super::candidate_discard_fact_committed(0, None, &expected).unwrap());
        assert!(super::candidate_discard_fact_committed(1, Some(&expected), &expected).unwrap());
        assert!(super::candidate_discard_fact_committed(2, Some(&expected), &expected).is_err());
        assert!(super::candidate_discard_fact_committed(1, None, &expected).is_err());
        assert!(super::candidate_discard_fact_committed(0, Some(&expected), &expected).is_err());
        let other = serde_json::json!({"candidate_snapshot_hash":"d".repeat(64)});
        assert!(super::candidate_discard_fact_committed(1, Some(&other), &expected).is_err());
    }

    fn status_job(
        operation: &WorkerSessionHandoffJobOperation,
        state: ryeos_state::SyncJobState,
        phase: &str,
        result: serde_json::Value,
    ) -> ryeos_state::SyncJobRecord {
        ryeos_state::SyncJobRecord {
            job_id: format!("worker-handoff-target:{}", operation.operation_id),
            operation_type: WORKER_SESSION_HANDOFF_OPERATION.to_owned(),
            operation: operation.to_value().unwrap(),
            peer: Some("source".to_owned()),
            state,
            phase: phase.to_owned(),
            roots: Vec::new(),
            heads: Vec::new(),
            uploaded_hashes: Vec::new(),
            fetched_hashes: Vec::new(),
            attempt_count: 1,
            max_attempts: ryeos_app::worker_handoff::WORKER_SESSION_HANDOFF_MAX_ATTEMPTS,
            last_error: None,
            result: Some(result),
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            updated_at: "2026-01-01T00:00:00Z".to_owned(),
            finished_at: Some("2026-01-01T00:00:00Z".to_owned()),
        }
    }

    fn status_handoff_operation(
        index: usize,
        chain_root_id: &str,
    ) -> WorkerSessionHandoffJobOperation {
        let hash = |offset: usize| format!("{:064x}", index + offset);
        WorkerSessionHandoffJobOperation::new(
            WorkerHandoffJobRole::Target,
            hash(1),
            hash(1_001),
            hash(2_001),
            "fp:owner".to_owned(),
            chain_root_id.to_owned(),
            "site:origin".to_owned(),
            "site:source".to_owned(),
            "site:target".to_owned(),
            format!("T-source-{index}"),
            format!("T-successor-{index}"),
            hash(3_001),
            hash(4_001),
            hash(5_001),
            hash(6_001),
            "source".to_owned(),
            "/source/project".to_owned(),
            "/target/project".to_owned(),
            hash(7_001),
            "credential:target".to_owned(),
            None,
        )
        .unwrap()
    }

    #[test]
    fn status_finds_a_handoff_older_than_the_former_global_job_cap() {
        let tempdir = tempfile::tempdir().unwrap();
        let db = ryeos_app::test_support::TestState::open(
            tempdir.path(),
            std::sync::Arc::new(TrustStore::new()),
        )
        .unwrap();
        for index in 0..520 {
            let chain_root_id = if index == 0 {
                "T-sought".to_owned()
            } else {
                format!("T-unrelated-{index}")
            };
            let operation = status_handoff_operation(index, &chain_root_id);
            db.create_sync_job(&NewSyncJob {
                job_id: format!("worker-handoff-target:{}", operation.operation_id),
                operation_type: WORKER_SESSION_HANDOFF_OPERATION.to_owned(),
                operation: operation.to_value().unwrap(),
                peer: Some("source".to_owned()),
                roots: Vec::new(),
                heads: Vec::new(),
                max_attempts: 1,
            })
            .unwrap();
        }

        let (job, operation) = latest_handoff_job_for_chain(&db, "T-sought")
            .unwrap()
            .expect("older exact-chain handoff must remain discoverable");
        assert_eq!(operation.chain_root_id, "T-sought");
        assert_eq!(
            job.job_id,
            format!("worker-handoff-target:{}", operation.operation_id)
        );
    }

    #[test]
    fn status_rejects_terminal_job_rows_without_signed_receipt_authority() {
        let completed_operation = status_handoff_operation(7_001, "T-completed");
        let completed = handoff_status_value(
            None,
            status_job(
                &completed_operation,
                ryeos_state::SyncJobState::Completed,
                "completed",
                serde_json::to_value(ryeos_app::worker_handoff::WorkerPlacementAdoptResponse {
                    operation_id: completed_operation.operation_id.clone(),
                    chain_root_id: completed_operation.chain_root_id.clone(),
                    placement_thread_id: completed_operation.successor_placement_thread_id.clone(),
                    target_chain_head_hash: "a".repeat(64),
                    delivery: "attached".to_owned(),
                })
                .unwrap(),
            ),
            completed_operation,
        );
        assert!(completed.is_err());

        let cancelled_operation = status_handoff_operation(8_001, "T-cancelled");
        let cancelled = handoff_status_value(
            None,
            status_job(
                &cancelled_operation,
                ryeos_state::SyncJobState::Cancelled,
                "aborted",
                serde_json::to_value(ryeos_app::worker_handoff::WorkerPlacementAbortResponse {
                    operation_id: cancelled_operation.operation_id.clone(),
                    chain_root_id: cancelled_operation.chain_root_id.clone(),
                    disposition: "target_absent".to_owned(),
                })
                .unwrap(),
            ),
            cancelled_operation,
        );
        assert!(cancelled.is_err());
    }

    #[test]
    fn source_handoff_job_coordinate_cannot_alias_id_or_peer() {
        let mut operation = status_handoff_operation(9_001, "T-source-coordinate");
        operation.role = WorkerHandoffJobRole::Source;
        operation.validate().unwrap();
        let mut job = status_job(
            &operation,
            ryeos_state::SyncJobState::Running,
            "source_committed",
            ryeos_app::worker_handoff::WorkerSessionHandoffProgress::planned(
                operation.operation_id.clone(),
            )
            .unwrap()
            .to_value()
            .unwrap(),
        );
        assert!(validate_source_handoff_job_coordinates(&job, &operation).is_err());

        job.job_id = format!("worker-handoff-source:{}", operation.operation_id);
        assert!(validate_source_handoff_job_coordinates(&job, &operation).is_ok());
        job.peer = Some("another-source".to_owned());
        assert!(validate_source_handoff_job_coordinates(&job, &operation).is_err());
    }

    #[test]
    fn qualification_evidence_is_separate_from_the_closed_handoff_response() {
        let response = ryeos_app::worker_handoff::WorkerPlacementAdoptResponse {
            operation_id: "1".repeat(64),
            chain_root_id: "T-root".to_owned(),
            placement_thread_id: "T-successor".to_owned(),
            target_chain_head_hash: "2".repeat(64),
            delivery: "attached".to_owned(),
        };
        let mut wire = serde_json::to_value(&response).unwrap();
        wire["qualification_measurements"] = serde_json::json!({"event_replay_ms": 7});

        let (decoded, measurements): (
            ryeos_app::worker_handoff::WorkerPlacementAdoptResponse,
            Option<serde_json::Value>,
        ) = decode_worker_handoff_service_response(wire).unwrap();
        assert_eq!(decoded, response);
        assert_eq!(measurements.unwrap()["event_replay_ms"], 7);

        let mut invalid = serde_json::to_value(response).unwrap();
        invalid["unrecognized_authority"] = serde_json::json!(true);
        assert!(
            decode_worker_handoff_service_response::<
                ryeos_app::worker_handoff::WorkerPlacementAdoptResponse,
            >(invalid)
            .is_err()
        );
    }

    #[test]
    fn hosted_command_address_is_only_the_stable_chain_root() {
        let accepted = serde_json::from_value::<CommandRequest>(serde_json::json!({
            "chain_root_id":"T-root",
            "idempotency_key":"turn-1",
            "route_id":"turn.start",
            "payload":{},
        }));
        assert!(accepted.is_ok());

        for forbidden_field in ["session_id", "placement_thread_id"] {
            let mut value = serde_json::json!({
                "idempotency_key":"turn-1",
                "route_id":"turn.start",
                "payload":{},
            });
            value
                .as_object_mut()
                .expect("request fixture object")
                .insert(forbidden_field.to_owned(), serde_json::json!("T-root"));
            assert!(serde_json::from_value::<CommandRequest>(value).is_err());
        }
    }

    #[test]
    fn hosted_command_observation_requires_its_historical_placement_coordinate() {
        let accepted = serde_json::from_value::<CommandObservationRequest>(serde_json::json!({
            "chain_root_id":"T-root",
            "placement_thread_id":"T-placement",
            "command_sequence":2,
        }));
        assert!(accepted.is_ok());

        for missing_field in ["chain_root_id", "placement_thread_id", "command_sequence"] {
            let mut value = serde_json::json!({
                "chain_root_id":"T-root",
                "placement_thread_id":"T-placement",
                "command_sequence":2,
            });
            value
                .as_object_mut()
                .expect("request fixture object")
                .remove(missing_field);
            assert!(serde_json::from_value::<CommandObservationRequest>(value).is_err());
        }

        assert!(
            serde_json::from_value::<CommandObservationRequest>(serde_json::json!({
                "chain_root_id":"T-root",
                "placement_thread_id":"T-placement",
                "command_sequence":2,
                "latest":true,
            }))
            .is_err()
        );
    }

    #[test]
    fn hosted_checkpoint_address_is_only_the_stable_chain_root() {
        assert!(
            serde_json::from_value::<CheckpointRequest>(serde_json::json!({
                "chain_root_id":"T-root",
            }))
            .is_ok()
        );
        assert!(
            serde_json::from_value::<CheckpointRequest>(serde_json::json!({
                "chain_root_id":"T-root",
                "placement_thread_id":"T-placement",
            }))
            .is_err()
        );
    }

    #[test]
    fn hosted_resume_address_is_only_the_stable_chain_root_and_manifest() {
        assert!(
            serde_json::from_value::<ResumeRequest>(serde_json::json!({
                "chain_root_id":"T-root",
                "manifest_ref":format!("cas:{}", "a".repeat(64)),
            }))
            .is_ok()
        );
        assert!(
            serde_json::from_value::<ResumeRequest>(serde_json::json!({
                "chain_root_id":"T-root",
                "manifest_ref":format!("cas:{}", "a".repeat(64)),
                "placement_thread_id":"T-placement",
            }))
            .is_err()
        );
    }

    #[test]
    fn hosted_handoff_requires_the_exact_completed_preflight_coordinate() {
        let complete = serde_json::json!({
            "chain_root_id":"T-root",
            "manifest_ref":format!("cas:{}", "a".repeat(64)),
            "remote":"target",
            "target_credential_profile_id":"profile-target",
            "preflight_id":"b".repeat(64),
        });
        assert!(serde_json::from_value::<HandoffRequest>(complete.clone()).is_ok());

        let mut missing = complete;
        missing
            .as_object_mut()
            .expect("request fixture object")
            .remove("preflight_id");
        assert!(serde_json::from_value::<HandoffRequest>(missing).is_err());
    }

    #[test]
    fn hosted_handoff_preflight_has_only_non_final_placement_inputs() {
        let request = serde_json::json!({
            "chain_root_id":"T-root",
            "remote":"target",
            "target_credential_profile_id":"profile-target",
        });
        assert!(serde_json::from_value::<HandoffPreflightRequest>(request.clone()).is_ok());

        let mut final_input = request;
        final_input
            .as_object_mut()
            .expect("request fixture object")
            .insert(
                "manifest_ref".to_owned(),
                serde_json::json!(format!("cas:{}", "a".repeat(64))),
            );
        assert!(serde_json::from_value::<HandoffPreflightRequest>(final_input).is_err());
    }

    #[test]
    fn hosted_handoff_fences_the_exact_reaped_source_boot_epoch() {
        use ryeos_app::runtime_db::WorkerProcessState;

        assert!(exact_reaped_source_worker_authority(
            "T-placement",
            Some(7),
            "T-placement",
            7,
            WorkerProcessState::Dead,
            "reaped",
        ));
        assert!(!exact_reaped_source_worker_authority(
            "T-placement",
            Some(8),
            "T-placement",
            7,
            WorkerProcessState::Dead,
            "reaped",
        ));
    }

    #[test]
    fn publication_recovery_only_retries_when_head_is_still_the_admitted_base() {
        assert_eq!(
            classify_candidate_publication_recovery(Some("candidate"), "base", "candidate"),
            CandidatePublicationRecovery::Published
        );
        assert_eq!(
            classify_candidate_publication_recovery(Some("base"), "base", "candidate"),
            CandidatePublicationRecovery::NotPublished
        );
        assert_eq!(
            classify_candidate_publication_recovery(Some("later"), "base", "candidate"),
            CandidatePublicationRecovery::Unknown
        );
        assert_eq!(
            classify_candidate_publication_recovery(None, "base", "candidate"),
            CandidatePublicationRecovery::Unknown
        );
    }

    #[test]
    fn candidate_operations_require_exact_integration_coordinates() {
        let hash = || "a".repeat(64);
        let coordinate = serde_json::json!({
            "chain_root_id":"T-integration",
            "terminal_thread_id":"T-integration",
            "capsule_hash":hash(),
        });
        assert!(
            serde_json::from_value::<StartCandidateEvaluationRequest>(serde_json::json!({
                "chain_root_id":"T-source",
                "candidate_snapshot_hash":hash(),
                "candidate_validation_hash":hash(),
                "evaluator_item_ref":"tool:project/evaluate",
                "evaluator_parameters":{},
                "evaluator_ref_bindings":{},
                "integration":coordinate,
                "launch_id":"L-evaluate",
            }))
            .is_ok()
        );
        assert!(
            serde_json::from_value::<StartCandidateIntegrationRequest>(serde_json::json!({
                "chain_root_id":"T-source",
                "candidate_snapshot_hash":hash(),
                "candidate_validation_hash":hash(),
                "accepted_evaluation_hash":hash(),
                "authoring_wrapper_item_ref":"tool:project/integrate",
                "authoring_parameters":{},
                "authoring_ref_bindings":{},
                "launch_id":"L-integrate",
            }))
            .is_ok()
        );
        assert!(
            serde_json::from_value::<QualifyCandidateRequest>(serde_json::json!({
                "chain_root_id":"T-source",
                "candidate_snapshot_hash":hash(),
                "candidate_validation_hash":hash(),
                "evaluator_chain_root_id":"T-evaluator",
                "evaluator_terminal_thread_id":"T-evaluator",
                "evaluator_item_ref":"tool:project/evaluate",
                "integration":{
                    "chain_root_id":"T-integration",
                    "terminal_thread_id":"T-integration"
                }
            }))
            .is_err(),
            "qualification must not accept an incomplete integration coordinate"
        );
    }

    fn bounded_session_for_refusal(
        disposition: ryeos_app::runtime_db::DedicatedCandidateDisposition,
        terminal_reason: &str,
        outcome: Option<ryeos_runtime::callback::DedicatedSessionBoundedOutcomeKind>,
    ) -> ryeos_app::runtime_db::DedicatedSessionRecord {
        ryeos_app::runtime_db::DedicatedSessionRecord {
            placement_thread_id: "T-placement".to_owned(),
            chain_root_id: "T-root".to_owned(),
            owner_principal: "fp:owner".to_owned(),
            admitted_capsule_hash: "a".repeat(64),
            worker_instance_id: None,
            worker_boot_epoch: None,
            workspace_id: "workspace:bounded".to_owned(),
            candidate_required: true,
            candidate_disposition: disposition,
            credential_profile_id: "credential:bounded".to_owned(),
            credential_generation: 1,
            remote_thread_id: None,
            current_turn_id: None,
            state: "terminal".to_owned(),
            send_boundary: "outcome_unknown".to_owned(),
            candidate_snapshot_hash: Some("b".repeat(64)),
            candidate_validation_hash: Some("c".repeat(64)),
            candidate_evaluation_hash: None,
            candidate_evaluation: None,
            candidate_qualification: None,
            candidate_disposition_root_id: None,
            candidate_disposition_operation_id: None,
            publication_result: Some("retained_for_review".to_owned()),
            completion_fence: None,
            bounded_outcome: outcome.map(|kind| {
                ryeos_runtime::callback::DedicatedSessionBoundedOutcome {
                    kind,
                    dimension: None,
                    approval: None,
                }
            }),
            terminal_reason: Some(terminal_reason.to_owned()),
            created_at_ms: 1,
            updated_at_ms: 2,
        }
    }

    #[test]
    fn a_bounded_candidate_whose_turn_did_not_complete_is_refused_with_its_code() {
        use ryeos_app::runtime_db::DedicatedCandidateDisposition::{
            OwnerDecision, RetainedForReview,
        };
        use ryeos_runtime::callback::DedicatedSessionBoundedOutcomeKind::OutcomeUnknown;

        let unknown =
            bounded_session_for_refusal(RetainedForReview, "failed", Some(OutcomeUnknown));
        let error = refuse_bounded_candidate_not_completed(&unknown).unwrap_err();
        let HandlerError::Structured { code, status, body } = error else {
            panic!("expected a structured refusal, got {error:?}");
        };
        assert_eq!(code, BOUNDED_CANDIDATE_NOT_COMPLETED);
        assert_eq!(status, 409);
        assert_eq!(body["code"], BOUNDED_CANDIDATE_NOT_COMPLETED);
        assert_eq!(body["terminal_reason"], "failed");
        assert_eq!(body["bounded_outcome"], "outcome_unknown");

        // `completed` without its completion fence is not a completed turn.
        let unfenced = bounded_session_for_refusal(RetainedForReview, "completed", None);
        assert!(refuse_bounded_candidate_not_completed(&unfenced).is_err());

        // An owner-decided session is left to the caller's own refusal.
        let owner = bounded_session_for_refusal(OwnerDecision, "failed", Some(OutcomeUnknown));
        assert!(refuse_bounded_candidate_not_completed(&owner).is_ok());
    }
}

#[cfg(test)]
mod integration_admission_tests {
    use super::{
        CANDIDATE_INTEGRATION_EVALUATOR_DIFFERS, CANDIDATE_INTEGRATION_PATHS_REFUSED,
        CANDIDATE_INTEGRATION_REFUSED_NEXT, CANDIDATE_INTEGRATION_RESULT_DIFFERS,
        CANDIDATE_INTEGRATION_WRAPPER_EXCEEDS_CEILING, CONTACT_AFTER_BOUNDED_TERMINAL,
        command_refusal, contact_after_bounded_terminal, integration_path_refusal,
        integration_wrapper_excess, refuse_integrated_evaluator_differs,
        refuse_integration_caller_content, refuse_integration_result_differs,
        refuse_integration_wrapper_beyond_ceiling, refuse_unadmissible_integration_paths,
    };
    use crate::handler_error::HandlerError;
    use ryeos_engine::kind_registry::KindRegistry;
    use ryeos_node_runtime::node_policy::sections::candidate_integration::CandidateIntegrationPolicy;
    use serde_json::{Value, json};
    use std::collections::BTreeMap;

    const WRAPPER: &str = "tool:external-candidate-authoring/integrate";

    fn structured(error: &HandlerError) -> (&str, u16, &Value) {
        match error {
            HandlerError::Structured { code, status, body } => (code.as_str(), *status, body),
            other => panic!("expected a typed refusal, got {other:?}"),
        }
    }

    fn ceiling(listed: &[&str]) -> CandidateIntegrationPolicy {
        CandidateIntegrationPolicy {
            schema: 1,
            wrapper_ceiling: listed.iter().map(|entry| (*entry).to_owned()).collect(),
        }
    }

    fn live_kinds() -> KindRegistry {
        KindRegistry::load_base(
            &[ryeos_engine::test_support::core_bundle_root().join(".ryeos/node/engine/kinds")],
            &ryeos_engine::test_support::live_trust_store(),
        )
        .expect("load the core kind registry")
    }

    #[test]
    fn a_control_floor_path_is_refused_as_the_floor() {
        let floor = ryeos_state::project_sync::live_execution_denied_control_paths()
            .into_iter()
            .next()
            .expect("the node has a live-execution control floor");
        let refusal = integration_path_refusal(&floor, &KindRegistry::empty())
            .expect("a control-floor path is refused");
        assert_eq!(refusal["reason"], json!("control_floor"), "{refusal}");
        assert_eq!(refusal["path"], json!(floor));
    }

    #[test]
    fn a_path_under_a_kind_directory_is_refused_naming_the_kind() {
        let kinds = live_kinds();
        let (kind, _) = kinds
            .kind_in_directory("tools")
            .expect("a core kind owns the tools directory");
        let refusal = integration_path_refusal(".ryeos/tools/p/integrate.py", &kinds)
            .expect("an item path is refused");
        assert_eq!(refusal["reason"], json!("item_root"));
        assert_eq!(refusal["kind"], json!(kind));
    }

    #[test]
    fn an_item_path_no_kind_owns_and_the_item_root_itself_are_refused_with_no_kind() {
        let kinds = KindRegistry::empty();
        for path in [".ryeos/revisions/r/1.yaml", ".ryeos"] {
            let refusal = integration_path_refusal(path, &kinds)
                .unwrap_or_else(|| panic!("{path} is refused"));
            assert_eq!(refusal["reason"], json!("item_root"), "{path}");
            assert!(refusal["kind"].is_null(), "{path}: {refusal}");
        }
    }

    #[test]
    fn an_ordinary_project_path_is_admitted() {
        assert!(integration_path_refusal("src/main.rs", &KindRegistry::empty()).is_none());
        assert!(integration_path_refusal("src/main.rs", &live_kinds()).is_none());
    }

    #[test]
    fn an_integration_refuses_caller_parameters_and_bindings() {
        let no_bindings = BTreeMap::new();
        let error = refuse_integration_caller_content(&json!({"content": "x"}), &no_bindings)
            .expect_err("caller parameters are refused");
        assert!(matches!(error, HandlerError::BadRequest(_)), "{error:?}");
        let bindings = BTreeMap::from([("target".to_owned(), "tool:p/x".to_owned())]);
        let error = refuse_integration_caller_content(&Value::Null, &bindings)
            .expect_err("caller bindings are refused");
        assert!(matches!(error, HandlerError::BadRequest(_)), "{error:?}");
        assert!(refuse_integration_caller_content(&json!("text"), &no_bindings).is_err());
        refuse_integration_caller_content(&Value::Null, &no_bindings).unwrap();
        refuse_integration_caller_content(&json!({}), &no_bindings).unwrap();
    }

    #[test]
    fn a_tree_that_fails_verified_load_is_refused_with_the_paths_code() {
        let (_tmp, _owner, state) = crate::test_support::build_test_state();
        let error = refuse_unadmissible_integration_paths(
            &state,
            &"a".repeat(64),
            &"b".repeat(64),
            &KindRegistry::empty(),
        )
        .expect_err("an unknown snapshot is not a verified tree");
        let (code, status, body) = structured(&error);
        assert_eq!(code, CANDIDATE_INTEGRATION_PATHS_REFUSED);
        assert_eq!(status, 409);
        assert_eq!(body["code"], json!(CANDIDATE_INTEGRATION_PATHS_REFUSED));
        assert_eq!(body["next"], json!(CANDIDATE_INTEGRATION_REFUSED_NEXT));
    }

    #[test]
    fn a_wrapper_holding_nothing_is_within_the_empty_ceiling() {
        let shipped = ceiling(&[]);
        assert!(
            integration_wrapper_excess(WRAPPER, None, &[], &shipped)
                .unwrap()
                .is_empty()
        );
        assert!(
            integration_wrapper_excess(WRAPPER, Some(&json!({})), &[], &shipped)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_declared_capability_exceeds_the_empty_ceiling_and_fits_one_that_lists_it() {
        let requires = json!({"capabilities": {"declared": ["ryeos.execute.tool.example"]}});
        let excess =
            integration_wrapper_excess(WRAPPER, Some(&requires), &[], &ceiling(&[])).unwrap();
        assert_eq!(excess, vec!["ryeos.execute.tool.example".to_owned()]);
        assert!(
            integration_wrapper_excess(
                WRAPPER,
                Some(&requires),
                &[],
                &ceiling(&["ryeos.execute.tool.example"]),
            )
            .unwrap()
            .is_empty()
        );
        let from_fact = integration_wrapper_excess(
            WRAPPER,
            None,
            &["ryeos.execute.tool.other".to_owned()],
            &ceiling(&["ryeos.execute.tool.example"]),
        )
        .unwrap();
        assert_eq!(from_fact, vec!["ryeos.execute.tool.other".to_owned()]);
    }

    #[test]
    fn runtime_authority_exceeds_the_empty_ceiling_and_fits_one_that_lists_its_capability() {
        let requires = json!({"capabilities": {"manifest": {"runtime_authority": {
            "item_authoring": [{"kind": "knowledge", "namespace": "test/external-candidate/integration"}]
        }}}});
        let authoring = ryeos_bundle::runtime_authority::item_author_cap(
            "knowledge",
            "test/external-candidate/integration",
        );
        let excess =
            integration_wrapper_excess(WRAPPER, Some(&requires), &[], &ceiling(&[])).unwrap();
        assert_eq!(excess, vec![authoring.clone()]);
        assert!(
            integration_wrapper_excess(WRAPPER, Some(&requires), &[], &ceiling(&[&authoring]))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_malformed_requires_block_cannot_be_judged() {
        let requires = json!({"capabilites": {"declared": []}});
        assert!(integration_wrapper_excess(WRAPPER, Some(&requires), &[], &ceiling(&[])).is_err());
    }

    #[test]
    fn the_shipped_ceiling_refuses_a_wrapper_holding_authority_with_a_typed_403() {
        let (_tmp, _owner, state) = crate::test_support::build_test_state();
        let composed = ryeos_engine::resolution::KindComposedView::identity(json!({
            "requires": {"capabilities": {"declared": ["ryeos.execute.tool.example"]}}
        }));
        let error = refuse_integration_wrapper_beyond_ceiling(&state, WRAPPER, &composed)
            .expect_err("the shipped ceiling lists nothing");
        let (code, status, body) = structured(&error);
        assert_eq!(code, CANDIDATE_INTEGRATION_WRAPPER_EXCEEDS_CEILING);
        assert_eq!(status, 403);
        assert_eq!(body["excess"], json!(["ryeos.execute.tool.example"]));
        assert_eq!(body["wrapper_item_ref"], json!(WRAPPER));
        assert_eq!(body["next"], json!(CANDIDATE_INTEGRATION_REFUSED_NEXT));
        let empty = ryeos_engine::resolution::KindComposedView::identity(json!({}));
        refuse_integration_wrapper_beyond_ceiling(&state, WRAPPER, &empty).unwrap();
    }

    #[test]
    fn an_integration_result_must_be_its_source_candidate() {
        let source = "c".repeat(64);
        refuse_integration_result_differs(&json!({
            "source_candidate_snapshot_hash": source,
            "result_candidate_snapshot_hash": source,
        }))
        .unwrap();
        for testimony in [
            json!({
                "source_candidate_snapshot_hash": source,
                "result_candidate_snapshot_hash": "d".repeat(64),
            }),
            json!({"source_candidate_snapshot_hash": source}),
            json!({}),
        ] {
            let error = refuse_integration_result_differs(&testimony)
                .expect_err("a differing or unnamed result is refused");
            let (code, status, _) = structured(&error);
            assert_eq!(code, CANDIDATE_INTEGRATION_RESULT_DIFFERS, "{testimony}");
            assert_eq!(status, 409);
        }
    }

    fn evaluator(item_ref: &str, config: Option<&str>) -> Value {
        json!({"item_ref": item_ref, "base_config_digest": config})
    }

    #[test]
    fn the_integrated_evaluation_must_use_the_accepted_evaluator_and_base_config() {
        let digest = "1".repeat(64);
        refuse_integrated_evaluator_differs(
            &evaluator("tool:p/evaluate", Some(&digest)),
            &evaluator("tool:p/evaluate", Some(&digest)),
        )
        .unwrap();
        refuse_integrated_evaluator_differs(
            &evaluator("tool:p/evaluate", None),
            &evaluator("tool:p/evaluate", None),
        )
        .unwrap();
        for (original, integrated) in [
            (
                evaluator("tool:p/evaluate", Some(&digest)),
                evaluator("tool:p/other", Some(&digest)),
            ),
            (
                evaluator("tool:p/evaluate", Some(&digest)),
                evaluator("tool:p/evaluate", Some(&"2".repeat(64))),
            ),
            (
                evaluator("tool:p/evaluate", Some(&digest)),
                evaluator("tool:p/evaluate", None),
            ),
        ] {
            let error = refuse_integrated_evaluator_differs(&original, &integrated)
                .expect_err("another evaluator or base config is refused");
            let (code, status, _) = structured(&error);
            assert_eq!(code, CANDIDATE_INTEGRATION_EVALUATOR_DIFFERS);
            assert_eq!(status, 409);
        }
    }

    #[test]
    fn a_contact_past_the_fence_is_a_structured_refusal_with_its_fields() {
        let HandlerError::Structured { code, status, body } =
            contact_after_bounded_terminal(4, "outcome_unknown")
        else {
            panic!("expected a structured refusal");
        };
        assert_eq!(code, CONTACT_AFTER_BOUNDED_TERMINAL);
        assert_eq!(status, 409);
        assert_eq!(body["code"], CONTACT_AFTER_BOUNDED_TERMINAL);
        assert_eq!(body["command_sequence"], 4);
        assert_eq!(body["contact"], "outcome_unknown");
    }

    #[test]
    fn a_busy_session_refusal_maps_to_its_code_and_other_failures_keep_their_text() {
        let typed = anyhow::Error::new(
            ryeos_app::dedicated_session_service::BoundedRouteSessionNotIdle {
                session_state: "turn_running".to_owned(),
            },
        )
        .context("command refused");
        let HandlerError::Structured { code, status, body } = command_refusal(typed) else {
            panic!("expected a structured refusal");
        };
        assert_eq!(
            code,
            ryeos_app::dedicated_session_service::BOUNDED_ROUTE_SESSION_NOT_IDLE
        );
        assert_eq!(status, 409);
        assert_eq!(body["code"], code);
        assert_eq!(body["session_state"], "turn_running");

        let HandlerError::BadRequest(message) = command_refusal(anyhow::anyhow!("something else"))
        else {
            panic!("an untyped failure keeps its text");
        };
        assert_eq!(message, "something else");
    }

    #[test]
    fn an_unproved_worker_refusal_maps_to_its_code_with_the_proof_it_lacks() {
        let typed = anyhow::Error::new(
            ryeos_app::dedicated_session_service::WorkerCleanupUnproved {
                session_state: "outcome_unknown".to_owned(),
                worker_instance_id: "T-worker".to_owned(),
                missing_proof: "its process identity cannot be read".to_owned(),
            },
        )
        .context("terminate refused");
        let HandlerError::Structured { code, status, body } = command_refusal(typed) else {
            panic!("expected a structured refusal");
        };
        assert_eq!(
            code,
            ryeos_app::dedicated_session_service::WORKER_CLEANUP_UNPROVED
        );
        assert_eq!(status, 409);
        assert_eq!(body["code"], code);
        assert_eq!(body["session_state"], "outcome_unknown");
        assert_eq!(body["worker_instance_id"], "T-worker");
        assert_eq!(body["missing_proof"], "its process identity cannot be read");
    }
}
