//! Owner-bound generic private credential-profile metadata and artifact homes.
//!
//! File names and contents remain opaque to RyeOS. A signed workload profile owns their
//! meaning and must verify them against its admitted immutable inputs.

use std::sync::Arc;

use anyhow::Result;
use ryeos_state::credential_profile_slot::CredentialProfileRefusal;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_app::state_store::NewCredentialProfile;
use ryeos_executor::executor::ServiceAvailability;

fn require_operator<'a>(
    state: &AppState,
    ctx: &'a HandlerContext,
) -> Result<&'a str, HandlerError> {
    ryeos_app::operator_authority::require_admitted_operator(state, ctx)
        .map_err(|_| HandlerError::Forbidden("admitted operator required".into()))?;
    Ok(&ctx.fingerprint)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRequest {
    profile_id: String,
    /// How the profile becomes usable. Required, and fixed for the profile's
    /// life: `{"kind":"ceremony"}`,
    /// `{"kind":"delivered_secret","names":[...]}` or, for a profile offered
    /// to principals forwarded from other nodes,
    /// `{"kind":"delegable_secret","names":[...]}`.
    activation: ryeos_app::runtime_db::CredentialActivation,
    /// A delegable profile states its spend cap. Only `null` is accepted:
    /// each execution is bounded by its own spend limit and the node keeps no
    /// per-profile ledger yet. Absent from every other profile.
    #[serde(default, deserialize_with = "deserialize_stated")]
    spend_cap: Option<Option<Value>>,
}

/// A field whose presence is meaningful: `None` when absent, `Some(None)` when
/// stated as `null`, `Some(Some(_))` for any other value.
fn deserialize_stated<'de, D>(deserializer: D) -> Result<Option<Option<Value>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<Value>::deserialize(deserializer).map(Some)
}

/// The rules a delegable profile is created under: its id is a delegable
/// profile id whose exact capability parses, and its spend cap is stated and
/// is `null`. A profile that is not delegable states no spend cap.
fn judge_creation(
    profile_id: &str,
    activation: &ryeos_app::runtime_db::CredentialActivation,
    spend_cap: &Option<Option<Value>>,
) -> Result<(), CredentialProfileRefusal> {
    if !activation.is_delegable() {
        return match spend_cap {
            None => Ok(()),
            Some(_) => Err(CredentialProfileRefusal::SlotInvalid {
                slot: profile_id.to_owned(),
                reason: "`spend_cap` belongs to delegable profiles only".to_owned(),
            }),
        };
    }
    ryeos_app::credential_profile_values::delegable_profile_capability(profile_id)?;
    match spend_cap {
        Some(None) => Ok(()),
        None => Err(CredentialProfileRefusal::CapRequired {
            profile_id: profile_id.to_owned(),
        }),
        Some(Some(_)) => Err(CredentialProfileRefusal::CapUnenforced {
            profile_id: profile_id.to_owned(),
        }),
    }
}

fn profile_home_id(owner: &str, profile_id: &str) -> Result<String> {
    let identity = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.credential_profile_home.v1",
        "owner_principal":owner,
        "profile_id":profile_id,
    }))?;
    Ok(format!("credential-{}", &identity[..32]))
}

async fn create(
    req: CreateRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let owner = require_operator(&state, &ctx)?.to_owned();
    let activation = match req.activation {
        ryeos_app::runtime_db::CredentialActivation::DeliveredSecret { names } => {
            ryeos_app::runtime_db::CredentialActivation::delivered_secret(names)
                .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?
        }
        ryeos_app::runtime_db::CredentialActivation::DelegableSecret { names } => {
            ryeos_app::runtime_db::CredentialActivation::delegable_secret(names)
                .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?
        }
        ceremony @ ryeos_app::runtime_db::CredentialActivation::Ceremony => ceremony,
    };
    judge_creation(&req.profile_id, &activation, &req.spend_cap)
        .map_err(|refusal| crate::handler_error::credential_profile_handler_error(&refusal))?;
    let home_id = profile_home_id(&owner, &req.profile_id).map_err(internal)?;
    let _operation_guard =
        ryeos_app::hosted_operation::acquire_credential_profile_operation(&req.profile_id)
            .await
            .map_err(internal)?;
    if let Some(existing) = state
        .state_store
        .credential_profile(&req.profile_id)
        .map_err(internal)?
    {
        if existing.owner_principal != owner || existing.home_id != home_id {
            return Err(HandlerError::BadRequest(
                "credential profile identity conflicts with existing ownership".into(),
            ));
        }
        if existing.activation != activation {
            return Err(HandlerError::Structured {
                code: "credential_profile_activation_mismatch".to_string(),
                status: 409,
                body: json!({
                    "code":"credential_profile_activation_mismatch",
                    "error":"credential_profile_activation_mismatch: the profile exists with a different activation source, which is fixed at creation; delete it and create it again to change it",
                    "profile_id":existing.profile_id,
                    "activation":existing.activation,
                }),
            });
        }
        return Ok(json!({
            "profile_id":existing.profile_id,
            "home_id":existing.home_id,
            "credential_generation":existing.credential_generation,
            "state":existing.state,
            "activation":existing.activation,
            "idempotent":true,
        }));
    }
    let state_dir = state.config.runtime_state_dir();
    ryeos_app::private_artifact_home::remove_empty_orphan(&state_dir, &home_id)
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    ryeos_app::private_artifact_home::create(&state_dir, &home_id, &Default::default())
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    if let Err(error) = state
        .state_store
        .create_credential_profile(NewCredentialProfile {
            profile_id: &req.profile_id,
            owner_principal: &owner,
            home_id: &home_id,
            activation: activation.clone(),
        })
    {
        // RuntimeDb commits the revisioned live projection before folding it
        // into stable operational authority. If that second commit fails, the
        // next startup repairs it from the higher revision. The profile home
        // must remain with the committed projection; deleting it here would
        // turn a recoverable metadata commit gap into credential loss.
        if state
            .state_store
            .credential_profile(&req.profile_id)
            .map_err(internal)?
            .is_some()
        {
            return Err(internal(error));
        }
        let cleanup = ryeos_app::private_artifact_home::remove(&state_dir, &home_id);
        return Err(internal(match cleanup {
            Ok(_) => error,
            Err(cleanup) => error.context(format!("profile-home rollback failed: {cleanup}")),
        }));
    }
    let created = state
        .state_store
        .credential_profile(&req.profile_id)
        .map_err(internal)?
        .ok_or_else(|| internal("created credential profile projection disappeared"))?;
    Ok(json!({
        "profile_id": created.profile_id,
        "home_id": created.home_id,
        "credential_generation": created.credential_generation,
        "state": created.state,
        "activation": created.activation,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetValueRequest {
    profile_id: String,
    name: String,
    value: String,
}

/// Store one value of a delegable profile on this node. The value is sealed
/// server-side under the profile and never echoed; the answer names what is
/// stored and what is still missing, never a value.
async fn set_value(
    req: SetValueRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let owner = require_operator(&state, &ctx)?.to_owned();
    let SetValueRequest {
        profile_id,
        name,
        value,
    } = req;
    let value = zeroize::Zeroizing::new(value);
    let _operation_guard =
        ryeos_app::hosted_operation::acquire_credential_profile_operation(&profile_id)
            .await
            .map_err(internal)?;
    let profile = state
        .state_store
        .credential_profile(&profile_id)
        .map_err(internal)?
        .ok_or_else(|| {
            crate::handler_error::credential_profile_handler_error(
                &CredentialProfileRefusal::Unknown {
                    profile_id: profile_id.clone(),
                },
            )
        })?;
    ryeos_app::credential_profile_values::require_value_writer(&profile, &owner)
        .map_err(|refusal| crate::handler_error::credential_profile_handler_error(&refusal))?;
    ryeos_app::credential_profile_values::set_value(
        state.vault.as_ref(),
        &profile,
        &name,
        value.as_str(),
    )
    .map_err(|error| {
        let message = format!("{error:#}");
        if message.starts_with("credential profile does not declare")
            || message.starts_with("vault: secret value")
            || message.starts_with("vault: invalid key")
        {
            HandlerError::BadRequest(message)
        } else {
            HandlerError::Internal(message)
        }
    })?;
    let missing =
        ryeos_app::credential_profile_values::missing_names(state.vault.as_ref(), &profile)
            .map_err(internal)?;
    Ok(json!({
        "profile_id": profile.profile_id,
        "name": name,
        "stored": true,
        "missing_names": missing,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetRequest {
    profile_id: String,
}

fn default_list_limit() -> usize {
    50
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListRequest {
    #[serde(default = "default_list_limit")]
    limit: usize,
    #[serde(default)]
    after: Option<String>,
}

async fn list(
    req: ListRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let owner = require_operator(&state, &ctx)?;
    let max_limit = ryeos_app::runtime_db::CREDENTIAL_PROFILE_LIST_MAX_LIMIT;
    if !(1..=max_limit).contains(&req.limit) {
        return Err(HandlerError::BadRequest(format!(
            "limit must be between 1 and {max_limit}"
        )));
    }
    if req.after.as_ref().is_some_and(|after| {
        after.is_empty()
            || after.trim() != after
            || after.len() > 256
            || after.chars().any(char::is_control)
    }) {
        return Err(HandlerError::BadRequest(
            "after must be a nonempty profile ID of at most 256 bytes without control characters"
                .into(),
        ));
    }
    let page = state
        .state_store
        .list_credential_profiles_for_owner(owner, req.after.as_deref(), req.limit)
        .map_err(internal)?;
    serde_json::to_value(page).map_err(internal)
}

async fn get(
    req: GetRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let owner = require_operator(&state, &ctx)?;
    let profile = state
        .state_store
        .credential_profile(&req.profile_id)
        .map_err(internal)?
        .ok_or(HandlerError::NotFound)?;
    ctx.require_owner(Some(&profile.owner_principal))?;
    if profile.owner_principal != owner {
        return Err(HandlerError::NotFound);
    }
    let account_digest = profile
        .sanitized_account
        .as_ref()
        .map(ryeos_state::objects::canonical_value_digest)
        .transpose()
        .map_err(internal)?;
    let mut value = serde_json::to_value(profile).map_err(internal)?;
    value
        .as_object_mut()
        .ok_or_else(|| internal("credential profile projection is not an object"))?
        .insert(
            "sanitized_account_digest".to_string(),
            account_digest.map_or(Value::Null, Value::String),
        );
    Ok(value)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeRequest {
    profile_id: String,
    credential_generation: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmRequest {
    profile_id: String,
    login_epoch: u64,
    expected_account_digest: String,
}

async fn confirm(
    req: ConfirmRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let owner = require_operator(&state, &ctx)?.to_owned();
    let _operation_guard =
        ryeos_app::hosted_operation::acquire_credential_profile_operation(&req.profile_id)
            .await
            .map_err(internal)?;
    let profile = state
        .state_store
        .credential_profile(&req.profile_id)
        .map_err(internal)?
        .ok_or(HandlerError::NotFound)?;
    ctx.require_owner(Some(&profile.owner_principal))?;
    let generation = state
        .state_store
        .confirm_credential_enrollment(
            &req.profile_id,
            &owner,
            req.login_epoch,
            &req.expected_account_digest,
        )
        .map_err(ceremony_error)?;
    Ok(json!({
        "profile_id":req.profile_id,
        "state":"active",
        "credential_generation":generation,
        "confirmed_account_digest":req.expected_account_digest,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbandonLoginRequest {
    profile_id: String,
    login_epoch: u64,
}

/// Clear an expired, unlocked login the operator names by epoch. The profile
/// returns to `unauthenticated` so a new login can begin; nothing else moves.
async fn abandon_login(
    req: AbandonLoginRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let owner = require_operator(&state, &ctx)?.to_owned();
    let _operation_guard =
        ryeos_app::hosted_operation::acquire_credential_profile_operation(&req.profile_id)
            .await
            .map_err(internal)?;
    let profile = state
        .state_store
        .credential_profile(&req.profile_id)
        .map_err(internal)?
        .ok_or(HandlerError::NotFound)?;
    ctx.require_owner(Some(&profile.owner_principal))?;
    let authority_revision = state
        .state_store
        .abandon_credential_enrollment(&req.profile_id, &owner, req.login_epoch)
        .map_err(ceremony_error)?;
    Ok(json!({
        "profile_id":req.profile_id,
        "state":"unauthenticated",
        "abandoned_login_epoch":req.login_epoch,
        "authority_revision":authority_revision,
        "credential_generation":profile.credential_generation,
    }))
}

/// Ceremony refusals are state conflicts the operator can act on: 409 with
/// the stable code. Anything else keeps the earlier 400 shape.
fn ceremony_error(error: anyhow::Error) -> HandlerError {
    match error.downcast_ref::<ryeos_app::runtime_db::CredentialCeremonyRefusal>() {
        Some(refusal) => HandlerError::Structured {
            code: refusal.code().to_string(),
            status: 409,
            body: refusal.body(),
        },
        None => HandlerError::BadRequest(format!("{error:#}")),
    }
}

async fn revoke(
    req: RevokeRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let owner = require_operator(&state, &ctx)?.to_owned();
    let initial_profile = state
        .state_store
        .credential_profile(&req.profile_id)
        .map_err(internal)?
        .ok_or(HandlerError::NotFound)?;
    ctx.require_owner(Some(&initial_profile.owner_principal))?;
    let mut placement_thread_ids = state
        .state_store
        .dedicated_sessions_for_credential_profile(&req.profile_id)
        .map_err(internal)?
        .into_iter()
        .map(|session| session.placement_thread_id)
        .collect::<Vec<_>>();
    placement_thread_ids.sort();
    placement_thread_ids.dedup();
    let mut _root_operations = Vec::with_capacity(placement_thread_ids.len());
    for root in &placement_thread_ids {
        if let Some(operation) =
            ryeos_app::hosted_operation::begin_hosted_root_operation_if_appendable_async(
                &state.state_store,
                root,
            )
            .await
            .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?
        {
            _root_operations.push(operation);
        }
    }
    let _operation_guard =
        ryeos_app::hosted_operation::acquire_credential_profile_operation(&req.profile_id)
            .await
            .map_err(internal)?;
    let profile = state
        .state_store
        .credential_profile(&req.profile_id)
        .map_err(internal)?
        .ok_or(HandlerError::NotFound)?;
    ctx.require_owner(Some(&profile.owner_principal))?;
    let generation = if matches!(profile.state.as_str(), "revoking" | "revoked") {
        if profile.credential_generation != req.credential_generation.saturating_add(1) {
            return Err(HandlerError::BadRequest(
                "credential revocation generation is stale".into(),
            ));
        }
        profile.credential_generation
    } else {
        state
            .state_store
            .revoke_credential_profile(&req.profile_id, &owner, req.credential_generation)
            .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?
    };

    // Revocation is the first authoritative commit. Command contact checks
    // this generation, so cleanup retries cannot contact the fenced worker.
    let mut sessions = state
        .state_store
        .dedicated_sessions_for_credential_profile(&req.profile_id)
        .map_err(internal)?;
    // Prove and settle every enumerated worker before considering unattached
    // historical sessions. This preserves the conservative orphan fence
    // without making lexical session ordering affect revocation progress.
    sessions.sort_by_key(|session| session.worker_instance_id.is_none());
    for session in sessions {
        match (
            session.worker_instance_id.as_deref(),
            session.worker_boot_epoch,
        ) {
            (Some(worker_instance_id), Some(worker_boot_epoch)) => {
                let mut worker = state
                    .state_store
                    .worker_process(worker_instance_id)
                    .map_err(internal)?
                    .ok_or_else(|| internal("credential session worker projection disappeared"))?;
                if worker.state != ryeos_app::runtime_db::WorkerProcessState::Dead
                    || worker.cleanup_state != "reaped"
                {
                    let cleanup_state =
                        ryeos_app::dedicated_session_service::retire_worker_process(
                            &state,
                            &session.placement_thread_id,
                            &worker,
                        )
                        .map_err(internal)?;
                    if cleanup_state != "reaped" {
                        if worker.state != ryeos_app::runtime_db::WorkerProcessState::Dead {
                            state
                                .state_store
                                .fence_abandoned_worker_process(
                                    worker_instance_id,
                                    &session.placement_thread_id,
                                    worker_boot_epoch,
                                    "unproved",
                                )
                                .map_err(internal)?;
                        }
                        return Err(HandlerError::BadRequest(
                            "credential revocation is fenced until every owned worker reap is proved"
                                .into(),
                        ));
                    }
                    state
                        .state_store
                        .settle_worker_process(
                            worker_instance_id,
                            &session.placement_thread_id,
                            worker_boot_epoch,
                            "reaped",
                            "credential_revoked",
                        )
                        .map_err(internal)?;
                    worker = state
                        .state_store
                        .worker_process(worker_instance_id)
                        .map_err(internal)?
                        .ok_or_else(|| {
                            internal("settled credential worker projection disappeared")
                        })?;
                }
                if worker.state != ryeos_app::runtime_db::WorkerProcessState::Dead
                    || worker.cleanup_state != "reaped"
                {
                    return Err(internal("credential worker is not proved reaped"));
                }
                let refreshed = state
                    .state_store
                    .dedicated_session(&session.placement_thread_id)
                    .map_err(internal)?
                    .ok_or_else(|| internal("credential session disappeared during revoke"))?;
                if refreshed.state == "recovering" {
                    ryeos_app::dedicated_session_service::end_turn_before_termination(
                        &state,
                        &session.placement_thread_id,
                    )
                    .map_err(internal)?;
                    state
                        .state_store
                        .terminalize_dedicated_session(
                            &session.placement_thread_id,
                            worker_instance_id,
                            worker_boot_epoch,
                            "credential_revoked",
                        )
                        .map_err(internal)?;
                }
                let refreshed = state
                    .state_store
                    .dedicated_session(&session.placement_thread_id)
                    .map_err(internal)?
                    .ok_or_else(|| internal("credential session disappeared after revoke"))?;
                if refreshed.state == "terminal" {
                    ryeos_app::dedicated_session_service::finish_terminal_credential_cleanup(
                        &state, &refreshed,
                    )
                    .map_err(internal)?;
                }
            }
            (None, None) if session.state == "terminal" => {}
            (None, None) => {
                let current_profile = state
                    .state_store
                    .credential_profile(&req.profile_id)
                    .map_err(internal)?
                    .ok_or_else(|| internal("credential profile disappeared during revocation"))?;
                if current_profile.lock_owner.is_some() {
                    return Err(HandlerError::BadRequest(
                        "credential revocation is fenced by an unproved unattached worker start"
                            .into(),
                    ));
                }
                ryeos_app::dedicated_session_service::end_turn_before_termination(
                    &state,
                    &session.placement_thread_id,
                )
                .map_err(internal)?;
                state
                    .state_store
                    .terminalize_unattached_dedicated_session(
                        &session.placement_thread_id,
                        "credential_revoked",
                    )
                    .map_err(internal)?;
            }
            _ => return Err(internal("dedicated session has a partial worker identity")),
        }
    }
    let final_profile = state
        .state_store
        .credential_profile(&req.profile_id)
        .map_err(internal)?
        .ok_or_else(|| internal("credential profile disappeared before revocation cleanup"))?;
    if final_profile.lock_owner.is_some() {
        return Err(HandlerError::BadRequest(
            "credential revocation cannot remove its home while worker ownership remains fenced"
                .into(),
        ));
    }
    ryeos_app::private_artifact_home::remove(&state.config.runtime_state_dir(), &profile.home_id)
        .map_err(internal)?;
    if profile.state != "revoked" {
        state
            .state_store
            .finish_credential_profile_revocation(&req.profile_id, &owner, generation)
            .map_err(internal)?;
    }
    Ok(json!({
        "profile_id": req.profile_id,
        "credential_generation": generation,
        "state": "revoked",
        "local_credentials_removed": true,
        "upstream_revocation_observed": false,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteRequest {
    profile_id: String,
    credential_generation: u64,
}

async fn delete(
    req: DeleteRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let owner = require_operator(&state, &ctx)?.to_owned();
    let _operation_guard =
        ryeos_app::hosted_operation::acquire_credential_profile_operation(&req.profile_id)
            .await
            .map_err(internal)?;
    let profile = state
        .state_store
        .credential_profile(&req.profile_id)
        .map_err(internal)?;
    let Some(profile) = profile else {
        return Ok(json!({
            "deleted":true,
            "profile_id":req.profile_id,
            "idempotent":true,
        }));
    };
    ctx.require_owner(Some(&profile.owner_principal))?;
    if profile.lock_owner.is_some() {
        return Err(HandlerError::BadRequest(
            "credential deletion requires the profile worker fence to be released".into(),
        ));
    }
    for session in state
        .state_store
        .dedicated_sessions_for_credential_profile(&req.profile_id)
        .map_err(internal)?
    {
        match session.worker_instance_id.as_deref() {
            Some(worker_instance_id) => {
                let worker = state
                    .state_store
                    .worker_process(worker_instance_id)
                    .map_err(internal)?
                    .ok_or_else(|| internal("credential worker projection disappeared"))?;
                if worker.state != ryeos_app::runtime_db::WorkerProcessState::Dead
                    || worker.cleanup_state != "reaped"
                {
                    return Err(HandlerError::BadRequest(
                        "credential deletion requires proved reap of every owned worker".into(),
                    ));
                }
            }
            None if session.worker_boot_epoch.is_none() => {}
            None => return Err(internal("credential session has a partial worker identity")),
        }
    }
    let deleting_generation = if profile.state == "deleting" {
        if profile.credential_generation != req.credential_generation.saturating_add(1) {
            return Err(HandlerError::BadRequest(
                "credential deletion generation is stale".into(),
            ));
        }
        profile.credential_generation
    } else {
        state
            .state_store
            .begin_credential_profile_deletion(&req.profile_id, &owner, req.credential_generation)
            .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?
    };
    ryeos_app::private_artifact_home::remove(&state.config.runtime_state_dir(), &profile.home_id)
        .map_err(internal)?;
    // A delegable profile's stored values never outlive the profile.
    if profile.activation.is_delegable() {
        ryeos_app::credential_profile_values::remove_all(state.vault.as_ref(), &profile.home_id)
            .map_err(internal)?;
    }
    state
        .state_store
        .finish_credential_profile_deletion(&req.profile_id, &owner, deleting_generation)
        .map_err(internal)?;
    Ok(json!({"deleted": true, "profile_id": req.profile_id}))
}

fn internal(error: impl std::fmt::Display) -> HandlerError {
    HandlerError::Internal(format!("{error:#}"))
}

pub const CREATE_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:credential-profiles/create",
    endpoint: "credential-profiles.create",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.credential-profiles/create"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: CreateRequest = crate::handler_error::parse_request(params)?;
            create(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const SET_VALUE_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:credential-profiles/set-value",
    endpoint: "credential-profiles.set-value",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.credential-profiles/set-value"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: SetValueRequest = crate::handler_error::parse_request(params)?;
            set_value(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const GET_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:credential-profiles/get",
    endpoint: "credential-profiles.get",
    availability: ServiceAvailability::Both,
    required_caps: &["ryeos.execute.service.credential-profiles/get"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: GetRequest = crate::handler_error::parse_request(params)?;
            get(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const LIST_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:credential-profiles/list",
    endpoint: "credential-profiles.list",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.credential-profiles/list"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: ListRequest = crate::handler_error::parse_request(params)?;
            list(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const REVOKE_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:credential-profiles/revoke",
    endpoint: "credential-profiles.revoke",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.credential-profiles/revoke"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: RevokeRequest = crate::handler_error::parse_request(params)?;
            revoke(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const CONFIRM_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:credential-profiles/confirm",
    endpoint: "credential-profiles.confirm",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.credential-profiles/confirm"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: ConfirmRequest = crate::handler_error::parse_request(params)?;
            confirm(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const ABANDON_LOGIN_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:credential-profiles/abandon-login",
    endpoint: "credential-profiles.abandon-login",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.credential-profiles/abandon-login"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: AbandonLoginRequest = crate::handler_error::parse_request(params)?;
            abandon_login(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const DELETE_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:credential-profiles/delete",
    endpoint: "credential-profiles.delete",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.credential-profiles/delete"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: DeleteRequest = crate::handler_error::parse_request(params)?;
            delete(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_app::runtime_db::CredentialCeremonyRefusal;

    #[test]
    fn confirm_errors_are_409_with_code() {
        let refusals = [
            CredentialCeremonyRefusal::ConfirmLockHeld {
                profile_id: "p".into(),
                login_epoch: 1,
                lock_owner: "worker".into(),
                holding_chain_root_id: Some("T-login".into()),
            },
            CredentialCeremonyRefusal::ConfirmExpired {
                profile_id: "p".into(),
                login_epoch: 1,
                lock_owner: None,
            },
            CredentialCeremonyRefusal::ConfirmWrongState {
                profile_id: "p".into(),
                state: "active".into(),
                current_login_epoch: 2,
                requested_login_epoch: 1,
            },
            CredentialCeremonyRefusal::SlotBacked {
                profile_id: "p".into(),
            },
        ];
        for refusal in refusals {
            let expected = refusal.code();
            match ceremony_error(anyhow::Error::new(refusal).context("confirm")) {
                HandlerError::Structured { code, status, body } => {
                    assert_eq!(code, expected);
                    assert_eq!(status, 409);
                    assert_eq!(body["code"], expected);
                }
                other => panic!("expected a structured 409, got {other:?}"),
            }
        }
        assert!(matches!(
            ceremony_error(anyhow::anyhow!(
                "credential confirmation account digest changed"
            )),
            HandlerError::BadRequest(_)
        ));
    }

    #[test]
    fn slot_backed_refusal_names_its_stable_code() {
        let refusal = CredentialCeremonyRefusal::SlotBacked {
            profile_id: "p".into(),
        };
        assert_eq!(refusal.code(), "credential_profile_slot_backed");
        assert!(
            refusal
                .to_string()
                .starts_with("credential_profile_slot_backed:")
        );
    }

    #[test]
    fn a_delegable_profile_states_its_spend_cap_and_only_null_is_accepted() {
        use ryeos_app::runtime_db::CredentialActivation;
        let create = |body: Value| serde_json::from_value::<CreateRequest>(body).unwrap();
        let delegable = |extra: Value| {
            let mut body = json!({
                "profile_id":"team",
                "activation":{"kind":"delegable_secret","names":["A_KEY"]},
            });
            if let (Some(body), Value::Object(extra)) = (body.as_object_mut(), extra) {
                body.extend(extra);
            }
            create(body)
        };
        let judge = |request: &CreateRequest| {
            judge_creation(&request.profile_id, &request.activation, &request.spend_cap)
        };

        // Explicit null is the one accepted statement.
        assert_eq!(delegable(json!({"spend_cap":null})).spend_cap, Some(None));
        judge(&delegable(json!({"spend_cap":null}))).unwrap();
        // Absent is refused as required, not read as null.
        let absent = delegable(json!({}));
        assert_eq!(absent.spend_cap, None);
        assert_eq!(
            judge(&absent).unwrap_err().code(),
            "credential_profile_cap_required"
        );
        // A number is refused as unenforced, whatever its size.
        for cap in [json!(0), json!(5), json!(1.5), json!("5"), json!({"usd":5})] {
            let refusal = judge(&delegable(json!({"spend_cap":cap}))).unwrap_err();
            assert_eq!(refusal.code(), "credential_profile_cap_unenforced");
            assert_eq!(refusal.status(), 400);
            assert_eq!(refusal.body()["profile_id"], "team");
        }
        // The profile id must be a delegable id before the cap is judged.
        let mut upper = delegable(json!({"spend_cap":null}));
        upper.profile_id = "Team".to_owned();
        assert_eq!(
            judge(&upper).unwrap_err().code(),
            "credential_profile_slot_invalid"
        );
        // Planted control: other profiles state no cap and keep any id.
        let slot = create(json!({
            "profile_id":"Not-Delegable:ok",
            "activation":{"kind":"delivered_secret","names":["A_KEY"]},
        }));
        assert!(!slot.activation.is_delegable());
        judge(&slot).unwrap();
        let capped = create(json!({
            "profile_id":"p",
            "activation":{"kind":"delivered_secret","names":["A_KEY"]},
            "spend_cap":null,
        }));
        assert_eq!(
            judge(&capped).unwrap_err().code(),
            "credential_profile_slot_invalid"
        );
        assert_eq!(
            create(json!({"profile_id":"p","activation":{"kind":"ceremony"}})).activation,
            CredentialActivation::Ceremony
        );
    }

    #[test]
    fn set_value_requests_are_closed() {
        assert!(
            serde_json::from_value::<SetValueRequest>(
                json!({"profile_id":"p","name":"A_KEY","value":"v"})
            )
            .is_ok()
        );
        for bad in [
            json!({"profile_id":"p","name":"A_KEY"}),
            json!({"profile_id":"p","name":"A_KEY","value":"v","extra":1}),
        ] {
            assert!(serde_json::from_value::<SetValueRequest>(bad).is_err());
        }
    }

    #[test]
    fn create_requires_a_closed_activation() {
        use ryeos_app::runtime_db::CredentialActivation;
        assert!(serde_json::from_value::<CreateRequest>(json!({"profile_id":"p"})).is_err());
        let ceremony: CreateRequest =
            serde_json::from_value(json!({"profile_id":"p","activation":{"kind":"ceremony"}}))
                .unwrap();
        assert_eq!(ceremony.activation, CredentialActivation::Ceremony);
        let slot: CreateRequest = serde_json::from_value(json!({
            "profile_id":"p",
            "activation":{"kind":"delivered_secret","names":["B_KEY","A_KEY"]},
        }))
        .unwrap();
        assert_eq!(
            slot.activation,
            CredentialActivation::DeliveredSecret {
                names: vec!["B_KEY".into(), "A_KEY".into()]
            }
        );
        for bad in [
            json!({"profile_id":"p","activation":{"kind":"other"}}),
            json!({"profile_id":"p","activation":{"kind":"delivered_secret"}}),
        ] {
            assert!(serde_json::from_value::<CreateRequest>(bad).is_err());
        }
    }
}
