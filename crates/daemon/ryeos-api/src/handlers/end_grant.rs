//! `end-grant`: record, move or withdraw the end of an authorized-key grant.
//!
//! A grant that is to end records its end date apart from its lapse. From it
//! the grant holds only the leaver roles of its roles, each for that role's
//! data period (see `role_gate::content_at`). An end that gives less notice
//! than a role the grant names requires is refused (`grant_end_notice_too_short`)
//! unless that role allows short notice; moving an end later, or withdrawing
//! it, is never refused for notice. Issuing a grant is not an ending act, and
//! `revoke-key` is the compromise act, never refused for notice.
//!
//! Which grants a caller reaches is the service gate's judgement: the item
//! declares the owner of the `fingerprint` field, and a grant whose key acts
//! for an identity the caller's scope does not reach answers `not_found`.
//! No kind of caller is named here. Every call is logged at info with who
//! ended what, and the end it moved from.

use std::sync::Arc;

use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::handler_error::{HandlerError, HandlerResult};
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node_runtime::identity::{AuthorizedKeyEndError, GrantExpiry};
use ryeos_node_runtime::role::Role;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Fingerprint (64 lowercase hex) of the grant to end.
    pub fingerprint: String,
    /// The instant the grant ends (canonical RFC 3339 UTC), or `none` to
    /// withdraw a recorded end.
    pub ends_at: String,
    /// Seal the node: admit the end though it leaves no live grant able to
    /// issue grants, or none able to change roles, where the node's
    /// `authority_change` policy allows it.
    #[serde(default)]
    pub seal: bool,
}

#[derive(serde::Serialize)]
pub struct Response {
    pub fingerprint: String,
    pub label: String,
    pub previous_ends_at: String,
    pub ends_at: String,
    pub roles: Vec<String>,
    /// Schedules re-sealed to the re-signed generation, and schedules paused
    /// because the grant no longer covers them.
    pub schedules: super::grant_schedules::ScheduleAuthorityChanges,
}

fn end_text(ends_at: Option<u64>) -> String {
    match ends_at {
        Some(secs) => lillux::time::iso8601_from_unix_secs(secs),
        None => "none".to_owned(),
    }
}

fn refusal(code: &str, status: u16, message: String) -> HandlerError {
    HandlerError::Structured {
        code: code.to_owned(),
        status,
        body: serde_json::json!({ "error": message, "error_code": code }),
    }
}

fn end_refusal(error: &AuthorizedKeyEndError) -> HandlerError {
    let status = match error {
        AuthorizedKeyEndError::NotFound { .. } => 404,
        AuthorizedKeyEndError::AlreadyEnded { .. } => 409,
        AuthorizedKeyEndError::NoticeTooShort { .. } => 422,
    };
    refusal(error.code(), status, error.to_string())
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    ctx.require_verified()?;
    let fingerprint = req.fingerprint.trim().to_owned();
    if let Some(reason) = crate::read_envelope::typed_fingerprint_refusal(&fingerprint, "") {
        return Err(HandlerError::BadRequest(format!(
            "fingerprint must be a lowercase SHA-256 digest: {reason}"
        )));
    }
    let ends_at: Option<u64> = if req.ends_at == "none" {
        None
    } else {
        match GrantExpiry::from_grant_text(&req.ends_at) {
            Ok(GrantExpiry::At(secs)) => Some(secs),
            _ => {
                return Err(HandlerError::BadRequest(
                    "ends_at must be `none` or a canonical RFC 3339 UTC time".to_owned(),
                ));
            }
        }
    };

    let auth_dir = state.config.authorized_keys_dir.clone();
    let node_fingerprint = state.identity.fingerprint().to_owned();
    let engine = state.engine.clone();
    let now = lillux::time::unix_secs_now();
    let authorized_by = super::grant_terms::caller_authorized_by(&ctx);
    let planned = ryeos_node_runtime::identity::plan_end_authorized_key_toml(
        &auth_dir,
        &fingerprint,
        ends_at,
        &authorized_by,
        &state.identity,
        |existing| {
            // Moving the end later, or withdrawing it, gives no new notice to
            // judge; every other end is judged against each role it names.
            let moves_earlier = match (ends_at, existing.ends_at) {
                (None, _) => false,
                (Some(_), None) => true,
                (Some(new), Some(old)) => new < old,
            };
            if let (true, Some(new)) = (moves_earlier, ends_at) {
                let roles = existing
                    .content
                    .roles
                    .iter()
                    .map(|name| Role::read_live(&engine, name, &node_fingerprint))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|refused| {
                        anyhow::Error::new(refusal(refused.code(), 409, refused.to_string()))
                    })?;
                ryeos_node_runtime::role_gate::ensure_end_notice(&roles, new, now)?;
            }
            Ok(())
        },
    )
    .map_err(|error| {
        if let Some(refused) = error.downcast_ref::<AuthorizedKeyEndError>() {
            return end_refusal(refused);
        }
        match error.downcast::<HandlerError>() {
            Ok(handler) => handler,
            Err(error) => HandlerError::Internal(format!("{error:#}")),
        }
    })?;
    // The re-signed file is written with its authority log entry as the
    // caller's act.
    let ended = planned.outcome.clone();
    super::grant_acts::apply(
        &state,
        &ctx,
        ryeos_node_runtime::act_applier::GRANT_END_KIND,
        Some(super::grant_terms::identity_of(&state, &fingerprint)?),
        {
            let mut act = serde_json::json!({
                "service": "identity/end-grant",
                "key": format!("fp:{fingerprint}"),
                "previous_ends_at": ended.previous_ends_at,
                "ends_at": ended.ends_at,
                "previous_grant_digest": ended.previous_grant_digest,
                "grant_digest": ended.grant_digest,
            });
            if req.seal {
                act[ryeos_node_runtime::act_applier::SEAL_FIELD] = serde_json::Value::Bool(true);
            }
            act
        },
        super::grant_acts::GrantWrite {
            fingerprint: fingerprint.clone(),
            bytes: planned.bytes,
            replaces: Some(planned.replaces),
        },
    )
    .await?;

    tracing::info!(
        caller = %ctx.fingerprint,
        fingerprint = %fingerprint,
        previous_ends_at = %end_text(ended.previous_ends_at),
        ends_at = %end_text(ended.ends_at),
        "recorded the end of a grant"
    );

    let schedules = super::grant_schedules::reseal_for_renewal(
        &state,
        &super::grant_schedules::Renewal {
            fingerprint: &fingerprint,
            previous_digest: &ended.previous_grant_digest,
            renewed_digest: &ended.grant_digest,
            scopes: &ended.scopes,
        },
    )
    .await
    .map_err(|error| HandlerError::Structured {
        code: "grant_ended_schedules_not_resealed".to_owned(),
        status: 500,
        body: serde_json::json!({
            "error": format!(
                "the end of grant {fingerprint} was recorded, but schedules pinned to the \
                 superseded generation could not be re-sealed: {error:#}"
            ),
            "error_code": "grant_ended_schedules_not_resealed",
        }),
    })?;

    let response = Response {
        fingerprint,
        label: ended.label,
        previous_ends_at: end_text(ended.previous_ends_at),
        ends_at: end_text(ended.ends_at),
        roles: ended.roles,
        schedules,
    };
    serde_json::to_value(response).map_err(|error| HandlerError::Internal(error.to_string()))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:identity/end-grant",
    endpoint: "identity.end-grant",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};
