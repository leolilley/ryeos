//! `authority-log.read`: the node's authority log from a pinned sequence.
//!
//! Every caller that holds the read gets the signed head and every envelope
//! from `from` (or the first kept one) to the head, so it can check its pin.
//! A body is shown only where the one check admits the caller's grant for
//! this service's capability at the ownership of one of the entry's parties
//! (its actor or its subject): an entry at scope own reaches the bodies of
//! acts the caller's own identity took part in, scope any reaches every body.
//! A body the retention window removed is shown to no one.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::{HandlerError, HandlerResult};
use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node_runtime::authority_log::{AuthorityLog, BodyRead};
use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
use ryeos_runtime::grant_check::{CallerGrant, Owner, Target};

/// The schema every answer of this read carries.
pub const SCHEMA: &str = "ryeos.read.authority-log/v1";
/// The capability this read requires, and the one a body read is judged for
/// at each party's ownership.
pub const CAPABILITY: &str = "ryeos.execute.service.authority-log/read";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The first sequence wanted: the caller's pinned sequence. Default 1.
    #[serde(default)]
    pub from: Option<u64>,
    #[serde(default)]
    pub limit: Option<usize>,
}

fn internal(error: impl std::fmt::Display) -> HandlerError {
    HandlerError::Internal(format!("{error:#}"))
}

/// Whether the caller's grant admits a body read at `party`'s ownership.
fn reaches(
    grant: Option<&CallerGrant>,
    scopes: &[String],
    party: &ryeos_state::principal_id::PrincipalId,
) -> bool {
    crate::routes::caller_check::check_caller(
        &Authorizer::new(),
        grant,
        scopes,
        &AuthorizationPolicy::require(CAPABILITY),
        &Target {
            owner: Owner::Known(party.clone()),
            resource: None,
        },
    )
    .is_ok()
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    ctx.require_verified()?;
    let bound = item_max_items(&state)?;
    let from = req.from.unwrap_or(1);
    tokio::task::spawn_blocking(move || {
        let log = AuthorityLog::open_read(&state.config.app_root, state.identity.verifying_key())
            .map_err(internal)?;
        answer(
            &log,
            from,
            req.limit,
            bound,
            ctx.caller_grant.as_ref(),
            &ctx.scopes,
        )
    })
    .await
    .map_err(|error| HandlerError::Internal(format!("authority log read task failed: {error}")))?
}

/// The most envelopes one answer carries: the signed service item's
/// `disclosure.max_items`, the bound its result is shaped by.
fn item_max_items(state: &AppState) -> HandlerResult<usize> {
    let plan_ctx = ryeos_engine::contracts::PlanContext {
        logical_project: ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
        ),
        requested_by: ryeos_engine::contracts::EffectivePrincipal::Local(
            ryeos_engine::contracts::Principal {
                fingerprint: state.identity.principal_id(),
                scopes: Vec::new(),
            },
        ),
        project_context: ryeos_engine::contracts::ProjectContext::None,
        subject_resolution_authority:
            ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
        current_site_id: "site:local".into(),
        origin_site_id: "site:local".into(),
        execution_hints: ryeos_engine::contracts::ExecutionHints::default(),
        scheduled_fire: None,
        validate_only: true,
    };
    let verified = ryeos_executor::executor::resolve_and_verify(
        &state.engine,
        &plan_ctx,
        DESCRIPTOR.service_ref,
        Some("service"),
    )
    .map_err(internal)?;
    max_items_of(verified.resolved.metadata.extra.get("disclosure"))
}

/// The `max_items` bound a service item's disclosure block declares (its
/// default when the block names none).
fn max_items_of(disclosure: Option<&Value>) -> HandlerResult<usize> {
    let bounds = match disclosure {
        Some(block) => ryeos_node_runtime::disclosure::ServiceDisclosure::parse(block)
            .map_err(internal)?
            .bounds(),
        None => Default::default(),
    };
    Ok(usize::try_from(bounds.max_items).unwrap_or(usize::MAX))
}

/// The answer for a caller holding `grant` and `scopes`: the head, every
/// envelope from `from` (at most `limit`, which may not pass `bound`), and
/// each body the one check lets the caller read.
fn answer(
    log: &AuthorityLog,
    from: u64,
    limit: Option<usize>,
    bound: usize,
    grant: Option<&CallerGrant>,
    scopes: &[String],
) -> HandlerResult<Value> {
    let limit = limit.unwrap_or(bound);
    if limit == 0 || limit > bound {
        return Err(typed_refusal(
            "authority_log_limit_out_of_range",
            400,
            format!("limit must be between 1 and {bound}, the service's max_items"),
        ));
    }
    let Some(fetched) = log.fetch_from(from) else {
        return Err(typed_refusal(
            "authority_log_unsigned",
            503,
            "this node's authority log has no signed head",
        ));
    };
    let more = fetched.envelopes.len() > limit;
    let mut entries = Vec::new();
    for envelope in fetched.envelopes.iter().take(limit) {
        let entry = log
            .entries()
            .iter()
            .find(|entry| entry.envelope.seq == envelope.seq);
        let body = match entry.map(|entry| {
            entry.read_body(|parties| parties.iter().any(|party| reaches(grant, scopes, party)))
        }) {
            Some(BodyRead::Body(body)) => json!({"state": "shown", "body": body}),
            Some(BodyRead::Refused) => json!({"state": "withheld"}),
            Some(BodyRead::NotRetained) | None => json!({"state": "not_retained"}),
        };
        entries.push(json!({"envelope": envelope, "body": body}));
    }
    Ok(json!({
        "schema": SCHEMA,
        "head": fetched.head,
        "checkpoint": fetched.checkpoint,
        "entries": entries,
        "more": more,
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:authority-log/read",
    endpoint: "authority-log.read",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
#[path = "authority_log_read_tests.rs"]
mod tests;
