//! `offline-operations/*` — deliver signed offline-operation requests to a
//! running node, and read what the node has queued and applied.
//!
//! The handlers need a stopped node, so delivery only verifies and queues:
//! the request waits in the inbox the next startup applies. A delivery that
//! says `"stop": "now"` also performs a plain operator stop, so that startup
//! comes at once; a delivery that does not say so leaves the node running.
//! The node's supervisor, or the hosted platform, starts the next
//! incarnation.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use ryeos_node::offline_operation::contract::{Refusal, RefusalReason, SignedRequest};
use ryeos_node::offline_operation::deliver::{
    DeliveryError, StopForOfflineOperation, accept_with, facts_report, status_report,
};
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::{HandlerError, HandlerResult};
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

/// The scope that lets a delivery make the node stop. Queueing a request and
/// stopping the node are separate scopes: this one is satisfied only by the
/// exact string in the caller's grant, never by a wildcard.
pub const OFFLINE_STOP_SCOPE: &str = ryeos_node_runtime::identity::OFFLINE_STOP_SCOPE;

/// Refusal code for a stop asked without the stop scope.
pub const OFFLINE_STOP_SCOPE_REQUIRED: &str = "offline_stop_scope_required";

/// Refuse a stop the caller holds no authority for. Every caller needs the
/// exact stop scope in its grant. A delivery another node forwarded also needs
/// the exact stop scope in that node's own grant.
fn require_stop_authority(ctx: &HandlerContext) -> Result<(), HandlerError> {
    let holds = |scopes: &[String]| scopes.iter().any(|scope| scope == OFFLINE_STOP_SCOPE);
    let forwarder_holds =
        ctx.delegated_via.is_none() || ctx.forwarding_scopes.as_deref().is_some_and(holds);
    if holds(&ctx.scopes) && forwarder_holds {
        return Ok(());
    }
    let message = "queueing an offline operation and stopping the node are separate scopes; \
                   a stop needs the exact offline-operations/stop scope";
    Err(HandlerError::Structured {
        code: OFFLINE_STOP_SCOPE_REQUIRED.to_owned(),
        status: 403,
        body: json!({
            "code": OFFLINE_STOP_SCOPE_REQUIRED,
            "message": message,
            "required_scope": OFFLINE_STOP_SCOPE,
        }),
    })
}

/// How long the stop waits, so the response that reports the queued request
/// reaches the caller before the listener closes.
const STOP_DELAY: Duration = Duration::from_millis(500);

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitRequest {
    pub request: SignedRequest,
    /// Input bytes by their SHA-256, base64 encoded.
    #[serde(default)]
    pub inputs: BTreeMap<String, String>,
    /// `"now"` stops the node once the request is queued. Absent leaves the
    /// node running.
    #[serde(default)]
    pub stop: Option<StopWhen>,
}

#[derive(serde::Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum StopWhen {
    Now,
}

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ReadRequest {}

fn refusal_error(refusal: Refusal) -> HandlerError {
    let status = match refusal.reason {
        RefusalReason::Malformed
        | RefusalReason::GrantMissing
        | RefusalReason::InvalidArguments
        | RefusalReason::InvalidInputs
        | RefusalReason::InvalidLifetime
        | RefusalReason::UnknownOperation
        | RefusalReason::InputMissing
        | RefusalReason::InputMismatch
        | RefusalReason::InputOversized
        | RefusalReason::ExpectedResultMismatch => 400,
        RefusalReason::WrongNode
        | RefusalReason::UnknownSigner
        | RefusalReason::SignerClassNotPermitted
        | RefusalReason::BadSignature
        | RefusalReason::GrantChanged
        | RefusalReason::OriginMismatch
        | RefusalReason::ScopeNotGranted
        | RefusalReason::ConditionUnmet
        | RefusalReason::NotDelegable => 403,
        RefusalReason::Expired
        | RefusalReason::FromTheFuture
        | RefusalReason::Replayed
        | RefusalReason::StaleLedgerHead
        | RefusalReason::PreconditionFailed
        | RefusalReason::InboxFull
        | RefusalReason::OfflineLimitsUnconfigured
        | RefusalReason::HandlerFailed
        | RefusalReason::HandlerRefused
        | RefusalReason::Stuck => 409,
    };
    let status = if refusal.retryable { 503 } else { status };
    HandlerError::Structured {
        code: "offline_operation_refused".to_owned(),
        status,
        body: json!({
            "code": "offline_operation_refused",
            "reason": refusal.reason.code(),
            "message": refusal.detail,
            "retryable": refusal.retryable,
        }),
    }
}

/// The key fingerprint behind an authenticated principal. Signed-HTTP
/// principals are `fp:<fingerprint>`; a request names its signer by the bare
/// fingerprint, so the two are compared in that one form.
fn submitting_fingerprint(principal: &str) -> Result<&str, HandlerError> {
    principal
        .strip_prefix("fp:")
        .filter(|fingerprint| !fingerprint.is_empty())
        .ok_or_else(|| {
            HandlerError::Forbidden("the delivery was not authenticated by a key".to_owned())
        })
}

fn blocking_failure(error: impl std::fmt::Display) -> HandlerError {
    HandlerError::Internal(format!("offline-operation task failed: {error}"))
}

/// How long a submit may spend fetching a set: until the request itself
/// would expire, and never longer than the node's recorded maximum request
/// lifetime. Both numbers are the signed request's and the node's sealed
/// limits; no constant of this code is a deadline. `None` when the request has
/// no time left.
fn submit_fetch_deadline(
    not_after_secs: u64,
    now_secs: u64,
    max_lifetime_secs: Option<u64>,
) -> Option<std::time::Duration> {
    let left = not_after_secs
        .checked_sub(now_secs)
        .filter(|left| *left > 0)?;
    let bounded = left.min(max_lifetime_secs.unwrap_or(u64::MAX));
    // The client's own caps for the two calls a fetch makes bound the whole
    // submit however long the node lets a request live: a profile that allows
    // a day must not let a remote hold a submit for a day.
    let calls = crate::remote::client::CONTROL_PLANE_TIMEOUT
        + crate::remote::client::BUNDLE_TRANSFER_REQUEST_TIMEOUT;
    Some(std::time::Duration::from_secs(bounded).min(calls))
}

/// Run `work` to the end or to `deadline`, whichever comes first.
fn run_with_deadline<T>(
    runtime: &tokio::runtime::Handle,
    deadline: std::time::Duration,
    work: impl std::future::Future<Output = anyhow::Result<T>>,
) -> Result<T, String> {
    match runtime.block_on(async { tokio::time::timeout(deadline, work).await }) {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(format!("{error:#}")),
        Err(_) => Err(format!(
            "the remote did not finish within {} seconds",
            deadline.as_secs()
        )),
    }
}

/// The work a request does at submit, before it is queued. Only
/// `node.bundle-set.update` has any: fetch and verify the set it names and
/// stage it. The request has been judged by then, so only a signer holding the
/// operation's exact scope reaches the network.
fn stage_at_submit(
    runtime: &tokio::runtime::Handle,
    app_root: &std::path::Path,
    identity: &Arc<ryeos_node_runtime::identity::NodeIdentity>,
    signed: &SignedRequest,
    digest: &str,
    staged: &std::cell::Cell<Option<String>>,
) -> Result<(), Refusal> {
    if signed.body.operation != "node.bundle-set.update" {
        return Ok(());
    }
    let refuse = |detail: String| Refusal::new(RefusalReason::PreconditionFailed, detail);
    let arguments: ryeos_node::offline_operation::bundle_set_update_op::BundleSetUpdateArguments =
        serde_json::from_value(signed.body.arguments.clone())
            .map_err(|error| refuse(format!("{error}")))?;
    let not_after = signed
        .body
        .not_after()
        .map_err(|error| refuse(format!("{error:#}")))?
        .unix_secs();
    let ceiling = ryeos_node::offline_operation::limits::read(app_root)
        .map_err(|error| refuse(format!("{error:#}")))?
        .map(|limits| limits.max_request_lifetime_secs);
    let deadline = submit_fetch_deadline(not_after, lillux::time::unix_secs_now(), ceiling)
        .ok_or_else(|| refuse("the request has no time left to stage a set".to_owned()))?;
    run_with_deadline(
        runtime,
        deadline,
        crate::remote::bundle_set_stage::stage_bundle_set_update(
            app_root,
            digest,
            &arguments,
            Arc::clone(identity),
        ),
    )
    .map_err(|error| refuse(format!("the set could not be staged: {error}")))?;
    staged.set(Some(digest.to_owned()));
    Ok(())
}

pub async fn submit(
    req: SubmitRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    ctx.require_verified()?;
    if req.stop == Some(StopWhen::Now) {
        require_stop_authority(&ctx)?;
    }
    // A stop that cannot be performed is refused before anything is queued:
    // the caller asked for both or neither.
    let stop = match req.stop {
        None => None,
        Some(StopWhen::Now) => Some(
            state
                .extensions
                .get::<StopForOfflineOperation>()
                .ok_or_else(|| {
                    HandlerError::Internal(
                        "this daemon was composed without a stop for offline operations".to_owned(),
                    )
                })?,
        ),
    };
    let mut inputs = BTreeMap::new();
    for (digest, encoded) in req.inputs {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| HandlerError::BadRequest(format!("input {digest} is not base64")))?;
        inputs.insert(digest, bytes);
    }
    let app_root = state.config.app_root.clone();
    let identity = Arc::clone(&state.identity);
    let submitted_by = submitting_fingerprint(&ctx.fingerprint)?.to_owned();
    // A delivery another node forwarded under the caller's delegation names
    // that node's site. The caller is still the principal, and the request's
    // signer: the remote operator's grant binds both to that same site.
    let delegated_via = ctx.delegated_via.clone();
    let request = req.request;
    // Whether the delivery arrived on the node's operator socket, as the
    // transport recorded it; a network delivery never did.
    let arrived_local = ctx.facts.local_socket;
    let runtime = tokio::runtime::Handle::current();
    let accepted = tokio::task::spawn_blocking(move || {
        let staged = std::cell::Cell::new(None::<String>);
        let outcome = accept_with(
            &app_root,
            &identity,
            &submitted_by,
            &request,
            &inputs,
            lillux::time::unix_secs_now(),
            arrived_local,
            &|signed, digest| {
                stage_at_submit(&runtime, &app_root, &identity, signed, digest, &staged)
            },
        );
        // A set staged for a request that was then not queued has no request
        // to be applied by: its record goes with it.
        if outcome.is_err()
            && let Some(digest) = staged.take()
        {
            let _ = ryeos_node::bundle_set_update_stage::remove(&app_root, &digest);
        }
        outcome
    })
    .await
    .map_err(blocking_failure)?
    .map_err(|error| match error {
        DeliveryError::Refused(refusal) => refusal_error(refusal),
        DeliveryError::Failed(error) => HandlerError::Internal(format!("{error:#}")),
    })?;
    // A request already queued asked for its stop when it was queued; asking
    // again is the caller's to decide and costs nothing.
    let stop_reported = if stop.is_some() {
        "requested"
    } else {
        "not_requested"
    };
    if let Some(stop) = stop {
        tokio::spawn(async move {
            tokio::time::sleep(STOP_DELAY).await;
            stop.request();
        });
    }
    Ok(json!({
        "request_digest": accepted.request_digest,
        "operation": accepted.operation,
        "ledger_head": accepted.ledger_head,
        "already_queued": accepted.already_queued,
        "stop": stop_reported,
        "submitted_by": ctx.fingerprint,
        "delegated_via": delegated_via,
    }))
}

pub async fn facts(
    _req: ReadRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    ctx.require_verified()?;
    // The facts name the caller's own authority here, so the caller signs
    // under its current grant. A delegated caller is the operator the origin
    // forwarded for, so this is the operator's grant, not the origin node's.
    let signer = submitting_fingerprint(&ctx.fingerprint)?.to_owned();
    let app_root = state.config.app_root.clone();
    let identity = Arc::clone(&state.identity);
    tokio::task::spawn_blocking(move || facts_report(&app_root, &identity, Some(&signer)))
        .await
        .map_err(blocking_failure)?
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))
}

pub async fn status(
    _req: ReadRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    ctx.require_verified()?;
    let app_root = state.config.app_root.clone();
    let identity = Arc::clone(&state.identity);
    tokio::task::spawn_blocking(move || status_report(&app_root, &identity))
        .await
        .map_err(blocking_failure)?
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))
}

pub const SUBMIT: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:offline-operations/submit",
    endpoint: "offline-operations.submit",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: SubmitRequest = crate::handler_error::parse_request(params)?;
            submit(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const FACTS: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:offline-operations/facts",
    endpoint: "offline-operations.facts",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: ReadRequest = crate::handler_error::parse_request(params)?;
            facts(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const STATUS: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:offline-operations/status",
    endpoint: "offline-operations.status",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: ReadRequest = crate::handler_error::parse_request(params)?;
            status(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal_status(reason: RefusalReason) -> u16 {
        match refusal_error(Refusal::new(reason, "detail")) {
            HandlerError::Structured { status, body, .. } => {
                assert_eq!(body["reason"], reason.code());
                status
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn refusals_map_to_the_status_their_kind_deserves() {
        assert_eq!(refusal_status(RefusalReason::BadSignature), 403);
        assert_eq!(refusal_status(RefusalReason::WrongNode), 403);
        assert_eq!(refusal_status(RefusalReason::ScopeNotGranted), 403);
        assert_eq!(refusal_status(RefusalReason::Expired), 409);
        assert_eq!(refusal_status(RefusalReason::StaleLedgerHead), 409);
        assert_eq!(refusal_status(RefusalReason::Malformed), 400);
    }

    #[test]
    fn the_submitting_key_is_the_fingerprint_behind_the_principal() {
        assert_eq!(submitting_fingerprint("fp:abc123").unwrap(), "abc123");
        for principal in ["abc123", "fp:", "", "route:anonymous"] {
            assert!(submitting_fingerprint(principal).is_err(), "{principal}");
        }
    }

    #[test]
    fn a_read_that_failed_is_retryable() {
        let error = refusal_error(Refusal::retryable(RefusalReason::UnknownSigner, "disk"));
        match error {
            HandlerError::Structured { status, body, .. } => {
                assert_eq!(status, 503);
                assert_eq!(body["retryable"], true);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_delivery_names_only_the_stop_the_design_allows() {
        assert_eq!(
            serde_json::from_value::<StopWhen>(json!("now")).unwrap(),
            StopWhen::Now
        );
        assert!(serde_json::from_value::<StopWhen>(json!("later")).is_err());
        let read: Result<ReadRequest, _> = serde_json::from_value(json!({ "extra": 1 }));
        assert!(read.is_err());
    }
}

#[cfg(test)]
mod submit_deadline_tests {
    use super::*;

    #[test]
    fn the_deadline_is_the_requests_own_time_left_bounded_by_the_nodes_maximum() {
        use std::time::Duration;
        assert_eq!(
            submit_fetch_deadline(1_000, 800, Some(10_000)),
            Some(Duration::from_secs(200))
        );
        assert_eq!(
            submit_fetch_deadline(1_000, 400, Some(100)),
            Some(Duration::from_secs(100))
        );
        assert_eq!(submit_fetch_deadline(1_000, 1_000, Some(100)), None);
        // With no limits recorded, and a request a day from expiry, the
        // client's caps (30 s control, 5 minutes transfer) are the bound.
        assert_eq!(
            submit_fetch_deadline(1_000 + 86_400, 1_000, None),
            Some(Duration::from_secs(30 + 5 * 60))
        );
        assert_eq!(
            submit_fetch_deadline(1_000 + 86_400, 1_000, Some(86_400)),
            Some(Duration::from_secs(30 + 5 * 60))
        );
        assert_eq!(submit_fetch_deadline(1_000, 2_000, None), None);
    }

    #[test]
    fn a_remote_that_never_answers_is_refused_at_the_deadline() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_time()
            .build()
            .unwrap();
        let handle = runtime.handle().clone();
        let outcome = std::thread::spawn(move || {
            run_with_deadline(
                &handle,
                std::time::Duration::from_millis(50),
                std::future::pending::<anyhow::Result<()>>(),
            )
        })
        .join()
        .unwrap();
        let error = outcome.unwrap_err();
        assert!(error.contains("did not finish"), "{error}");
    }
}
