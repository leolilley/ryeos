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
    DeliveryError, StopForOfflineOperation, accept, facts_report, status_report,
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

/// Refuse a stop the caller holds no authority for. The node's local
/// configured operator carries it with its own authority; any other caller
/// needs the exact stop scope in its grant. A delivery another node forwarded
/// also needs the exact stop scope in that node's own grant.
fn require_stop_authority(ctx: &HandlerContext, state: &AppState) -> Result<(), HandlerError> {
    let holds = |scopes: &[String]| scopes.iter().any(|scope| scope == OFFLINE_STOP_SCOPE);
    if ryeos_app::operator_authority::require_local_configured_operator(state, ctx).is_ok() {
        return Ok(());
    }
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
        | RefusalReason::LocalSignerOnly
        | RefusalReason::NotDelegable => 403,
        RefusalReason::Expired
        | RefusalReason::FromTheFuture
        | RefusalReason::Replayed
        | RefusalReason::StaleLedgerHead
        | RefusalReason::PreconditionFailed
        | RefusalReason::InboxFull
        | RefusalReason::HandlerFailed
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

/// A failed staging of a bundle-set update, as a structured answer: the code is
/// a field, not text. A sweep in progress is retryable (`503`, `retryable`:
/// true); any other staging failure is a refusal of this request as it stands.
fn staging_error(error: anyhow::Error) -> HandlerError {
    if error
        .downcast_ref::<crate::maintenance::CasSweepRunning>()
        .is_some()
    {
        return HandlerError::Structured {
            code: "cas_sweep_running".to_owned(),
            status: 503,
            body: json!({
                "code": "cas_sweep_running",
                "message": format!("{error:#}"),
                "retryable": true,
            }),
        };
    }
    HandlerError::Structured {
        code: "bundle_set_update_staging_failed".to_owned(),
        status: 400,
        body: json!({
            "code": "bundle_set_update_staging_failed",
            "message": format!("{error:#}"),
            "retryable": false,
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

pub async fn submit(
    req: SubmitRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    ctx.require_verified()?;
    if req.stop == Some(StopWhen::Now) {
        require_stop_authority(&ctx, &state)?;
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
    // A set update is fetched, verified and staged (closure in the CAS, one
    // node-signed record) before it is queued; start only applies from that
    // staging. A failure here is answered now and queues nothing.
    let staged_digest = if request.body.operation
        == ryeos_node::offline_operation::bundle_set_update::OPERATION_ID
    {
        let staged = crate::remote::bundle_set_update::stage_bundle_set_update(
            &app_root,
            Arc::clone(&identity),
            &request,
        )
        .await
        .map_err(staging_error)?;
        Some(staged.body.request_digest)
    } else {
        None
    };
    let release_root = app_root.clone();
    let accepted = tokio::task::spawn_blocking(move || {
        accept(
            &app_root,
            &identity,
            &submitted_by,
            &request,
            &inputs,
            lillux::time::unix_secs_now(),
        )
    })
    .await
    .map_err(blocking_failure)?
    .inspect_err(|_| {
        // A request that was not queued leaves no staged record behind.
        if let Some(digest) = &staged_digest {
            let _ = ryeos_node::offline_operation::bundle_set_stage::release_stage_at(
                &release_root,
                digest,
            );
        }
    })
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
    required_caps: &["ryeos.execute.service.offline-operations/submit"],
    handler: |params, ctx, state| {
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
    required_caps: &["ryeos.execute.service.offline-operations/facts"],
    handler: |params, ctx, state| {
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
    required_caps: &["ryeos.execute.service.offline-operations/status"],
    handler: |params, ctx, state| {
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

    #[tokio::test]
    async fn a_staging_during_a_sweep_answers_a_retryable_structured_code() {
        use ryeos_node::offline_operation::bundle_set_update::{
            BundleSetUpdateArguments, CatalogRollback, ExactCoordinate, OPERATION_ID,
        };
        use ryeos_node::offline_operation::contract::{REQUEST_SCHEMA, RequestBody};

        let _sweep = crate::maintenance::hold_sweep_for_test();
        let dir = tempfile::tempdir().unwrap();
        let operator = lillux::crypto::SigningKey::from_bytes(&[3; 32]);
        let node = Arc::new(
            ryeos_node_runtime::identity::NodeIdentity::from_signing_key(
                lillux::crypto::SigningKey::from_bytes(&[4; 32]),
            )
            .unwrap(),
        );
        let digest = |byte: char| std::iter::repeat_n(byte, 64).collect::<String>();
        let arguments = BundleSetUpdateArguments {
            catalog_remote: "registry".to_owned(),
            catalog_namespace: "official".to_owned(),
            coordinate: ExactCoordinate {
                catalog_publication_attestation_hash: digest('1'),
                catalog_publication_hash: digest('2'),
                catalog_snapshot_hash: digest('3'),
                set_attestation_hash: digest('4'),
                set_hash: digest('5'),
            },
            expected_bundle_set: digest('6'),
            catalog_rollback: CatalogRollback::Refused,
        };
        let request = SignedRequest::sign(
            RequestBody {
                schema: REQUEST_SCHEMA.to_owned(),
                node_fingerprint: digest('c'),
                signer_fingerprint: lillux::crypto::fingerprint(&operator.verifying_key()),
                signer_grant_digest: None,
                signer_origin_site_id: None,
                operation: OPERATION_ID.to_owned(),
                arguments: serde_json::to_value(arguments).unwrap(),
                inputs: Default::default(),
                expected_result: Default::default(),
                precondition: Default::default(),
                issued_at: "2026-12-08T00:00:00Z".to_owned(),
                not_after: "2026-12-09T00:00:00Z".to_owned(),
            },
            &operator,
        )
        .unwrap();
        let error =
            crate::remote::bundle_set_update::stage_bundle_set_update(dir.path(), node, &request)
                .await
                .unwrap_err();
        match staging_error(error) {
            HandlerError::Structured { code, status, body } => {
                assert_eq!(code, "cas_sweep_running");
                assert_eq!(status, 503);
                assert_eq!(body["code"], "cas_sweep_running");
                assert_eq!(body["retryable"], true);
            }
            other => panic!("not a structured refusal: {other:?}"),
        }
    }

    #[test]
    fn any_other_staging_failure_is_a_structured_non_retryable_refusal() {
        match staging_error(anyhow::anyhow!("the remote is not pinned")) {
            HandlerError::Structured { code, status, body } => {
                assert_eq!(code, "bundle_set_update_staging_failed");
                assert_eq!(status, 400);
                assert_eq!(body["retryable"], false);
                assert!(body["message"].as_str().unwrap().contains("not pinned"));
            }
            other => panic!("not a structured refusal: {other:?}"),
        }
    }
}
