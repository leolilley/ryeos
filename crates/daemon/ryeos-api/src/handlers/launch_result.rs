//! `launch.result` — the signed terminal result of one accepted launch, for
//! the principal that launched it.
//!
//! The answer is the terminal envelope the wait path returns (`thread`,
//! `result`, `result_project_snapshot_hash`) with the `launch_id` and the
//! root `thread_id`, signed under `ryeos-launch-result-attestation-v1` for
//! this read's own signed request, the launch, its thread and the item the
//! launch ran (`remote::result_attestation`). A forwarding node pulls a result
//! only after that signature verifies under the key it pinned for this node.
//!
//! Owner-bound exactly as `launch.status`: a launch that is not the caller's
//! answers as one that does not exist. A launch whose root thread has not
//! settled is refused `launch_not_terminal` (409).

use std::sync::Arc;

use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

/// Refusal code of a launch whose root thread has not settled.
pub const LAUNCH_NOT_TERMINAL: &str = "launch_not_terminal";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub launch_id: String,
}

fn not_terminal(launch_id: &str) -> HandlerError {
    ryeos_app::handler_error::typed_refusal(
        LAUNCH_NOT_TERMINAL,
        409,
        format!("launch {launch_id} has not settled; read it again once its thread is terminal"),
    )
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    ctx.require_verified()?;
    if !ryeos_app::state_store::is_canonical_launch_id(&req.launch_id) {
        return Err(HandlerError::NotFound);
    }
    // A missing launch and another principal's are one answer.
    let status = state
        .state_store
        .launch_planning_status(&req.launch_id, &ctx.fingerprint)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
        .ok_or(HandlerError::NotFound)?;
    let Some(thread_id) = status.thread_id else {
        return Err(not_terminal(&req.launch_id));
    };
    let view = state
        .threads
        .get_thread_view(&thread_id)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
        .ok_or(HandlerError::NotFound)?;
    ctx.require_owner(view.thread.requested_by.as_deref())?;
    let settled = ryeos_state::objects::ThreadStatus::from_str_lossy(&view.thread.status)
        .is_some_and(|status| status.is_terminal());
    if !settled {
        return Err(not_terminal(&req.launch_id));
    }
    // The attestation binds this read's own signed request, so a result
    // cannot be replayed onto another read.
    let request_digest = ctx.signed_request_digest.clone().ok_or_else(|| {
        HandlerError::BadRequest("a launch result is read only by a signed request".into())
    })?;
    let record = state
        .threads
        .get_thread_result(&thread_id)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    let mut body = launch_result_body(&req.launch_id, &view.thread, record);
    crate::remote::result_attestation::attest_launch_result(
        &mut body,
        &state.identity,
        &crate::remote::result_attestation::LaunchResultBinding {
            request_digest: &request_digest,
            launch_id: &req.launch_id,
            thread_id: &thread_id,
            item_ref: &view.thread.item_ref,
        },
    )
    .map_err(|error| HandlerError::Internal(format!("sign launch result: {error}")))?;
    Ok(body)
}

/// Canonical id of the signed launch result route, defined in
/// `bundles/core/.ryeos/node/routes/launch-result.yaml`. Referenced by id so the
/// path template lives in exactly one place.
const LAUNCH_RESULT_ROUTE_ID: &str = "core/launch-result";

/// The path of one launch's signed result read, from the registered route.
/// A streamed forward names the destination's read with it; every node
/// serves the same core route.
pub(crate) fn result_path(
    routes: &[ryeos_engine::route_raw::RawRouteSpec],
    launch_id: &str,
) -> Result<String, HandlerError> {
    if !ryeos_app::state_store::is_canonical_launch_id(launch_id) {
        return Err(HandlerError::BadRequest(format!(
            "invalid launch_id '{launch_id}'"
        )));
    }
    let route = routes
        .iter()
        .find(|route| route.id == LAUNCH_RESULT_ROUTE_ID)
        .ok_or_else(|| {
            HandlerError::Internal(format!(
                "route '{LAUNCH_RESULT_ROUTE_ID}' is not registered"
            ))
        })?;
    let bad =
        |detail: &str| HandlerError::Internal(format!("route '{LAUNCH_RESULT_ROUTE_ID}' {detail}"));
    if !route
        .methods
        .iter()
        .any(|method| method.eq_ignore_ascii_case("GET"))
    {
        return Err(bad("does not serve GET"));
    }
    if route.auth != "ryeos_signed" {
        return Err(bad("is not ryeos_signed"));
    }
    if route.response.source.as_deref() != Some("service:launch/result") {
        return Err(bad("does not serve service:launch/result"));
    }
    let placeholder = "{launch_id}";
    if !route.path.starts_with('/')
        || route.path.contains(['?', '#'])
        || route.path.matches(placeholder).count() != 1
        || route.path.replacen(placeholder, "", 1).contains(['{', '}'])
    {
        return Err(bad("has no clean single {launch_id} path"));
    }
    Ok(route.path.replace(placeholder, launch_id))
}

/// The terminal envelope of a launch. Every member is one the item's
/// disclosure names whole, so the answer a principal receives is exactly the
/// answer that was signed.
fn launch_result_body(
    launch_id: &str,
    thread: &ryeos_app::state_store::ThreadDetail,
    record: Option<ryeos_app::state_store::ThreadResultRecord>,
) -> Value {
    let (outcome_code, result) = record
        .map(|record| (record.outcome_code, record.result))
        .unwrap_or((None, None));
    json!({
        "launch_id": launch_id,
        "thread_id": thread.thread_id,
        "thread": {
            "thread_id": thread.thread_id,
            "chain_root_id": thread.chain_root_id,
            "status": thread.status,
            "successor_thread_id": thread.successor_thread_id,
        },
        "result": {
            "outcome_code": outcome_code,
            "result": result,
        },
        "result_project_snapshot_hash": thread.result_project_snapshot_hash,
    })
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:launch/result",
    endpoint: "launch.result",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &[],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_rejects_caller_selected_owner() {
        assert!(
            serde_json::from_value::<Request>(json!({
                "launch_id": "L-0123456789abcdef0123456789abcdef",
                "requested_by": "fp:other",
            }))
            .is_err()
        );
    }

    fn route(path: &str, source: &str) -> ryeos_engine::route_raw::RawRouteSpec {
        ryeos_engine::route_raw::RawRouteSpec {
            id: LAUNCH_RESULT_ROUTE_ID.to_string(),
            path: path.to_string(),
            methods: ["GET".to_string()].into_iter().collect(),
            auth: "ryeos_signed".to_string(),
            auth_config: None,
            limits: Default::default(),
            response: ryeos_engine::route_raw::RawResponseSpec {
                mode: "json".to_string(),
                source: Some(source.to_string()),
                source_config: serde_json::Value::Null,
                status: None,
                content_type: None,
                body_b64: None,
            },
            execute: None,
            request: Default::default(),
            source_file: Default::default(),
            authority: None,
            public: false,
        }
    }

    #[test]
    fn the_result_path_comes_from_the_registered_route() {
        let launch = "L-0123456789abcdef0123456789abcdef";
        let good = route("/launches/{launch_id}/result", "service:launch/result");
        assert_eq!(
            result_path(&[good.clone()], launch).unwrap(),
            format!("/launches/{launch}/result")
        );
        assert!(result_path(&[good], "L-nothex").is_err());
        assert!(result_path(&[], launch).is_err());
        assert!(
            result_path(
                &[route(
                    "/launches/{launch_id}/result",
                    "service:launch/status"
                )],
                launch
            )
            .is_err()
        );
        assert!(
            result_path(
                &[route(
                    "/launches/{launch_id}/{other}",
                    "service:launch/result"
                )],
                launch
            )
            .is_err()
        );
    }

    #[test]
    fn a_non_terminal_launch_is_refused_with_a_typed_conflict() {
        let HandlerError::Structured { code, status, .. } =
            not_terminal("L-0123456789abcdef0123456789abcdef")
        else {
            panic!("the refusal is structured");
        };
        assert_eq!(code, LAUNCH_NOT_TERMINAL);
        assert_eq!(status, 409);
    }
}
