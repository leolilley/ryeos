//! Browser-session adapter for the signed chain-tail source.
//!
//! Native `EventSource` cannot attach ryeos request-signature headers. This
//! UI-owned source accepts the already-verified browser session, restores the
//! session's authenticated user principal for the chain ownership check, and
//! emits every upstream envelope as an unnamed SSE message so the browser does
//! not need a brittle allowlist of event names.
//!
//! Opening the stream passes the node's seat read policy for this route and
//! the seat's authority over the chain's signed root subject; every event then
//! passes the disclosure half of the admitting policy entry.

use std::collections::BTreeMap;
use std::sync::Arc;

use ryeos_api::route_error::{RouteConfigError, RouteDispatchError};
use ryeos_api::routes::invocation::{
    CompiledRouteInvocation, PrincipalPolicy, RouteEventStream, RouteInvocationContext,
    RouteInvocationContract, RouteInvocationOutput, RouteInvocationResult,
};
use ryeos_api::routes::invokers::chain_tail_invocation::CompiledChainTailInvocation;
use ryeos_api::routes::response_modes::event_stream_mode::{
    EventStreamStrategy, StreamSourceCompiler, validate_and_extract_path_capture,
};
use ryeos_engine::route_raw::RawRouteSpec;
use serde_json::Value;

use crate::seat_auth::SeatCaller;
use crate::seat_stream_policy::{
    FrameMode, StreamStanding, admit_open, hold_to_standing, shape_events,
};
use crate::state::UiState;

const SOURCE: &str = "browser_chain_tail";
const REQUIRED_AUTH: &str = "browser_session";
/// The one request parameter of this stream, as a policy entry names it.
const CHAIN_ROOT_PARAM: &str = "chain_root_id";

pub struct BrowserChainTailSourceFactory {
    pub ui: Arc<UiState>,
}

impl StreamSourceCompiler for BrowserChainTailSourceFactory {
    fn compile(&self, raw: &RawRouteSpec) -> Result<EventStreamStrategy, RouteConfigError> {
        if raw.auth != REQUIRED_AUTH {
            return Err(RouteConfigError::SourceAuthRequirement {
                id: raw.id.clone(),
                src: SOURCE.into(),
                required: REQUIRED_AUTH.into(),
                got: raw.auth.clone(),
            });
        }
        let source_config = &raw.response.source_config;
        let chain_root = source_config
            .get("chain_root_id")
            .and_then(Value::as_str)
            .ok_or_else(|| RouteConfigError::InvalidSourceConfig {
                id: raw.id.clone(),
                src: SOURCE.into(),
                reason: "missing 'chain_root_id' in source_config".into(),
            })?;
        let capture_name = validate_and_extract_path_capture(
            chain_root,
            SOURCE,
            "chain_root_id",
            &raw.id,
            &raw.path,
        )?;
        let keep_alive_secs = source_config
            .get("keep_alive_secs")
            .and_then(Value::as_u64)
            .unwrap_or(15);
        if keep_alive_secs == 0 {
            return Err(RouteConfigError::InvalidSourceConfig {
                id: raw.id.clone(),
                src: SOURCE.into(),
                reason: "keep_alive_secs must be > 0".into(),
            });
        }
        let invoker: Arc<dyn CompiledRouteInvocation> =
            Arc::new(CompiledBrowserChainTailInvocation {
                keep_alive_secs,
                ui: self.ui.clone(),
            });
        Ok(EventStreamStrategy::PathCaptureInput {
            invoker,
            input_field: "chain_root_id".into(),
            capture_name,
        })
    }
}

struct CompiledBrowserChainTailInvocation {
    keep_alive_secs: u64,
    ui: Arc<UiState>,
}

static CONTRACT: RouteInvocationContract = RouteInvocationContract {
    output: RouteInvocationOutput::Stream,
    principal: PrincipalPolicy::Required,
};

#[axum::async_trait]
impl CompiledRouteInvocation for CompiledBrowserChainTailInvocation {
    fn contract(&self) -> &'static RouteInvocationContract {
        &CONTRACT
    }

    async fn invoke(
        &self,
        mut ctx: RouteInvocationContext,
    ) -> Result<RouteInvocationResult, RouteDispatchError> {
        let principal = ctx
            .principal
            .as_mut()
            .ok_or(RouteDispatchError::Unauthorized)?;
        let session_id = principal
            .browser_session_id()
            .ok_or(RouteDispatchError::Unauthorized)?
            .to_owned();
        let session = self
            .ui
            .browser_sessions
            .get_session(&session_id)
            .ok_or(RouteDispatchError::Unauthorized)?;
        principal.id = session.principal_id.clone();
        principal.scopes = session.granted_caps.clone();

        let requested = ctx
            .input
            .get(CHAIN_ROOT_PARAM)
            .and_then(Value::as_str)
            .ok_or_else(|| {
                RouteDispatchError::BadRequest("missing chain_root_id in request".into())
            })?
            .to_owned();

        // The policy judges the request first: no entry, a denied or
        // unmatched parameter, or an ambiguous entry refuses the open.
        let admitted = admit_open(
            &ctx.state,
            &ctx.route_id,
            &session,
            serde_json::json!({ CHAIN_ROOT_PARAM: requested }),
            &BTreeMap::from([(CHAIN_ROOT_PARAM.to_owned(), "string".to_owned())]),
            Some(&*principal),
        )?;
        let chain_root_id = admitted
            .params
            .get(CHAIN_ROOT_PARAM)
            .and_then(Value::as_str)
            .ok_or_else(|| RouteDispatchError::BadRequest("chain_root_id must be text".into()))?
            .to_owned();

        // The seat may see this chain only when the signed subject of its root
        // thread says so. An absent chain, a thread that is not a chain root
        // and an unauthorized chain are the same answer.
        let caller = SeatCaller::Direct {
            principal_id: session.principal_id.clone(),
            every_owner: false,
        };
        let subjects = crate::thread_authorization::authorize_exact_thread_subjects_for(
            &ctx.state,
            &caller,
            &[chain_root_id.as_str()],
        )
        .map_err(|error| match error {
            ryeos_app::handler_error::HandlerError::NotFound => RouteDispatchError::NotFound,
            other => RouteDispatchError::Internal(format!("{other}")),
        })?;
        if subjects
            .first()
            .is_none_or(|subject| subject.chain_root_id != chain_root_id)
        {
            return Err(RouteDispatchError::NotFound);
        }
        ctx.input = serde_json::json!({ CHAIN_ROOT_PARAM: chain_root_id });

        let upstream = CompiledChainTailInvocation {
            keep_alive_secs: self.keep_alive_secs,
        };
        let RouteInvocationResult::Stream(stream) = upstream
            .invoke_with_floor(ctx, admitted.floor.clone())
            .await?
        else {
            return Err(RouteDispatchError::Internal(
                "chain-tail adapter received a non-stream result".into(),
            ));
        };
        let keep_alive_secs = stream.keep_alive_secs;
        let events = hold_to_standing(
            shape_events(stream.events, admitted, FrameMode::WrapAsMessage),
            StreamStanding::of_session(
                self.ui.browser_sessions.clone(),
                &session.session_id,
                self.ui.stream_standing_interval(),
            ),
            FrameMode::WrapAsMessage,
        );
        Ok(RouteInvocationResult::Stream(RouteEventStream {
            events,
            keep_alive_secs,
        }))
    }
}
