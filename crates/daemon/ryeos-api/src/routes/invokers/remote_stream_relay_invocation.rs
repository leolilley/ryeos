//! Remote stream relay invoker — relays a destination thread's signed event
//! stream for the caller whose streamed forward launched that thread.
//!
//! The body carries the request the caller signed for the destination
//! stream. Admission (`remote::stream_relay::admit_open`) checks it against
//! the caller's live forward binding before this node co-signs it; a refused
//! open is an HTTP refusal with a stable code, never a stream.

use crate::remote::stream_relay::{RelayOpenRequest, admit_open, relay};
use crate::route_error::RouteDispatchError;
use crate::routes::invocation::{
    CompiledRouteInvocation, PrincipalPolicy, RouteEventStream, RouteInvocationContext,
    RouteInvocationContract, RouteInvocationOutput, RouteInvocationResult,
};

pub struct CompiledRemoteStreamRelayInvocation {
    pub keep_alive_secs: u64,
}

static RELAY_CONTRACT: RouteInvocationContract = RouteInvocationContract {
    output: RouteInvocationOutput::Stream,
    principal: PrincipalPolicy::Required,
};

#[axum::async_trait]
impl CompiledRouteInvocation for CompiledRemoteStreamRelayInvocation {
    fn contract(&self) -> &'static RouteInvocationContract {
        &RELAY_CONTRACT
    }

    async fn invoke(
        &self,
        ctx: RouteInvocationContext,
    ) -> Result<RouteInvocationResult, RouteDispatchError> {
        // The resume cursor travels in the signed body, never in a header.
        if ctx.headers.get("last-event-id").is_some() {
            return Err(RouteDispatchError::BadRequest(
                "Last-Event-ID is not supported on the stream relay; name `after` in the body"
                    .into(),
            ));
        }
        let principal = ctx
            .principal
            .as_ref()
            .ok_or(RouteDispatchError::Unauthorized)?;
        if !principal.verified {
            return Err(RouteDispatchError::Unauthorized);
        }
        let request: RelayOpenRequest = serde_json::from_value(ctx.input.clone())
            .map_err(|e| RouteDispatchError::BadRequest(format!("invalid request body: {e}")))?;
        let admitted = admit_open(&ctx.state, &principal.id, &request).map_err(|refusal| {
            RouteDispatchError::Structured {
                code: refusal.code.to_owned(),
                status: refusal.status,
                body: refusal.body(),
                thread_id: None,
            }
        })?;
        Ok(RouteInvocationResult::Stream(RouteEventStream {
            events: Box::pin(relay(admitted)),
            keep_alive_secs: self.keep_alive_secs,
        }))
    }
}
