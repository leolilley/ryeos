use std::collections::HashMap;
use std::sync::Arc;

use axum::http::Method;

use super::invocation::{CompiledRouteInvocation, RoutePrincipal};
use crate::route_error::RouteConfigError;
use ryeos_engine::route_raw::RawRouteSpec;

pub struct CompiledRoute {
    pub id: String,
    pub source_file: std::path::PathBuf,
    pub path_pattern: String,
    pub methods: Vec<Method>,
    pub auth_invoker: Arc<dyn CompiledRouteInvocation>,
    pub limits: CompiledLimits,
    pub response_mode: Arc<dyn CompiledResponseMode>,
    pub raw_response: RawRouteSpec,
    pub semaphore: Arc<tokio::sync::Semaphore>,
}

#[derive(Debug, Clone)]
pub struct CompiledLimits {
    pub body_bytes_max: u64,
    pub timeout_ms: u64,
    pub concurrent_max: u32,
}

pub struct RouteDispatchContext {
    pub captures: HashMap<String, String>,
    pub request_parts: axum::http::request::Parts,
    pub body_raw: Vec<u8>,
    pub principal: RoutePrincipal,
    pub state: ryeos_app::state::AppState,
    /// The exact generation/root publication loaded once by the HTTP ingress.
    /// Test-only and explicitly ordinary contexts may leave this absent.
    pub publication: Option<Arc<ryeos_executor::SelectedApplicationPublication>>,
    pub launch_timings: Option<ryeos_app::launch_stage_timings::LaunchStageTimings>,
    /// Webhook dedupe store — passed through to invokers that need it
    /// (currently only the `hmac` auth verifier). Lives on
    /// `ApiState`, not `AppState`.
    pub webhook_dedupe: Arc<crate::routes::webhook_dedupe::WebhookDedupeStore>,
}

pub trait ResponseMode: Send + Sync {
    fn key(&self) -> &'static str;
    fn allows_zero_timeout(&self) -> bool {
        false
    }
    /// Whether this mode serves pages that can carry the UI frame policy
    /// (`response.frame_policy`). A route that asks for it under a mode that
    /// cannot is refused when the routes compile.
    fn carries_frame_policy(&self) -> bool {
        false
    }
    /// Whether this mode answers without reaching a service, so no item
    /// names what its caller must hold. Such a route names it in its own
    /// `required_caps`, and a route of this mode without them is refused
    /// when the routes compile.
    fn reaches_no_service(&self) -> bool {
        false
    }
    fn compile(
        &self,
        raw: &RawRouteSpec,
    ) -> Result<Arc<dyn CompiledResponseMode>, RouteConfigError>;
}

#[axum::async_trait]
pub trait CompiledResponseMode: Send + Sync {
    fn is_streaming(&self) -> bool {
        false
    }
    /// Whether this compiled route is the canonical body-driven launch stream.
    /// Request timing allocation keys off compiled behavior, not mutable raw
    /// route fields or path names.
    fn is_dispatch_launch(&self) -> bool {
        false
    }
    /// The fixed principal of a declared handler route whose signed
    /// declaration asks for the node's operator vault; `None` for every other
    /// mode. The node registers these, and only these may receive the node's
    /// own secrets as a route.
    fn operator_vault_route_handler(
        &self,
    ) -> Option<ryeos_app::route_handler_principal::RouteHandlerPrincipal> {
        None
    }
    fn as_any(&self) -> &dyn std::any::Any;
    async fn handle(
        &self,
        compiled: &CompiledRoute,
        ctx: RouteDispatchContext,
    ) -> Result<axum::response::Response, crate::route_error::RouteDispatchError>;
}
