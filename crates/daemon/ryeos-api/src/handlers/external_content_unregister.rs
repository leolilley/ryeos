//! Removal of one in-place large-object reference.

use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

pub type Request = ryeos_app::operator_external_content::UnregisterRequest;

pub async fn handle(req: Request, state: Arc<AppState>) -> Result<Value> {
    Ok(serde_json::to_value(
        ryeos_app::operator_external_content::unregister(state, req).await?,
    )?)
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:external-content/unregister",
    endpoint: "external-content.unregister",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, _ctx, _proof, state| {
        Box::pin(async move {
            let req = crate::handler_error::parse_request(params)?;
            handle(req, state).await
        })
    },
};
