//! External-content import: one service per source of the bytes.

use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::registry::ServiceDescriptor;
use ryeos_app::operator_external_content as content;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

/// A node-admitted root on the node's own disk.
pub const FILESYSTEM: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:external-content/import-filesystem",
    endpoint: "external-content.import-filesystem",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req = crate::handler_error::parse_request(params)?;
            respond(content::import_from_root(state, ctx, req).await)
        })
    },
};

/// The exact output of a retained result.
pub const RETAINED_RESULT: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:external-content/import-retained-result",
    endpoint: "external-content.import-retained-result",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req = crate::handler_error::parse_request(params)?;
            respond(content::import_result(state, ctx, req).await)
        })
    },
};

/// The manifest of an exact active binding.
pub const RETAINED_BINDING: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:external-content/import-retained-binding",
    endpoint: "external-content.import-retained-binding",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req = crate::handler_error::parse_request(params)?;
            respond(content::import_binding(state, ctx, req).await)
        })
    },
};

/// The bytes of an exact published product witness.
pub const RETAINED_PRODUCT: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:external-content/import-retained-product",
    endpoint: "external-content.import-retained-product",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req = crate::handler_error::parse_request(params)?;
            respond(content::import_product(state, ctx, req).await)
        })
    },
};

fn respond(result: Result<content::ImportResponse>) -> Result<Value> {
    Ok(serde_json::to_value(result?)?)
}

pub type Request = content::ImportRequest;

/// Import by an already tagged request, for callers that build one.
pub async fn handle(req: Request, ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    respond(content::import(state, ctx, req).await)
}
