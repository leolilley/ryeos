//! `sync-table`: expose the node's sync table.
//!
//! A sender reads it before a push to drop the roots this node would refuse,
//! with the same reach as `ingest-ignore`. The table comes only from the
//! node's installed bundles.

use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Request {}

pub async fn handle(_req: Request, state: Arc<AppState>) -> Result<Value> {
    Ok(serde_json::to_value(
        ryeos_state::project_sync_receiver::SyncTableWire::from_table(&state.sync_include),
    )?)
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:system/sync-table",
    endpoint: "system.sync-table",
    availability: ServiceAvailability::Both,
    handler: |params, _ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = if params.is_null() {
                Request::default()
            } else {
                crate::handler_error::parse_request(params)?
            };
            handle(req, state).await
        })
    },
};

/// A refusal that names the path outside the node's sync table as its own
/// typed answer, in place of the validator's plain error; any other error
/// passes through.
pub(crate) fn typed_sync_table_refusal(error: anyhow::Error) -> anyhow::Error {
    match error.downcast_ref::<ryeos_state::project_sync::ProjectPathOutsideSyncTable>() {
        Some(outside) => ryeos_app::handler_error::typed_refusal(
            ryeos_state::project_sync::ProjectPathOutsideSyncTable::CODE,
            422,
            outside.to_string(),
        )
        .into(),
        None => error,
    }
}
