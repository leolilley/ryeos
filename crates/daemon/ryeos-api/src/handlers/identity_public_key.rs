//! `identity/public_key` — returns the daemon's public identity document.
//!
//! Used by the CLI to discover the daemon's `principal_id` for
//! audience binding in cross-machine signed requests. This route
//! is served as `auth: none` so unauthenticated clients can fetch it.

use std::sync::Arc;

use anyhow::Result;
use base64::Engine as _;
use serde_json::Value;

use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Request {}

pub async fn handle(_req: Request, state: Arc<AppState>) -> Result<Value> {
    let principal_id = state.identity.principal_id();
    let fingerprint = state.identity.fingerprint().to_string();
    let signing_key = format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD
            .encode(state.identity.verifying_key().raw_bytes())
    );
    let site_id = state.threads.site_id().to_string();
    let mut resp = serde_json::json!({
        "principal_id": principal_id,
        "fingerprint": fingerprint,
        "signing_key": signing_key,
        "site_id": site_id,
        "node_name": ryeos_node_runtime::node_name::read_node_name(
            &ryeos_engine::trust::node_public_identity_path(&state.config.app_root),
        ),
        "version": state.daemon_build.version,
    });
    if let Some(ref vfp) = state.vault_fingerprint {
        resp["vault_fingerprint"] =
            Value::String(crate::remote::descriptor::tagged_vault_fingerprint(vfp));
    }
    Ok(resp)
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:identity/public_key",
    endpoint: "identity.public_key",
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
