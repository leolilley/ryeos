//! `remote/descriptor` — export this node's signed remote descriptor, or
//! fetch and verify another node's issued one.
//!
//! The daemon builds the descriptor from its own identity and vault
//! public key and signs it with the node key it holds; the key never reaches a
//! tool process.

use std::sync::Arc;

use anyhow::{Context, Result};
use serde_json::Value;

use crate::registry::ServiceDescriptor;
use crate::remote::descriptor::{DescriptorRequest, build_signed_descriptor};
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Name callers should use for the remote.
    #[serde(default)]
    pub name: String,
    /// Public URL callers should use to reach this node. Omit it to export an
    /// inbound-only descriptor, for a node behind NAT that only calls in.
    #[serde(default)]
    pub url: Option<String>,
    /// Informational capability labels advertised by this node.
    #[serde(
        default,
        deserialize_with = "ryeos_runtime::scalar_or_vec::deserialize"
    )]
    pub capabilities: Vec<String>,
    /// Optional assertion of the admission mode; hosted policy decides.
    #[serde(default)]
    pub admission_mode: Option<String>,
    /// Optional provider/operator label.
    #[serde(default)]
    pub provider_name: Option<String>,
    /// Keyless lanes this node serves (`publication`).
    #[serde(
        default,
        deserialize_with = "ryeos_runtime::scalar_or_vec::deserialize"
    )]
    pub serves: Vec<String>,
    /// Keep the built descriptor as the one `GET /published/node` serves.
    #[serde(default)]
    pub issue: bool,
    /// Fetch the descriptor another node issued from `<node origin>/published/node`
    /// instead of building this node's own. Needs `expect_fingerprint`. Keeps
    /// nothing and pins nothing.
    #[serde(default)]
    pub fetch_url: Option<String>,
    /// The node key fingerprint the fetched descriptor must pin, checked out
    /// of band.
    #[serde(default)]
    pub expect_fingerprint: Option<String>,
    /// Allow a fetch from an internal address (a node on the same network).
    #[serde(default)]
    pub allow_internal: bool,
}

async fn fetch(req: Request) -> Result<Value> {
    use crate::remote::descriptor_fetch::{DescriptorFetchError, fetch_descriptor};
    let url = req.fetch_url.as_deref().unwrap_or_default();
    let Some(expected) = req.expect_fingerprint.as_deref().filter(|f| !f.is_empty()) else {
        return Err(anyhow::Error::new(ryeos_app::handler_error::typed_refusal(
            "remote_descriptor_fingerprint_required",
            400,
            "fetching a descriptor needs expect_fingerprint, the node key fingerprint checked \
             with the remote operator",
        )));
    };
    match fetch_descriptor(url, expected, req.allow_internal).await {
        Ok(fetched) => Ok(serde_json::json!({
            "descriptor": fetched.descriptor,
            "descriptor_id": fetched.descriptor_id,
            "fetched": true,
            "yaml": fetched.yaml,
        })),
        Err(DescriptorFetchError::Fetch(refusal)) => {
            Err(anyhow::Error::new(refusal.into_handler_error()))
        }
        Err(DescriptorFetchError::Descriptor(error)) => Err(anyhow::Error::new(
            ryeos_app::handler_error::typed_refusal(error.code(), 422, error.to_string()),
        )),
    }
}

pub async fn handle(req: Request, state: Arc<AppState>) -> Result<Value> {
    if req.fetch_url.is_some() {
        return fetch(req).await;
    }
    let hosted_policy = ryeos_core_tools::actions::hosted_policy::load_hosted_policy(
        state.config.app_root.as_path(),
    )?;
    let vault_fingerprint = state
        .vault_fingerprint
        .as_deref()
        .context("this node has no vault public key; run `ryeos init` first")?;
    let issue = req.issue;
    let (descriptor, yaml) = build_signed_descriptor(
        DescriptorRequest {
            name: req.name,
            url: req.url,
            capabilities: req.capabilities,
            admission_mode: req.admission_mode,
            provider_name: req.provider_name,
            serves: req.serves,
        },
        &state.identity,
        vault_fingerprint,
        &hosted_policy,
    )?;
    if issue {
        crate::remote::descriptor::store_issued_descriptor(state.config.app_root.as_path(), &yaml)?;
    }
    Ok(serde_json::json!({
        "descriptor": descriptor,
        "descriptor_id": crate::remote::descriptor::descriptor_id(&yaml),
        "issued": issue,
        "yaml": yaml,
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:remote/descriptor",
    endpoint: "remote.descriptor",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            // The node key signs this service's outbound calls, so a caller
            // that is not the node's key needs the node-signature capability;
            // judged before the request is read.
            crate::handlers::remote_push::require_node_signature(&state, &ctx)?;
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, state).await
        })
    },
};
