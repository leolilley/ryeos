//! `GET /published/node`: the signed descriptor this node's operator issued.
//!
//! The route is served only when the node's signed `public_routes` policy
//! names `published/node` and the operator has issued a descriptor. The route reads the stored document and serves it as it is. It never
//! signs: a stranger cannot make the node key sign anything. Before serving,
//! the node re-verifies the text under its own key, so a damaged or foreign
//! file is never handed out.

use axum::http::StatusCode;

use super::{Refused, Served, reserve};
use crate::remote::descriptor::{RemoteDescriptor, read_issued_descriptor};
use ryeos_app::state::AppState;
use ryeos_node_runtime::node_policy::sections::public_routes::PublicRoutesPolicy;

/// The id the signed `public_routes` policy names to turn this route on.
pub const NODE_ROUTE_ID: &str = "published/node";

/// Whether the node's `public_routes` policy names this route. A policy that
/// cannot be read is off.
pub(super) fn enabled(app: &AppState) -> bool {
    app.node_policy
        .require::<PublicRoutesPolicy>()
        .is_ok_and(|policy| policy.routes.contains_key(NODE_ROUTE_ID))
}

pub(super) fn node(app: &AppState) -> Result<Served, Refused> {
    let text = read_issued_descriptor(&app.config.app_root)
        .map_err(Refused::unavailable)?
        .ok_or_else(|| Refused::new(StatusCode::NOT_FOUND, "node_descriptor_not_issued"))?;
    let descriptor = RemoteDescriptor::parse_signed(&text).map_err(Refused::unavailable)?;
    if descriptor.node.fingerprint != app.identity.fingerprint() {
        return Err(Refused::unavailable(
            "the issued descriptor is not signed by this node's key",
        ));
    }
    reserve(app, text.len() as u64)?;
    Ok(Served {
        content_type: "application/yaml",
        bytes: text.into_bytes(),
    })
}
