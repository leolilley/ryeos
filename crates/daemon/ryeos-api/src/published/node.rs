//! `GET /published/node`: the signed descriptor this node's operator issued.
//!
//! The route is served only when the no-key role holds its capability and the
//! operator has issued a descriptor. The route reads the stored document and
//! serves it as it is. It never signs: a stranger cannot make the node key sign
//! anything. Before serving, the node re-verifies the text under its own key,
//! so a damaged or foreign file is never handed out.

use axum::http::StatusCode;

use super::{Refused, Served, reserve};
use crate::remote::descriptor::{RemoteDescriptor, read_issued_descriptor};
use ryeos_app::state::AppState;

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
