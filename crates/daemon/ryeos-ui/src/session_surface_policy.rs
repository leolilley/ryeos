//! Which Surfaces a seat may open. A key the node admits as its operator
//! (the configured operator key, or an active operator signer) opens any
//! Surface and any presentation root; any other key opens none. The same
//! check runs at mint, at open and on every dispatch.

use anyhow::Result;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;

/// The typed code of a refusal by this policy.
pub const SURFACE_NOT_IN_SESSION_POLICY: &str = "surface_not_in_session_policy";

/// Refuse unless the seat key `principal_id` may open `surface_ref`, an
/// exact `surface:` ref or a presentation root.
pub fn require_surface_admitted(
    state: &AppState,
    principal_id: &str,
    surface_ref: &str,
) -> Result<()> {
    if ryeos_app::operator_authority::is_operator_key(
        &state.config.app_root,
        &state.engine.trust_store,
        principal_id,
    ) {
        return Ok(());
    }
    Err(HandlerError::Forbidden(format!(
        "{SURFACE_NOT_IN_SESSION_POLICY}: `{surface_ref}` cannot be opened: this seat key is not the node's operator, and no other key opens a Surface on this node"
    ))
    .into())
}
