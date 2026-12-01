//! Which Surfaces a seat may open is data: the membership class the seat's
//! key belongs to names them. The seat key is judged by the same membership
//! judgement request authentication uses. A key the node admits as its
//! operator (the operator, or a device linked into the operator's owner)
//! opens any Surface; a key with a class opens the Surfaces its class names;
//! any other key opens none. The same check runs at mint, at open and on
//! every dispatch.

use anyhow::Result;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;

/// The typed code of a refusal by this policy. It names the data that
/// refused, never a kind of caller.
pub const SURFACE_NOT_IN_SESSION_POLICY: &str = "surface_not_in_session_policy";

/// Refuse unless the seat key `principal_id` may open `surface_ref`.
/// `surface_ref` is an exact `surface:` ref.
pub fn require_surface_admitted(
    state: &AppState,
    principal_id: &str,
    surface_ref: &str,
) -> Result<()> {
    require_surface_admitted_at(
        state,
        principal_id,
        surface_ref,
        lillux::time::unix_secs_now(),
    )
}

/// [`require_surface_admitted`] judged at `now_secs`: a device key speaks for
/// the operator only while its link is unexpired at that time.
pub fn require_surface_admitted_at(
    state: &AppState,
    principal_id: &str,
    surface_ref: &str,
    now_secs: u64,
) -> Result<()> {
    if ryeos_app::operator_authority::is_admitted_operator_key(
        &state.config.app_root,
        &state.engine.trust_store,
        principal_id,
        now_secs,
    ) {
        return Ok(());
    }
    let class = ryeos_api::auth::membership_class_for_key(state, principal_id).map_err(|error| {
        refused(format!(
            "`{surface_ref}` cannot be opened: the seat key's membership class could not be judged ({error:#}); the node's membership section must place the key in a class that names this Surface"
        ))
    })?;
    let Some(class_id) = class else {
        return Err(refused(format!(
            "`{surface_ref}` cannot be opened: the seat key is not the node's operator and belongs to no membership class; the operator places the key in a class of the membership section whose surfaces name this Surface"
        )));
    };
    let policy = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::membership::MembershipPolicy>(
    )?;
    let Some(admitted) = policy.classes.get(&class_id) else {
        return Err(refused(format!(
            "`{surface_ref}` cannot be opened: the seat key's membership class `{class_id}` is not a class of the membership section"
        )));
    };
    if admitted
        .surfaces
        .iter()
        .any(|surface| surface == surface_ref)
    {
        return Ok(());
    }
    Err(refused(format!(
        "`{surface_ref}` cannot be opened: membership class `{class_id}` names only {:?} in the membership section's surfaces",
        admitted.surfaces
    )))
}

fn refused(detail: String) -> anyhow::Error {
    HandlerError::Forbidden(format!("{SURFACE_NOT_IN_SESSION_POLICY}: {detail}")).into()
}
