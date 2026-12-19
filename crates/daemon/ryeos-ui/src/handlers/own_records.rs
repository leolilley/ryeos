//! Services over the caller's own records (their items declare `of: caller`).
//! The gate admits such a call at any scope that can name an owner, so the
//! service itself asks whether the grant reaches the caller's identity: a
//! grant whose scope names only other identities reaches none of the
//! caller's records, and the call answers as though there were none.

use ryeos_api::owner_filter::OwnerFilter;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;
use ryeos_runtime::grant_check::Proof;

/// Refuse as not found unless every capability the gate judged reaches the
/// caller's own identity under the proof's scope. A browser seat's call is
/// already bound to the seat's own records, whatever its minted capability
/// names say of scope, so only a key's call is judged here.
pub(crate) fn require_reaches_caller(
    ctx: &HandlerContext,
    proof: &Proof,
    state: &AppState,
) -> Result<(), HandlerError> {
    if ctx.has_seat_reader() {
        return Ok(());
    }
    let trust = &state.engine.trust_store;
    let caller = ctx.acting_identity(trust);
    let reached = proof.clauses().iter().all(|clause| {
        OwnerFilter::for_call(ctx, trust, proof, &clause.required).admits(caller.as_ref())
    });
    if reached {
        Ok(())
    } else {
        Err(HandlerError::NotFound)
    }
}
