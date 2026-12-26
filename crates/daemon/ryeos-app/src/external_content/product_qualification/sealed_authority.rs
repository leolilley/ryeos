//! The authority a sealed qualification verifier runs with.

use anyhow::bail;
use ryeos_engine::contracts::Principal;

use crate::handler_context::HandlerContext;

/// The caller's context, checked as its own and then narrowed to exactly the scopes a verifier launch was
/// sealed with. A caller may hold more than the launch was sealed with, never
/// less: a sealed scope the caller lacks, or another principal, is refused.
/// The narrowing is the one every other launch path uses, so the equality check
/// it ends with stays exact.
pub(super) fn narrowed_to_sealed_authority(
    context: &HandlerContext,
    sealed: &Principal,
    current_site_id: &str,
    origin_site_id: &str,
) -> anyhow::Result<HandlerContext> {
    // The caller's own context first: narrowing clears the grant a caller
    // carries, so the checks on what an unverified context may hold, and on
    // its origin, run here, before it is narrowed.
    context.validate_execution_authority(
        &context.fingerprint,
        &context.scopes,
        current_site_id,
        origin_site_id,
    )?;
    if context.fingerprint != sealed.fingerprint {
        bail!("handler fingerprint differs from sealed execution principal");
    }
    if let Some(missing) = sealed
        .scopes
        .iter()
        .find(|scope| !context.scopes.contains(scope))
    {
        bail!("handler context does not hold sealed execution scope `{missing}`");
    }
    context.narrowed_for_execution(sealed.scopes.clone(), current_site_id, origin_site_id)
}
