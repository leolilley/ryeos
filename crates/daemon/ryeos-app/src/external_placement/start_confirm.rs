//! The inside half of an external direct launch's start check. The check
//! itself (`preflight_external_direct_endpoint`) runs before the launch takes
//! its admission CAS guard, because it may start handler processes. Under the
//! guard this module only confirms that what that check saw is still current,
//! reading state alone.

use anyhow::Result;
use ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy;
use ryeos_state::external_content::products::qualification::QualificationRefused;

use crate::node_config::sections::external_execution::RetainedExternalExecutionBinding;
use crate::state::AppState;

/// What an external direct launch's start check admitted, carried from the
/// check to the confirmation under the admission guard.
pub struct PreflightedExternalEndpoint(RetainedExternalExecutionBinding);

impl PreflightedExternalEndpoint {
    pub(crate) fn new(binding: RetainedExternalExecutionBinding) -> Self {
        Self(binding)
    }

    pub(crate) fn binding(&self) -> &RetainedExternalExecutionBinding {
        &self.0
    }
}

/// Refuse, typed as a stale qualification, when the binding the start check
/// admitted is no longer installed, or the qualification it rested on is no
/// longer the published, unexpired one. Starts no process.
pub(crate) fn confirm_preflighted_binding_unmoved(
    state: &AppState,
    authority: &ryeos_state::PinnedStateAuthority,
    guard: &ryeos_state::CasMutationGuard,
    preflighted: &RetainedExternalExecutionBinding,
) -> Result<()> {
    authority.ensure_guard(guard)?;
    if !state
        .node_config
        .external_execution
        .iter()
        .any(|binding| binding.digest() == preflighted.digest())
    {
        return Err(QualificationRefused::stale(
            "the external direct binding changed after its start check",
        ));
    }
    let contract = preflighted.backend_contract();
    let Some(qualification) = contract.runtime_qualification.as_ref() else {
        return Ok(());
    };
    if qualification.remote_testimony.is_some() {
        return Ok(());
    }
    let limits = state
        .node_policy
        .require::<NodeObjectClosurePolicy>()?
        .closure_limits()?;
    crate::operator_external_content::product_qualification::load_current_qualification_with_key(
        authority,
        guard,
        limits,
        &qualification.owner_principal,
        &qualification.attestation_hash,
        state.identity.verifying_key(),
    )
    .map(drop)
    .map_err(|error| {
        QualificationRefused::stale(format!(
            "the qualification the external direct start check admitted is no longer current: {error:#}"
        ))
    })
}
