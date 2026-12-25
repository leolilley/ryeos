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

impl std::fmt::Debug for PreflightedExternalEndpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PreflightedExternalEndpoint")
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
    let contract = preflighted.backend_contract();
    let current_qualification = || -> Result<()> {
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
    };
    confirm_unmoved(
        state
            .node_config
            .external_execution
            .iter()
            .any(|binding| binding.digest() == preflighted.digest()),
        current_qualification,
    )
}

/// The decision, apart from where its two facts are read.
fn confirm_unmoved(
    binding_still_installed: bool,
    current_qualification: impl FnOnce() -> Result<()>,
) -> Result<()> {
    if !binding_still_installed {
        return Err(QualificationRefused::stale(
            "the external direct binding changed after its start check",
        ));
    }
    current_qualification().map_err(|error| {
        QualificationRefused::stale(format!(
            "the qualification the external direct start check admitted is no longer current: {error:#}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stale(error: &anyhow::Error) -> bool {
        error.downcast_ref::<QualificationRefused>().is_some()
    }

    #[test]
    fn an_unmoved_binding_and_qualification_are_confirmed_without_reading_more() {
        confirm_unmoved(true, || Ok(())).unwrap();
    }

    #[test]
    fn a_binding_that_is_no_longer_installed_is_refused_typed_and_the_qualification_is_not_read() {
        let error =
            confirm_unmoved(false, || panic!("the qualification must not be read")).unwrap_err();
        assert!(stale(&error), "{error:#}");
        assert!(
            format!("{error:#}").contains("binding changed"),
            "{error:#}"
        );
    }

    #[test]
    fn a_qualification_that_moved_between_the_check_and_the_guard_is_refused_typed() {
        let error = confirm_unmoved(true, || {
            anyhow::bail!("qualification witness is not currently published")
        })
        .unwrap_err();
        assert!(stale(&error), "{error:#}");
        let text = format!("{error:#}");
        assert!(
            text.contains("no longer current") && text.contains("not currently published"),
            "{text}"
        );
    }
}
