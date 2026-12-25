//! The bounds a signed service item declares in its `disclosure` block, read
//! by the code that must honour them (a reader's cap on an answer, a sender's
//! cap on a table it fetches), so each bound has one declared home.

use serde_json::Value;

use ryeos_app::state::AppState;

/// The most envelopes one answer carries: the signed service item's
/// `disclosure.max_items`, the bound its result is shaped by.
pub fn item_max_items(state: &AppState, service_ref: &str) -> anyhow::Result<usize> {
    let verified = verified_service_item(state, service_ref)?;
    max_items_of(verified.resolved.metadata.extra.get("disclosure"))
}

/// The signed service item `service_ref` names on this node, verified: what
/// code that must honour a declaration an item makes reads it from.
pub fn verified_service_item(
    state: &AppState,
    service_ref: &str,
) -> anyhow::Result<ryeos_engine::contracts::VerifiedItem> {
    let plan_ctx = ryeos_engine::contracts::PlanContext {
        logical_project: ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
        ),
        requested_by: ryeos_engine::contracts::EffectivePrincipal::Local(
            ryeos_engine::contracts::Principal {
                fingerprint: state.identity.principal_id(),
                scopes: Vec::new(),
            },
        ),
        project_context: ryeos_engine::contracts::ProjectContext::None,
        subject_resolution_authority:
            ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
        current_site_id: "site:local".into(),
        origin_site_id: "site:local".into(),
        execution_hints: ryeos_engine::contracts::ExecutionHints::default(),
        scheduled_fire: None,
        validate_only: true,
    };
    ryeos_executor::executor::resolve_and_verify(
        &state.engine,
        &plan_ctx,
        service_ref,
        Some("service"),
    )
}

/// The `max_items` bound a service item's disclosure block declares (its
/// default when the block names none).
pub(crate) fn max_items_of(disclosure: Option<&Value>) -> anyhow::Result<usize> {
    let bounds = match disclosure {
        Some(block) => ryeos_node_runtime::disclosure::ServiceDisclosure::parse(block)?.bounds(),
        None => Default::default(),
    };
    Ok(usize::try_from(bounds.max_items).unwrap_or(usize::MAX))
}

#[cfg(test)]
#[path = "service_bounds_tests.rs"]
mod tests;
