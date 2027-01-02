//! Admission checks shared by schedule registration, reauthorization and
//! project deployment: a schedule whose authority its first fire would refuse
//! is refused when it is written.

use anyhow::Result;
use serde_json::Value;

/// Code of the refusal for a schedule whose pinned authority would be refused
/// at its first fire.
pub const SCHEDULED_AUTHORITY_REFUSED: &str = "scheduled_authority_refused";
/// Code of the refusal for a schedule whose capabilities do not cover what its
/// execution policy needs.
pub const SCHEDULE_POLICY_CAPABILITY_NOT_COVERED: &str = "schedule_policy_capability_not_covered";

/// The identity a registration is owned by: the one the caller acts for,
/// refused by cause when it has none.
pub(crate) fn registering_owner(
    ctx: &ryeos_app::handler_context::HandlerContext,
    trust: &ryeos_engine::trust::TrustStore,
) -> Result<ryeos_state::principal_id::PrincipalId> {
    ctx.require_acting_identity(trust)
        .map_err(anyhow::Error::new)
}

pub(crate) fn structured_refusal(
    status: u16,
    code: &str,
    message: String,
    detail: Value,
) -> anyhow::Error {
    let mut body = serde_json::json!({ "error": message, "error_code": code });
    if let (Some(body), Value::Object(detail)) = (body.as_object_mut(), detail) {
        body.extend(detail);
    }
    anyhow::Error::new(ryeos_app::handler_error::HandlerError::Structured {
        code: code.to_owned(),
        status,
        body,
    })
}

/// Refuse at registration, and when project deployment writes a schedule, a
/// schedule whose authority the first fire would
/// refuse: the same revalidation a fire runs (the pinned grant generations,
/// class, origin, capability coverage and, for a forwarded principal, the
/// delegation's expiry and revocation) and the same execution-policy
/// preauthorization (live project access, advance-head publication and
/// operator-vault exposure must each be covered by the schedule's own
/// capabilities, because a fire runs with exactly those). Without this a
/// schedule registers, then pauses at its first fire.
pub(crate) fn refuse_authority_that_cannot_hold_at_fire(
    parts: &ryeos_app::scheduled_execution_authority::ScheduleAuthorityParts,
    execution: &ryeos_scheduler_contract::ScheduleExecution,
) -> Result<()> {
    let handler_context =
        ryeos_app::scheduled_execution_authority::revalidate_scheduled_execution_with(
            parts, execution,
        )
        .map_err(
            |error| match ryeos_scheduler_contract::ScheduledAuthorityRefusal::find(&error) {
                Some(refusal) => structured_refusal(
                    403,
                    SCHEDULED_AUTHORITY_REFUSED,
                    format!(
                        "this schedule's authority would be refused at its first fire \
                             ({}): {}",
                        refusal.kind, refusal.detail
                    ),
                    serde_json::json!({
                        "refusal": refusal.kind,
                        "outcome": refusal.kind.fire_outcome(),
                    }),
                ),
                None => error,
            },
        )?;
    crate::routes::response_modes::execute_mode::preauthorize_execution_policy_with(
        &execution.policy,
        &handler_context.scopes,
        handler_context.caller_grant.as_ref(),
        &parts.authorizer,
    )
    .map_err(|error| {
        use ryeos_app::execution_policy::OperatorVaultCapabilityRequired;
        match error.downcast_ref::<OperatorVaultCapabilityRequired>() {
            Some(refusal) => structured_refusal(
                403,
                OperatorVaultCapabilityRequired::CODE,
                refusal.to_string(),
                serde_json::json!({ "required_capability": refusal.required_capability() }),
            ),
            None => structured_refusal(
                403,
                SCHEDULE_POLICY_CAPABILITY_NOT_COVERED,
                format!(
                    "this schedule's execution policy would be refused at its first fire: \
                     {error}; add the capability to the schedule's capabilities and register \
                     again"
                ),
                Value::Null,
            ),
        }
    })
}

/// How far the registrant's live grant reaches for the snapshot a schedule
/// names: the scope at which it holds the execute capability of the
/// schedule's root item. A node-owned schedule is judged the same way under
/// the node's own grant, so it reaches only what the node's own role holds; an
/// item ref that does not parse reaches nothing.
pub fn schedule_reach_scope(
    state: &ryeos_app::state::AppState,
    execution: &ryeos_scheduler_contract::ScheduleExecution,
    item_ref: &str,
) -> Option<ryeos_executor::execution::snapshot_reach::ReachScope> {
    use ryeos_executor::execution::snapshot_reach::ReachScope;
    use ryeos_runtime::grant_check::Owner;
    let (kind, subject) = item_ref.split_once(':')?;
    let admitting = ryeos_runtime::authorizer::canonical_cap(kind, subject, "execute");
    let parts = ryeos_app::scheduled_execution_authority::ScheduleAuthorityParts::from_state(state);
    let holds = |owner: Owner| {
        ryeos_app::scheduled_execution_authority::live_grant_holds(
            &parts, execution, &admitting, owner,
        )
    };
    if holds(Owner::NoneDeclared) {
        Some(ReachScope::Any)
    } else {
        let own =
            ryeos_app::project_owner::owner_principal(state, execution.principal_id()).ok()?;
        holds(Owner::Known(own)).then_some(ReachScope::Own)
    }
}

/// Refuse one pinned to a snapshot its registrant cannot reach, with the one
/// typed code. A missing snapshot and another owner's refuse alike. Reads the
/// content store, so it runs on a blocking thread.
pub(crate) fn refuse_unreachable_pinned_snapshot_blocking(
    state: &ryeos_app::state::AppState,
    execution: &ryeos_scheduler_contract::ScheduleExecution,
    item_ref: &str,
) -> Result<()> {
    use ryeos_engine::execution_contract::{PinnedSource, ProjectExecutionPolicy};
    let ProjectExecutionPolicy::Pinned {
        source: PinnedSource::Snapshot { hash },
        ..
    } = &execution.policy.project
    else {
        return Ok(());
    };
    let scope = schedule_reach_scope(state, execution, item_ref);
    match ryeos_executor::execution::snapshot_reach::require_snapshot_reachable(
        state,
        scope,
        execution.principal_id(),
        hash,
    ) {
        Ok(()) => Ok(()),
        Err(
            ryeos_executor::execution::project_source::ProjectSourceError::PinnedSnapshotNotReachable,
        ) => Err(structured_refusal(
            403,
            ryeos_executor::execution::snapshot_reach::PINNED_SNAPSHOT_NOT_REACHABLE,
            "the pinned snapshot is not reachable from the caller's own authority".to_owned(),
            Value::Null,
        )),
        Err(error) => Err(anyhow::anyhow!(error.to_string())),
    }
}

/// Refuse, when a schedule is written, one pinned to a snapshot its registrant
/// cannot reach, with the one typed code and before anything is stored. The
/// same judgement is made again at every fire.
#[cfg(feature = "scheduling")]
pub(crate) async fn refuse_unreachable_pinned_snapshot(
    state: &ryeos_app::state::AppState,
    execution: &ryeos_scheduler_contract::ScheduleExecution,
    item_ref: &str,
) -> Result<()> {
    let state = state.clone();
    let execution = execution.clone();
    let item_ref = item_ref.to_owned();
    tokio::task::spawn_blocking(move || {
        refuse_unreachable_pinned_snapshot_blocking(&state, &execution, &item_ref)
    })
    .await?
}

/// A copy of `state` for a check a retained project deploy session carries. It
/// shares the stores but not the extension table, so a session kept in that
/// table can never hold a path back to itself.
pub(crate) fn detached_for_retention(
    state: &ryeos_app::state::AppState,
) -> ryeos_app::state::AppState {
    ryeos_app::state::AppState {
        extensions: std::sync::Arc::new(ryeos_app::extension_state::ExtensionState::default()),
        ..state.clone()
    }
}

#[cfg(test)]
#[path = "schedule_admission_tests.rs"]
pub(crate) mod tests;
