//! The resolvers of the node's record kinds: how the service gate reads the
//! owner of the record a request names. A service item declares the kind
//! (`owner: { record_kind: <kind>, request_field: <field> }`); the gate
//! calls the resolver registered here for that kind.

use ryeos_app::owner_resolvers::{OwnerResolvers, RecordOwner, ResolveOwner};
use ryeos_app::state::AppState;

fn internal(error: impl std::fmt::Display) -> String {
    format!("{error:#}")
}

/// A thread: the identity stamped on its birth, or its chain root's.
fn thread(state: &AppState, thread_id: &str) -> Result<RecordOwner, String> {
    let Some(view) = state.threads.get_thread_view(thread_id).map_err(internal)? else {
        return Ok(RecordOwner::Absent);
    };
    let owner = ryeos_app::record_owner::stamped_owner(
        state,
        &view.thread.chain_root_id,
        &view.thread.thread_id,
    )
    .map_err(internal)?;
    Ok(owner.map_or(RecordOwner::Unowned, RecordOwner::Owned))
}

/// A command: the owner of the thread it was sent to.
fn command(state: &AppState, command_id: &str) -> Result<RecordOwner, String> {
    let Ok(command_id) = command_id.parse::<i64>() else {
        return Ok(RecordOwner::Absent);
    };
    let Some(record) = state
        .state_store
        .get_command(command_id)
        .map_err(internal)?
    else {
        return Ok(RecordOwner::Absent);
    };
    thread(state, &record.thread_id)
}

/// A project checkout, named by its path: the owner of the node's one
/// registration that lists the path, resolved to the canonical checkout the
/// way a handler opens it. A path that does not resolve, or that no single
/// registration lists, is absent; a registry the node cannot read is `Err`.
fn project(state: &AppState, path: &str) -> Result<RecordOwner, String> {
    use ryeos_app::live_project_path::{NamedCheckout, read_named_checkout};
    Ok(
        match read_named_checkout(state, std::path::Path::new(path)).map_err(internal)? {
            NamedCheckout::Registered { identity, .. } => {
                RecordOwner::Owned(identity.owner().clone())
            }
            NamedCheckout::Unresolved
            | NamedCheckout::NotCanonical
            | NamedCheckout::Unregistered => RecordOwner::Absent,
        },
    )
}

/// A staged bundle, named by its tree digest: the identity sealed into its
/// record when it was staged. A stage made before that field existed is owned
/// by the identity its staging key acts for now, read once here; a key that
/// acts for none leaves the stage unowned, so only scope any reaches it. A
/// digest with no stage is absent.
fn bundle_stage(state: &AppState, digest: &str) -> Result<RecordOwner, String> {
    use ryeos_node::bundle_staging::StagingArea;
    if !lillux::valid_hash(digest) {
        return Ok(RecordOwner::Absent);
    }
    let Some(area) = StagingArea::open_if_present(&state.config.app_root).map_err(internal)? else {
        return Ok(RecordOwner::Absent);
    };
    let Ok(stage) = area.read_stage(digest, &state.identity.signing_key().public_key()) else {
        return Ok(RecordOwner::Absent);
    };
    Ok(stage_owner(state, &stage.record).map_or(RecordOwner::Unowned, RecordOwner::Owned))
}

/// The identity that owns a staging record: the one sealed in it, else the
/// one its staging key acts for now.
pub fn stage_owner(
    state: &AppState,
    record: &ryeos_node::bundle_staging::StagingRecord,
) -> Option<ryeos_state::principal_id::PrincipalId> {
    match &record.requested_by_identity {
        Some(identity) => identity.parse().ok(),
        None => ryeos_app::handler_context::acting_identity_of_key(
            &state.engine.trust_store,
            &format!("fp:{}", record.requested_by),
        )
        .ok(),
    }
}

#[cfg(feature = "scheduling")]
/// A schedule: the identity sealed into its execution when it was
/// registered.
fn schedule(state: &AppState, schedule_id: &str) -> Result<RecordOwner, String> {
    let scheduler = crate::api_state::selected_scheduler(state).map_err(internal)?;
    let Some(spec) = scheduler
        .scheduler_db()
        .get_spec(schedule_id)
        .map_err(internal)?
    else {
        return Ok(RecordOwner::Absent);
    };
    Ok(sealed_owner(&spec.execution))
}

/// The owner a schedule's sealed execution names. The key that signed the
/// registration is not read: it may since have been retired or revoked, and
/// the schedule stays its identity's, as every scheduler handler compares.
#[cfg_attr(not(feature = "scheduling"), allow(dead_code))]
fn sealed_owner(execution: &ryeos_scheduler_contract::ScheduleExecution) -> RecordOwner {
    RecordOwner::Owned(execution.owner.clone())
}

#[cfg(feature = "scheduling")]
/// A fire: the owner of the schedule its id names.
fn fire(state: &AppState, fire_id: &str) -> Result<RecordOwner, String> {
    match crate::handlers::scheduler_explain_fire::parse_fire_id(fire_id) {
        Ok((schedule_id, _)) => schedule(state, &schedule_id),
        Err(_) => Ok(RecordOwner::Absent),
    }
}

/// Every record kind a service item may name.
pub fn registry() -> OwnerResolvers {
    #[allow(unused_mut)]
    let mut entries: Vec<(&'static str, ResolveOwner)> = vec![
        ("bundle_stage", bundle_stage as ResolveOwner),
        ("command", command as ResolveOwner),
        ("project", project as ResolveOwner),
        (
            "remote_worker_workflow",
            crate::handlers::remote_worker_workflows::record_owner as ResolveOwner,
        ),
        ("thread", thread as ResolveOwner),
    ];
    #[cfg(feature = "scheduling")]
    entries.extend([
        ("fire", fire as ResolveOwner),
        ("schedule", schedule as ResolveOwner),
    ]);
    OwnerResolvers::new(&entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The registering key below is in no trust store, as a retired or
    /// revoked key is no longer an active one: the owner is still the
    /// identity the execution was sealed with.
    #[test]
    fn a_schedule_is_owned_by_its_sealed_identity_whatever_became_of_its_registering_key() {
        let owner: ryeos_state::principal_id::PrincipalId =
            format!("pid:v1:{}", "ab".repeat(32)).parse().unwrap();
        let execution = ryeos_scheduler_contract::ScheduleExecution {
            authority: ryeos_scheduler_contract::ScheduleExecutionAuthority::Node {
                principal_id: format!("fp:{}", "cd".repeat(32)),
                effective_origin_site_id: "site:local".to_owned(),
            },
            owner: owner.clone(),
            capabilities: vec!["ryeos.execute.tool.test/job".to_owned()],
            policy: ryeos_engine::execution_contract::ExecutionPolicy::projectless(
                ryeos_engine::execution_contract::ExecutionResponse::Accepted,
            ),
            limits: None,
            max_fires: None,
            expires_at: None,
            sealed_project: None,
        };
        assert_eq!(sealed_owner(&execution), RecordOwner::Owned(owner));
    }

    #[test]
    fn every_record_kind_a_service_item_names_has_a_resolver() {
        let kinds: Vec<_> = registry().kinds().collect();
        if cfg!(feature = "scheduling") {
            assert_eq!(
                kinds,
                [
                    "bundle_stage",
                    "command",
                    "fire",
                    "project",
                    "remote_worker_workflow",
                    "schedule",
                    "thread"
                ]
            );
        } else {
            assert_eq!(
                kinds,
                [
                    "bundle_stage",
                    "command",
                    "project",
                    "remote_worker_workflow",
                    "thread"
                ]
            );
        }
    }
}
