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

#[cfg(feature = "scheduling")]
/// A schedule: the identity the stored key that registered it acts for now.
fn schedule(state: &AppState, schedule_id: &str) -> Result<RecordOwner, String> {
    let scheduler = crate::api_state::selected_scheduler(state).map_err(internal)?;
    let Some(spec) = scheduler
        .scheduler_db()
        .get_spec(schedule_id)
        .map_err(internal)?
    else {
        return Ok(RecordOwner::Absent);
    };
    Ok(
        ryeos_app::record_owner::key_owner(state, spec.execution.principal_id())
            .map_or(RecordOwner::Unowned, RecordOwner::Owned),
    )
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
        ("command", command as ResolveOwner),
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

    #[test]
    fn every_record_kind_a_service_item_names_has_a_resolver() {
        let kinds: Vec<_> = registry().kinds().collect();
        if cfg!(feature = "scheduling") {
            assert_eq!(kinds, ["command", "fire", "schedule", "thread"]);
        } else {
            assert_eq!(kinds, ["command", "thread"]);
        }
    }
}
