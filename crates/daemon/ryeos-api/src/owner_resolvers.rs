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

/// A chain, named by its root thread id: the owner of its current
/// placement, as its hosted session is owned (the placement's stamp, through
/// the chain root's). A chain with no placement names no record; one whose
/// placement carries no stamp is owned by no identity.
fn chain(state: &AppState, chain_root_id: &str) -> Result<RecordOwner, String> {
    let Some(placement_thread_id) = state
        .state_store
        .current_chain_placement_thread_id(chain_root_id)
        .map_err(internal)?
    else {
        return Ok(RecordOwner::Absent);
    };
    let owner = ryeos_app::record_owner::stamped_owner(state, chain_root_id, &placement_thread_id)
        .map_err(internal)?;
    Ok(owner.map_or(RecordOwner::Unowned, RecordOwner::Owned))
}

/// A key named by the request: the identity it acts for. A key that acts for
/// no identity (retired, revoked, or in conflicting records) is owned by
/// nobody, so only a scope-any entry reaches what it produced; a value that is
/// not a key fingerprint names no record. A node that cannot resolve owners is
/// `Err`, never an answer.
fn producing_key(state: &AppState, key: &str) -> Result<RecordOwner, String> {
    use ryeos_engine::trust::OwnerRefusal;
    match state.engine.trust_store.owner_for(key) {
        Ok(owner) => Ok(RecordOwner::Owned(owner.principal)),
        Err(OwnerRefusal::NotAFingerprint(_)) => Ok(RecordOwner::Absent),
        Err(OwnerRefusal::KeyNotActive { .. } | OwnerRefusal::RecordConflict { .. }) => {
            Ok(RecordOwner::Unowned)
        }
        Err(refusal @ (OwnerRefusal::Unavailable | OwnerRefusal::ChainCorrupt { .. })) => {
            Err(refusal.code().to_owned())
        }
    }
}

/// A retained provider operation, read by its id: the identity the key that
/// started it acts for. An id that is not a canonical digest, or that names no
/// operation, is absent; an operation whose key acts for no identity is owned
/// by nobody.
fn operation_owner(
    state: &AppState,
    id: &str,
    read: fn(&AppState, &str) -> anyhow::Result<Option<String>>,
) -> Result<RecordOwner, String> {
    if !lillux::valid_hash(id) {
        return Ok(RecordOwner::Absent);
    }
    match read(state, id).map_err(internal)? {
        Some(key) => producing_key(state, &key),
        None => Ok(RecordOwner::Absent),
    }
}

/// A one-shot bootstrap source operation.
fn bootstrap_operation(state: &AppState, id: &str) -> Result<RecordOwner, String> {
    operation_owner(
        state,
        id,
        ryeos_app::operator_runtime_snapshot::bootstrap_operation_key,
    )
}

/// The termination of a bootstrap source.
fn bootstrap_termination(state: &AppState, id: &str) -> Result<RecordOwner, String> {
    operation_owner(
        state,
        id,
        ryeos_app::operator_runtime_snapshot::bootstrap_termination_key,
    )
}

/// A runtime snapshot operation.
fn snapshot_operation(state: &AppState, id: &str) -> Result<RecordOwner, String> {
    operation_owner(
        state,
        id,
        ryeos_app::operator_runtime_snapshot::snapshot_operation_key,
    )
}

/// A restored qualification operation.
fn qualification_operation(state: &AppState, id: &str) -> Result<RecordOwner, String> {
    operation_owner(
        state,
        id,
        ryeos_app::operator_runtime_snapshot::qualification_operation_key,
    )
}

/// The termination of a restored qualification occurrence.
fn qualification_termination(state: &AppState, id: &str) -> Result<RecordOwner, String> {
    operation_owner(
        state,
        id,
        ryeos_app::operator_runtime_snapshot::qualification_termination_key,
    )
}

/// An upload stage, read by its id: the identity the key that opened it acts
/// for.
fn upload_stage(state: &AppState, id: &str) -> Result<RecordOwner, String> {
    match ryeos_app::operator_external_content::upload_stage_key(state, id).map_err(internal)? {
        Some(key) => producing_key(state, &key),
        None => Ok(RecordOwner::Absent),
    }
}

/// A published product witness, read by its hash: the identity the key that
/// owns its coordinate acts for, for a local capture and a received product
/// alike. A hash that names no product witness is absent.
fn product_witness(state: &AppState, hash: &str) -> Result<RecordOwner, String> {
    match ryeos_app::operator_external_content::product_witness_key(state, hash)
        .map_err(internal)?
    {
        Some(key) => producing_key(state, &key),
        None => Ok(RecordOwner::Absent),
    }
}

/// A published content or product qualification, read by its hash: the
/// identity the key that owns it acts for. A hash that names no qualification
/// is absent.
fn qualification(state: &AppState, hash: &str) -> Result<RecordOwner, String> {
    match ryeos_app::operator_external_content::qualification_owner::qualification_owner_key(
        state, hash,
    )
    .map_err(internal)?
    {
        Some(key) => producing_key(state, &key),
        None => Ok(RecordOwner::Absent),
    }
}

/// A project, named by its identity `pid:v1:<owner>/<name>`: the identity the
/// name begins with. A value that is not a project identity names no project.
fn project_identity(_state: &AppState, identity: &str) -> Result<RecordOwner, String> {
    Ok(
        match identity.parse::<ryeos_state::project_identity::ProjectIdentity>() {
            Ok(project) => RecordOwner::Owned(project.owner().clone()),
            Err(_) => RecordOwner::Absent,
        },
    )
}

/// An identity named by a signed statement's issuer, `fp:<key fingerprint>`:
/// the identity that key acts for. The statement is verified under that key
/// before anything is stored, so a forged issuer reaches no record. A value
/// that is not a key principal names no identity.
fn testimony_issuer(state: &AppState, issuer: &str) -> Result<RecordOwner, String> {
    match issuer.strip_prefix("fp:") {
        Some(key) => producing_key(state, key),
        None => Ok(RecordOwner::Absent),
    }
}

/// A retained binding, read by its hash: the identity the key that authorized
/// it acts for.
fn retained_binding(state: &AppState, hash: &str) -> Result<RecordOwner, String> {
    match ryeos_app::operator_external_content::retained_binding_key(state, hash)
        .map_err(internal)?
    {
        Some(key) => producing_key(state, &key),
        None => Ok(RecordOwner::Absent),
    }
}

/// What a publication covers: a frozen export, named by its manifest hash (the
/// identity that froze it; a hash the node never froze is absent), or a
/// recorded run, named by its chain root id (the identity stamped on the run).
/// A thread id is never a 64-digit hash, so the two forms do not meet.
fn publication_root(state: &AppState, named: &str) -> Result<RecordOwner, String> {
    if !lillux::valid_hash(named) {
        return thread(state, named);
    }
    let node_key = state.identity.signing_key().public_key();
    let frozen = ryeos_engine::trust::load_freeze(&state.config.app_root, &node_key, named)
        .map_err(internal)?;
    Ok(match frozen {
        None => RecordOwner::Absent,
        Some(record) => record
            .owner
            .parse()
            .map_or(RecordOwner::Unowned, RecordOwner::Owned),
    })
}

/// A stored publication, named by its id: the identity sealed on it when it
/// was stored.
fn publication(state: &AppState, id: &str) -> Result<RecordOwner, String> {
    let node_key = state.identity.signing_key().public_key();
    let loaded = ryeos_engine::trust::load_publication(&state.config.app_root, &node_key, id)
        .map_err(internal)?;
    Ok(match loaded.stored {
        None => RecordOwner::Absent,
        Some(stored) => stored
            .owner
            .parse()
            .map_or(RecordOwner::Unowned, RecordOwner::Owned),
    })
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

/// A project named by its whole identity (`pid:v1:<owner>/<name>`): the
/// owner the identity itself carries. This says only whose project the request
/// claims to ask about; the gate then requires the caller to be that owner at
/// scope own, and a read returns only what the node recorded under exactly
/// that identity. A value that is not a well-formed identity names no record,
/// so only a caller at scope any reaches the handler, which refuses it.
fn sync_project(_state: &AppState, identity: &str) -> Result<RecordOwner, String> {
    Ok(
        match identity.parse::<ryeos_state::project_identity::ProjectIdentity>() {
            Ok(identity) => RecordOwner::Owned(identity.owner().clone()),
            Err(_) => RecordOwner::Absent,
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
        ("bootstrap_operation", bootstrap_operation as ResolveOwner),
        (
            "bootstrap_termination",
            bootstrap_termination as ResolveOwner,
        ),
        ("bundle_stage", bundle_stage as ResolveOwner),
        ("chain", chain as ResolveOwner),
        ("command", command as ResolveOwner),
        ("producing_key", producing_key as ResolveOwner),
        ("product_witness", product_witness as ResolveOwner),
        ("project", project as ResolveOwner),
        ("project_identity", project_identity as ResolveOwner),
        ("publication", publication as ResolveOwner),
        ("publication_root", publication_root as ResolveOwner),
        ("qualification", qualification as ResolveOwner),
        ("testimony_issuer", testimony_issuer as ResolveOwner),
        ("retained_binding", retained_binding as ResolveOwner),
        (
            "qualification_operation",
            qualification_operation as ResolveOwner,
        ),
        (
            "qualification_termination",
            qualification_termination as ResolveOwner,
        ),
        (
            "remote_worker_workflow",
            crate::handlers::remote_worker_workflows::record_owner as ResolveOwner,
        ),
        ("snapshot_operation", snapshot_operation as ResolveOwner),
        ("sync_project", sync_project as ResolveOwner),
        ("thread", thread as ResolveOwner),
        ("upload_stage", upload_stage as ResolveOwner),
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
        let mut expected = vec![
            "bootstrap_operation",
            "bootstrap_termination",
            "chain",
            "command",
            "producing_key",
            "product_witness",
            "bundle_stage",
            "project",
            "project_identity",
            "publication",
            "publication_root",
            "qualification",
            "qualification_operation",
            "qualification_termination",
            "remote_worker_workflow",
            "retained_binding",
            "snapshot_operation",
            "sync_project",
            "testimony_issuer",
            "thread",
            "upload_stage",
        ];
        if cfg!(feature = "scheduling") {
            expected.extend(["fire", "schedule"]);
        }
        expected.sort_unstable();
        assert_eq!(kinds, expected);
    }
}
