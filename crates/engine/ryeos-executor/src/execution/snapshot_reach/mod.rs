//! Whether a caller can reach a pinned project snapshot.
//!
//! A hash alone is never authority to read or run a project snapshot. The
//! caller must hold the capability that admitted the request (the execute
//! capability of the root item, as the gate resolved it), and what that
//! capability's scope covers decides the rest:
//!
//! - at scope any the caller is not limited by owner, so a snapshot this node
//!   holds is reachable;
//! - at scope own the snapshot must lie in the history of a head the caller's
//!   own identity owns, or be the base or result of a result-retaining
//!   copy-on-write run that identity owns;
//! - without the capability at either scope nothing is reachable.
//!
//! A snapshot that is not reachable and one that does not exist are refused
//! with the same typed answer, so the check is not an existence oracle.

use ryeos_app::state::AppState;
use ryeos_runtime::authorizer::AuthorizationPolicy;
use ryeos_runtime::grant_check::{CallerGrant, Target};
use ryeos_state::retained_snapshot_holders::RetainedSnapshotHolder;

use super::project_source::{ProjectSourceError, snapshot_in_own_head_history};

/// Stable code of the refusal for a pinned snapshot the caller cannot reach.
pub const PINNED_SNAPSHOT_NOT_REACHABLE: &str = "pinned_snapshot_not_reachable";

/// How far the capability that admitted a request reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachScope {
    /// Held at scope any: not limited by owner.
    Any,
    /// Held at scope own: the caller's own identity only.
    Own,
}

/// The scope at which the caller's grant holds `admitting_capability`, the
/// capability the request was admitted under, or `None` when it holds it at
/// neither. Scope any is tried first: a target that names no owner is reached
/// only by an entry at scope any.
pub fn reach_scope(
    state: &AppState,
    grant: Option<&CallerGrant>,
    capabilities: &[String],
    admitting_capability: &str,
) -> Option<ReachScope> {
    reach_scope_with(
        state.authorizer.as_ref(),
        grant,
        capabilities,
        admitting_capability,
    )
}

/// [`reach_scope`] over the authorizer alone.
pub fn reach_scope_with(
    authorizer: &ryeos_runtime::authorizer::Authorizer,
    grant: Option<&CallerGrant>,
    capabilities: &[String],
    admitting_capability: &str,
) -> Option<ReachScope> {
    let gate = CallerGrant::at_gate(grant, capabilities);
    let policy = AuthorizationPolicy::require(admitting_capability);
    let holds = |target: &Target| authorizer.check(&gate, &policy, target).is_ok();
    if holds(&Target::undeclared()) {
        Some(ReachScope::Any)
    } else if holds(&Target::caller_owned(grant)) {
        Some(ReachScope::Own)
    } else {
        None
    }
}

/// How a site that resolves a pinned snapshot stands to the reach check. Every
/// caller of the chokepoint states one, and the site guard lists each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinnedSnapshotNaming<'a> {
    /// The caller named the hash. `scope` is how far the capability the
    /// request was admitted under reaches for `principal_id`.
    RequestNamed {
        principal_id: &'a str,
        scope: Option<ReachScope>,
    },
    /// The hash is the head the caller's own key reads for the project path it
    /// states, so it names no one else's content.
    CurrentHeadOfCaller,
    /// The node captured the snapshot itself just now, from the live tree the
    /// caller was admitted to.
    CapturedByNode,
    /// The node derived the snapshot from a run it recorded. `source_thread_id`
    /// comes from the node's own context (the authenticated callback's thread,
    /// the run being resumed, or a node-written action intent), never from a
    /// request or a child spec. The chokepoint passes only when the hash is
    /// that run's recorded base, result or operational snapshot. That the new
    /// run descends from the source run is the site's own proof: the spawning
    /// call's parent, or the resumed row itself.
    DerivedFromThread {
        source_thread_id: &'a str,
    },
    /// A site not yet moved to the check: exactly today's behaviour. The guard
    /// lists every one, and the variant is deleted when the last moves.
    /// A handoff target's project snapshot, vouched for by the placement that
    /// verified it: the hash is the source run's own verified checkpoint
    /// candidate, or the target owner's own project head read by the node.
    /// Built only in `worker_placements.rs`, passed through the successor
    /// preparation, and judged here by exact equality with the hash resolved.
    VerifiedPlacement {
        snapshot_hash: &'a str,
    },
    Pending {
        piece: u8,
    },
}

/// What a caller of `resolve_project_context` states about the snapshot its
/// source names. Only a snapshot the request names is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachInput {
    /// The request names a snapshot; `scope` is the caller's reach.
    Judged(Option<ReachScope>),
    /// The source names no snapshot (a live root, or a head or capture the
    /// node resolves itself).
    NotNamed,
    /// A site not yet moved to the check.
    Pending { piece: u8 },
}

/// The facts [`judge`] needs, each read only when the scope asks for it.
pub trait ReachFacts {
    /// Whether this node holds `hash` as a project snapshot.
    fn snapshot_exists(&self) -> Result<bool, ProjectSourceError>;
    /// Whether `hash` lies in the history of a head the caller's own identity
    /// owns.
    fn in_own_head_history(&self) -> Result<bool, ProjectSourceError>;
    /// The result-retaining runs that hold `hash`.
    fn retained_holders(&self) -> Result<Vec<RetainedSnapshotHolder>, ProjectSourceError>;
    /// The caller's own identity id, as the projection stores an owner.
    fn own_owner(&self) -> Result<String, ProjectSourceError>;
}

/// The reach decision. Pure over `facts`, so it is tested without a node.
pub fn judge(
    scope: Option<ReachScope>,
    facts: &dyn ReachFacts,
) -> Result<bool, ProjectSourceError> {
    match scope {
        None => Ok(false),
        Some(ReachScope::Any) => facts.snapshot_exists(),
        Some(ReachScope::Own) => {
            let own = facts.own_owner()?;
            if facts
                .retained_holders()?
                .iter()
                .any(|holder| holder.owner.as_deref() == Some(own.as_str()))
            {
                return Ok(true);
            }
            facts.in_own_head_history()
        }
    }
}

struct NodeFacts<'a> {
    state: &'a AppState,
    principal_id: &'a str,
    snapshot_hash: &'a str,
}

impl ReachFacts for NodeFacts<'_> {
    fn snapshot_exists(&self) -> Result<bool, ProjectSourceError> {
        let other = |error: anyhow::Error| ProjectSourceError::Other(format!("{error:#}"));
        let authority = crate::execution::pinned_state_authority(self.state)?;
        let guard = authority.acquire_shared_guard().map_err(other)?;
        authority.ensure_guard(&guard).map_err(other)?;
        let cas = authority.cas_store().map_err(other)?;
        Ok(
            ryeos_state::project_materialization::load_project_snapshot_bounded(
                &cas,
                self.snapshot_hash,
            )
            .map_err(other)?
            .is_some(),
        )
    }

    fn in_own_head_history(&self) -> Result<bool, ProjectSourceError> {
        snapshot_in_own_head_history(self.state, self.principal_id, self.snapshot_hash)
    }

    fn retained_holders(&self) -> Result<Vec<RetainedSnapshotHolder>, ProjectSourceError> {
        self.state
            .state_store
            .with_state_db(|db| db.retained_snapshot_holders(self.snapshot_hash))
            .map_err(|error| ProjectSourceError::Other(format!("{error:#}")))
    }

    fn own_owner(&self) -> Result<String, ProjectSourceError> {
        ryeos_app::project_owner::owner_principal(self.state, self.principal_id)
            .map(|owner| owner.to_string())
            .map_err(|error| ProjectSourceError::Other(format!("{error:#}")))
    }
}

/// Refuse with [`ProjectSourceError::PinnedSnapshotNotReachable`] unless the
/// caller can reach `snapshot_hash` at `scope`. Reads refs, the projection and
/// the content store, so it runs on a blocking thread.
pub fn require_snapshot_reachable(
    state: &AppState,
    scope: Option<ReachScope>,
    principal_id: &str,
    snapshot_hash: &str,
) -> Result<(), ProjectSourceError> {
    let facts = NodeFacts {
        state,
        principal_id,
        snapshot_hash,
    };
    if judge(scope, &facts)? {
        Ok(())
    } else {
        Err(ProjectSourceError::PinnedSnapshotNotReachable)
    }
}

/// Apply `naming` to `snapshot_hash`: only a request-named snapshot is judged.
pub fn enforce_naming(
    state: &AppState,
    naming: PinnedSnapshotNaming<'_>,
    snapshot_hash: &str,
) -> Result<(), ProjectSourceError> {
    match naming {
        PinnedSnapshotNaming::RequestNamed {
            principal_id,
            scope,
        } => require_snapshot_reachable(state, scope, principal_id, snapshot_hash),
        PinnedSnapshotNaming::DerivedFromThread { source_thread_id } => {
            require_recorded_by_thread(state, source_thread_id, snapshot_hash)
        }
        PinnedSnapshotNaming::VerifiedPlacement {
            snapshot_hash: verified,
        } => {
            if verified == snapshot_hash {
                Ok(())
            } else {
                tracing::error!(
                    "a handoff target's pinned snapshot is not the one its placement verified"
                );
                Err(ProjectSourceError::PinnedSnapshotNotReachable)
            }
        }
        PinnedSnapshotNaming::CurrentHeadOfCaller
        | PinnedSnapshotNaming::CapturedByNode
        | PinnedSnapshotNaming::Pending { .. } => Ok(()),
    }
}

/// How a child spawn names the snapshot it resolves. `node_captured` holds the
/// hashes this very spawn call got back from the node's own capture or seal
/// functions, taken straight from their return values and never read back
/// from a record, a spec or a parameter. A hash that is not one of those is
/// the parent's own recorded snapshot (`DerivedFromThread`). A hash bound by an
/// earlier call of the same spawn is added to `node_captured` only after the
/// bound authority is read back by the parent's own follow key or operation
/// id, so it is the node's own earlier capture.
pub fn spawn_naming<'a>(
    snapshot_hash: &str,
    node_captured: &[String],
    parent_thread_id: &'a str,
) -> PinnedSnapshotNaming<'a> {
    if node_captured.iter().any(|hash| hash == snapshot_hash) {
        PinnedSnapshotNaming::CapturedByNode
    } else {
        // Not captured for this parent: the parent's own record must name it,
        // and a hash it does not name is refused.
        PinnedSnapshotNaming::DerivedFromThread {
            source_thread_id: parent_thread_id,
        }
    }
}

/// The snapshots a run's own record names: its base, its result and the
/// operational snapshot of its project authority.
pub fn thread_recorded_snapshots(row: &ryeos_state::queries::ThreadRow) -> Vec<&str> {
    [
        row.base_project_snapshot_hash.as_deref(),
        row.result_project_snapshot_hash.as_deref(),
        row.project_authority.operational_snapshot_projection(),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Whether `snapshot_hash` is one of the snapshots `row` records. Exact
/// equality only.
pub fn thread_records_snapshot(
    row: Option<&ryeos_state::queries::ThreadRow>,
    snapshot_hash: &str,
) -> bool {
    row.is_some_and(|row| thread_recorded_snapshots(row).contains(&snapshot_hash))
}

/// Refuse unless `source_thread_id`'s own row records `snapshot_hash`. A
/// mismatch at a node-derived site is a node fault, not a caller's, so it is
/// logged at error level; the caller sees the one typed refusal.
fn require_recorded_by_thread(
    state: &AppState,
    source_thread_id: &str,
    snapshot_hash: &str,
) -> Result<(), ProjectSourceError> {
    let row = state
        .state_store
        .with_state_db(|db| db.get_thread(source_thread_id))
        .map_err(|error| ProjectSourceError::Other(format!("{error:#}")))?;
    if thread_records_snapshot(row.as_ref(), snapshot_hash) {
        return Ok(());
    }
    tracing::error!(
        source_thread_id,
        "a node-derived pinned snapshot is not recorded by its source run"
    );
    Err(ProjectSourceError::PinnedSnapshotNotReachable)
}

#[cfg(test)]
mod tests;
