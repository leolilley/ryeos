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
    let gate = CallerGrant::at_gate(grant, capabilities);
    let policy = AuthorizationPolicy::require(admitting_capability);
    let holds = |target: &Target| state.authorizer.check(&gate, &policy, target).is_ok();
    if holds(&Target::undeclared()) {
        Some(ReachScope::Any)
    } else if holds(&Target::caller_owned(grant)) {
        Some(ReachScope::Own)
    } else {
        None
    }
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

#[cfg(test)]
mod tests;
