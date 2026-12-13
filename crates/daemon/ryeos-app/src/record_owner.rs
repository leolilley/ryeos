//! The owner of a stored record, as an identity id, for the owner checks of
//! [`HandlerContext`](crate::handler_context::HandlerContext).
//!
//! A thread's owner is the one its `thread_created` event was stamped with at
//! admission; `requested_by` names only the key that acted. A
//! record that stores the key that created it is owned by the identity that
//! key acts for on this node now, through the node's one ownership resolver;
//! a key that no longer acts owns nothing.

use anyhow::Result;
use ryeos_state::principal_id::PrincipalId;

use crate::state::AppState;

/// The owner of thread `thread_id` in chain `chain_root_id`: the identity
/// stamped on its own birth, or on its chain root's when its own carries
/// none (a child or continuation). `None` when neither carries one (a
/// node-started chain): such a thread is owned by no identity.
pub fn stamped_owner(
    state: &AppState,
    chain_root_id: &str,
    thread_id: &str,
) -> Result<Option<PrincipalId>> {
    state.state_store.thread_owner(chain_root_id, thread_id)
}

/// The identity the stored key `key` acts for on this node, or `None` when
/// it acts for none any more (retired, revoked, unknown).
pub fn key_owner(state: &AppState, key: &str) -> Option<PrincipalId> {
    crate::project_owner::owner_principal(state, key).ok()
}

/// [`stamped_owner`] for a handler: a thread whose stamp cannot be read
/// refuses the call as an internal error, never as "not the owner".
pub fn thread_owner(
    state: &AppState,
    chain_root_id: &str,
    thread_id: &str,
) -> Result<Option<PrincipalId>, crate::handler_error::HandlerError> {
    stamped_owner(state, chain_root_id, thread_id)
        .map_err(|error| crate::handler_error::HandlerError::Internal(format!("{error:#}")))
}

/// The owner of a dedicated session: its placement thread's stamp (through
/// its chain root's). The session's `owner_principal` names only the key that
/// admitted it; the owner is never read from a second copy beside the stamp.
pub fn session_owner(
    state: &AppState,
    session: &crate::runtime_db::DedicatedSessionRecord,
) -> Result<Option<PrincipalId>, crate::handler_error::HandlerError> {
    thread_owner(state, &session.chain_root_id, &session.placement_thread_id)
}

/// The owner of a worker handoff operation: the stamp of the placement
/// thread it holds on this node (the source placement on the source node,
/// the successor placement on the target node), through its chain root's.
pub fn handoff_owner(
    state: &AppState,
    operation: &crate::worker_handoff::WorkerSessionHandoffJobOperation,
) -> Result<Option<PrincipalId>, crate::handler_error::HandlerError> {
    let local_thread = match operation.role {
        crate::worker_handoff::WorkerHandoffJobRole::Source => {
            &operation.source_placement_thread_id
        }
        crate::worker_handoff::WorkerHandoffJobRole::Target => {
            &operation.successor_placement_thread_id
        }
    };
    thread_owner(state, &operation.chain_root_id, local_thread)
}
