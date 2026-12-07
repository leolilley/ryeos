//! The owner stamped on a chain's root, read back for the work that grows the
//! chain.
//!
//! The root's `thread_created` event carries the owner of the work (see
//! `ryeos_state::owner_stamp`). Children, detached children, trace branches,
//! worker turns and continuations copy that stamp; they never choose their
//! own owner, and a caller that has none to name leaves `owner` unset and
//! inherits here.

use ryeos_state::principal_id::PrincipalId;

use super::*;

/// The byte budget of the bounded read of the root's
/// birth event.
const ROOT_BIRTH_BYTES: usize = 64 * 1024;

/// The owner stamped on `chain_root_id`'s root `thread_created`, read under a
/// store guard the caller already holds. `None` means the chain predates
/// stamping; a stamp that is present and malformed is an error.
pub(super) fn chain_root_owner_locked(
    guard: &Inner,
    chain_root_id: &str,
) -> Result<Option<PrincipalId>> {
    let types = [ryeos_state::event_types::THREAD_CREATED.to_string()];
    let page = queries::replay_events_of_types_bounded(
        guard.state_db.projection(),
        chain_root_id,
        Some(chain_root_id),
        None,
        1,
        ROOT_BIRTH_BYTES,
        Some(&types),
    )?;
    let Some(row) = page.rows.into_iter().next() else {
        return Ok(None);
    };
    let event = persisted_event_from_projection_row(row)?;
    ryeos_state::owner_stamp::read(&event.payload)
        .map_err(|error| anyhow!("chain {chain_root_id} root owner stamp: {error}"))
}

/// A new non-root thread's owner: the one its caller named, else the chain
/// root's stamp. A named owner that differs from the root's is refused: the
/// work of a chain has one owner.
pub(super) fn inherited_owner_locked(
    guard: &Inner,
    thread: &NewThreadRecord,
) -> Result<Option<PrincipalId>> {
    let root = chain_root_owner_locked(guard, &thread.chain_root_id)?;
    match (&thread.owner, root) {
        (Some(named), Some(root)) if named != &root => bail!(
            "thread {} names owner {} but chain {} is stamped {}",
            thread.thread_id,
            named.as_text(),
            thread.chain_root_id,
            root.as_text()
        ),
        (Some(named), _) => Ok(Some(named.clone())),
        (None, root) => Ok(root),
    }
}

impl StateStore {
    /// The owner stamped on a chain's root, or `None` for a chain that
    /// predates stamping.
    pub fn chain_root_owner(&self, chain_root_id: &str) -> Result<Option<PrincipalId>> {
        let g = self.lock()?;
        chain_root_owner_locked(&g, chain_root_id)
    }
}
