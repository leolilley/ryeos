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

/// The refusal's code, shared by every birth site: a `thread_created` with no
/// owner stamp is never written.
fn without_owner(thread_id: &str, why: &str) -> anyhow::Error {
    anyhow!(
        "{}: thread {thread_id} {why}",
        ryeos_state::owner_stamp::OwnerStampError::Missing
    )
}

/// A new thread's owner, read where it is born. A root names its own owner and
/// must name one. Any other thread takes the chain root's stamp under the store
/// guard: a caller never chooses it, a named owner that differs from the
/// root's is refused, and a chain whose root predates stamping gains no child.
pub(super) fn inherited_owner_locked(
    guard: &Inner,
    thread: &NewThreadRecord,
) -> Result<Option<PrincipalId>> {
    if thread.thread_id == thread.chain_root_id {
        return root_owner(thread);
    }
    let root = chain_root_owner_locked(guard, &thread.chain_root_id)?.ok_or_else(|| {
        without_owner(
            &thread.thread_id,
            "joins a chain whose root carries no owner stamp",
        )
    })?;
    match &thread.owner {
        Some(named) if named != &root => bail!(
            "thread {} names owner {} but chain {} is stamped {}",
            thread.thread_id,
            named.as_text(),
            thread.chain_root_id,
            root.as_text()
        ),
        _ => Ok(Some(root)),
    }
}

/// A root's owner: the one it names, and it must name one.
pub(super) fn root_owner(thread: &NewThreadRecord) -> Result<Option<PrincipalId>> {
    match &thread.owner {
        Some(owner) => Ok(Some(owner.clone())),
        None => unnamed_root_owner()
            .map_err(|()| without_owner(&thread.thread_id, "is a root born with no owner")),
    }
}

/// A continuation or adoption successor's owner: always the chain root's stamp.
pub(super) fn successor_owner_locked(
    guard: &Inner,
    chain_root_id: &str,
    successor_id: &str,
) -> Result<PrincipalId> {
    chain_root_owner_locked(guard, chain_root_id)?.ok_or_else(|| {
        without_owner(
            successor_id,
            "would succeed a chain whose root carries no owner stamp",
        )
    })
}

/// Test builds only: how a root that names no owner is met. Production always
/// refuses it. `Fixture` (the default) gives it the shared test owner so that
/// fixtures that are not about ownership need no edit; `Strict` is production's
/// refusal; `Legacy` writes the root unstamped, as a chain born before
/// stamping, so the refusal at its children can be shown.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OwnerMode {
    Fixture,
    Strict,
    Legacy,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static OWNER_MODE: std::cell::Cell<OwnerMode> = const { std::cell::Cell::new(OwnerMode::Fixture) };
}

/// Set how the current test thread meets a root that names no owner.
#[cfg(any(test, feature = "test-support"))]
pub fn set_owner_mode_on_this_thread(mode: OwnerMode) {
    OWNER_MODE.with(|cell| cell.set(mode));
}

#[cfg(any(test, feature = "test-support"))]
fn unnamed_root_owner() -> Result<Option<PrincipalId>, ()> {
    match OWNER_MODE.with(std::cell::Cell::get) {
        OwnerMode::Fixture => Ok(Some(
            format!("pid:v1:{}", "c".repeat(64))
                .parse()
                .expect("a principal id"),
        )),
        OwnerMode::Legacy => Ok(None),
        OwnerMode::Strict => Err(()),
    }
}

#[cfg(not(any(test, feature = "test-support")))]
fn unnamed_root_owner() -> Result<Option<PrincipalId>, ()> {
    Err(())
}

impl StateStore {
    /// The owner stamped on a chain's root, or `None` for a chain that
    /// predates stamping.
    pub fn chain_root_owner(&self, chain_root_id: &str) -> Result<Option<PrincipalId>> {
        let g = self.lock()?;
        chain_root_owner_locked(&g, chain_root_id)
    }
}
