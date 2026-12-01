//! One live writer per checkout, as callers use it.
//!
//! The stored rule lives in `runtime_db::live_checkout_lock`. This module
//! names a checkout, takes and releases holds for the three kinds of live
//! writer (a worker session, a live writing run, a local apply), and releases
//! stranded holds at startup.

use std::path::Path;

use anyhow::Result;

use crate::runtime_db::{
    LiveCheckoutHeld, LiveCheckoutLockMode, LiveCheckoutLockOutcome, LiveCheckoutLockTake,
};
use crate::state::AppState;

pub use crate::runtime_db::LIVE_CHECKOUT_HELD;

/// The lock key of the checkout at `canonical`: the identity of the one
/// registration that lists it, or, for a checkout no single registration
/// names (an operator's unregistered directory), its canonical path.
pub fn checkout_key(state: &AppState, canonical: &Path) -> String {
    checkout_key_for(
        crate::live_project_path::registered_identity_for_checkout(state, canonical),
        canonical,
    )
}

fn checkout_key_for(
    identity: Option<ryeos_state::project_identity::ProjectIdentity>,
    canonical: &Path,
) -> String {
    match identity {
        Some(identity) => format!("project:{identity}"),
        None => format!("path:{}", canonical.display()),
    }
}

/// Hold the checkout `checkout_key` for the thread `thread_id` in `mode`.
/// The hold follows the thread: finalizing it releases the hold, and startup
/// reconcile releases it once the thread is terminal or absent. A conflicting
/// hold is the typed [`LiveCheckoutHeld`] error and writes nothing.
pub fn hold_for_thread(
    state: &AppState,
    checkout_key: &str,
    thread_id: &str,
    mode: LiveCheckoutLockMode,
) -> Result<()> {
    match state
        .state_store
        .take_live_checkout_lock(&LiveCheckoutLockTake {
            checkout_key,
            holder_id: thread_id,
            mode,
            owner_thread_id: Some(thread_id),
        })? {
        LiveCheckoutLockOutcome::Taken => Ok(()),
        LiveCheckoutLockOutcome::Held { holders } => {
            Err(LiveCheckoutHeld::from_holders(&holders).into())
        }
    }
}

/// An exclusive hold that lives as long as this value: a local apply holds
/// the checkout while it writes. Dropping it releases the hold; if the daemon
/// dies first, startup reconcile releases it, since the process that held it
/// is gone.
pub struct ScopedCheckoutHold {
    state: AppState,
    holder_id: String,
}

impl ScopedCheckoutHold {
    pub fn exclusive(state: &AppState, checkout_key: &str) -> Result<Self> {
        let holder_id = format!("scoped:{:032x}", rand::random::<u128>());
        match state
            .state_store
            .take_live_checkout_lock(&LiveCheckoutLockTake {
                checkout_key,
                holder_id: &holder_id,
                mode: LiveCheckoutLockMode::Exclusive,
                owner_thread_id: None,
            })? {
            LiveCheckoutLockOutcome::Taken => Ok(Self {
                state: state.clone(),
                holder_id,
            }),
            LiveCheckoutLockOutcome::Held { holders } => {
                Err(LiveCheckoutHeld::from_holders(&holders).into())
            }
        }
    }
}

impl Drop for ScopedCheckoutHold {
    fn drop(&mut self) {
        if let Err(error) = self
            .state
            .state_store
            .release_live_checkout_lock(&self.holder_id)
        {
            tracing::warn!(
                holder_id = %self.holder_id,
                error = %format!("{error:#}"),
                "failed to release a scoped live checkout hold; startup reconcile releases it"
            );
        }
    }
}

/// Release every hold whose holder can no longer be writing: a thread holder
/// whose thread is terminal or absent, and a scoped holder taken by an
/// earlier daemon process. A hold whose thread is still nonterminal (a
/// session waiting to recover, a run about to resume) is kept: it is never
/// released early. Returns the number of holds released.
pub fn reconcile_stranded_holds(state: &AppState) -> Result<usize> {
    let current_generation = crate::runtime_db::daemon_generation_id();
    let mut released = 0usize;
    for holder in state.state_store.live_checkout_locks()? {
        let stranded = match holder.owner_thread_id.as_deref() {
            Some(thread_id) => state
                .state_store
                .get_thread(thread_id)?
                .is_none_or(|thread| crate::state_store::is_terminal_status(&thread.status)),
            None => holder.lifeline_id != current_generation,
        };
        if stranded {
            released += state
                .state_store
                .release_live_checkout_lock(&holder.holder_id)?;
        }
    }
    Ok(released)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_registered_checkout_is_keyed_by_its_identity_and_any_other_by_its_path() {
        let identity: ryeos_state::project_identity::ProjectIdentity =
            format!("pid:v1:{}/acme", "a".repeat(64)).parse().unwrap();
        assert_eq!(
            checkout_key_for(Some(identity.clone()), Path::new("/work/a")),
            format!("project:{identity}")
        );
        assert_eq!(checkout_key_for(None, Path::new("/work/a")), "path:/work/a");
    }
}
