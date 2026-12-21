//! The one owner filter a read of many records applies: the scope the
//! service gate admitted the call at decides whose records the read reaches.
//!
//! A scope-any call reaches every owner's records, a scope-own call the
//! records its caller's identity owns, and a named-owners call the records of
//! those identities. A record owned by no identity is reached only at scope
//! any. A call whose proof holds no clause for the capability reaches
//! nothing. Listings apply the filter to each candidate before the row, a
//! count or a cursor is built from it, so what a caller cannot reach never
//! shapes the answer; a chain-wide read judges each member with it.

use std::collections::HashMap;

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::seat_authority::ThreadReader;
use ryeos_app::state::AppState;
use ryeos_app::state_store::PersistedEventRecord;
use ryeos_runtime::grant_check::{Proof, Scope};
use ryeos_state::principal_id::PrincipalId;

/// Whose records one call reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerFilter {
    /// Records of every owner, and records owned by no identity.
    Every,
    /// Records the caller's own identity owns; nothing for a caller with no
    /// identity.
    Own(Option<PrincipalId>),
    /// Records these identities own; nothing else.
    Named(Vec<PrincipalId>),
}

impl OwnerFilter {
    /// The filter the gate's `proof` gives `capability` for a caller acting
    /// for `caller`. A scope-own call by a caller with no identity, and a
    /// proof with no clause for the capability, reach nothing.
    pub fn from_proof(proof: &Proof, capability: &str, caller: Option<&PrincipalId>) -> Self {
        match proof.scope_of(capability) {
            Some(Scope::Any) => Self::Every,
            Some(Scope::Own) => Self::Own(caller.cloned()),
            Some(Scope::NamedOwners(owners)) => Self::Named(owners.clone()),
            None => Self::Named(Vec::new()),
        }
    }

    /// [`Self::from_proof`] for a handler call: the caller is the identity
    /// the context acts for. A browser seat's call reaches only its own
    /// identity's records: the capability names a seat was minted with carry
    /// no owner scope, so the gate's judgement of them says nothing of whose
    /// records the seat may read.
    pub fn for_call(
        ctx: &HandlerContext,
        trust: &ryeos_engine::trust::TrustStore,
        proof: &Proof,
        capability: &str,
    ) -> Self {
        let caller = ctx.acting_identity(trust);
        if ctx.has_seat_reader() {
            return Self::Own(caller);
        }
        Self::from_proof(proof, capability, caller.as_ref())
    }

    /// Whether a record owned by `owner` is reached.
    pub fn admits(&self, owner: Option<&PrincipalId>) -> bool {
        match self {
            Self::Every => true,
            Self::Own(caller) => owner.is_some_and(|owner| caller.as_ref() == Some(owner)),
            Self::Named(owners) => owner.is_some_and(|owner| owners.contains(owner)),
        }
    }

    /// Whether this filter reaches the thread `thread_id`, judged at the
    /// owner its record names. A thread that is not stored reaches nothing.
    pub fn reaches_thread(&self, state: &AppState, thread_id: &str) -> Result<bool, HandlerError> {
        if *self == Self::Every {
            return Ok(true);
        }
        let Some(detail) = state
            .state_store
            .get_thread(thread_id)
            .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        else {
            return Ok(false);
        };
        let owner =
            ryeos_app::record_owner::thread_owner(state, &detail.chain_root_id, &detail.thread_id)?;
        Ok(self.admits(owner.as_ref()))
    }

    /// The events of a chain-wide read that this filter reaches: each event
    /// belongs to the thread that wrote it, and each thread is judged once.
    pub fn retain_events(
        &self,
        state: &AppState,
        events: Vec<PersistedEventRecord>,
    ) -> Result<Vec<PersistedEventRecord>, HandlerError> {
        if *self == Self::Every {
            return Ok(events);
        }
        let mut reached: HashMap<String, bool> = HashMap::new();
        let mut kept = Vec::with_capacity(events.len());
        for event in events {
            let keep = match reached.get(&event.thread_id) {
                Some(keep) => *keep,
                None => {
                    let keep = self.reaches_thread(state, &event.thread_id)?;
                    reached.insert(event.thread_id.clone(), keep);
                    keep
                }
            };
            if keep {
                kept.push(event);
            }
        }
        Ok(kept)
    }

    /// The thread reader a signed key reads a listing as under this filter.
    /// A browser seat keeps the reader its binding sealed, and a scope-own
    /// key the reader of its own key (its identity's threads and those of
    /// projects it owns); a caller that reads no thread gets none.
    pub fn thread_reader(&self, ctx: &HandlerContext) -> Option<ThreadReader> {
        if ctx.has_seat_reader() {
            return ctx.thread_reader();
        }
        let reader = ctx.thread_reader()?;
        Some(match self {
            Self::Every => ThreadReader::for_signed_key_at_scope_any(reader.key()),
            Self::Own(_) => reader,
            Self::Named(owners) => {
                ThreadReader::for_signed_key_at_named_owners(reader.key(), owners.clone())
            }
        })
    }
}

/// Refuse, as not found, a browser seat's call on a thread its own reader
/// does not admit. The gate judged the seat's minted capability names, which
/// carry no owner scope, so a core thread read judges the seat itself; every
/// other caller was judged at the thread's owner by the gate alone.
pub fn require_seat_reaches_thread(
    ctx: &HandlerContext,
    state: &AppState,
    thread_id: &str,
) -> Result<(), HandlerError> {
    if !ctx.has_seat_reader() {
        return Ok(());
    }
    let reader = ctx.thread_reader().ok_or(HandlerError::NotFound)?;
    ryeos_app::seat_authority::authorize_exact_thread_subjects(ctx, state, &reader, &[thread_id])
        .map(|_| ())
}

/// Refuse, as not found, a browser seat's call on a record its own identity
/// does not own. As with a thread, the gate judged the seat's minted names at
/// no owner, so a seat reaches only its own identity's records; every other
/// caller was judged at the record's owner by the gate alone.
pub fn require_seat_owns(
    ctx: &HandlerContext,
    trust: &ryeos_engine::trust::TrustStore,
    owner: &PrincipalId,
) -> Result<(), HandlerError> {
    if !ctx.has_seat_reader() {
        return Ok(());
    }
    if ctx.acting_identity(trust).as_ref() == Some(owner) {
        Ok(())
    } else {
        Err(HandlerError::NotFound)
    }
}

#[cfg(test)]
#[path = "owner_filter_tests.rs"]
mod tests;
