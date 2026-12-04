//! Retained items whose pinning key is no longer the node's operator.
//!
//! The node judges its operator by one rule, [`is_operator_key`]: the
//! configured operator key or an Active Operator-role signer. A key merely
//! linked into the operator's owner, or held in the operator's pinned record,
//! is not the operator. Several retained records pin the key that admitted
//! them, and each re-validates that pin with the operator judgement when it is
//! next used. A record whose pinning key fails the judgement is refused
//! `operator_key_required` there.
//!
//! This module is the read-only enumeration of those records, so an operator
//! can see them before the refusal: at daemon start (before anything is
//! resumed or re-validated) and in the doctor status. Listing an item never
//! exempts it: it still meets the same judgement when it is re-validated.
//!
//! Enumerated record sets, each through the reader that already serves it:
//! - live dedicated sessions (every state but `terminal`), pinned by the
//!   session's owner principal;
//! - the sealed requests of live root threads that carry an admitted operator
//!   authority (a remotely adopted execution), pinned by that authority's
//!   owner principal;
//! - unsettled qualification candidate allocations, pinned by the operator
//!   principal their reservation names;
//! - active external-content bindings, pinned by the operator that authorized
//!   them.

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};

use crate::operator_authority::is_operator_key;
use crate::state::AppState;

static START_LISTING_FAILURE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Note, for this daemon process, that the start-time listing or its start
/// record could not be made. Only the first reason is kept. The external
/// status reads it back so doctor can say the start listing is missing rather
/// than leave it to a log line.
pub fn record_start_listing_failure(reason: impl Into<String>) {
    let _ = START_LISTING_FAILURE.set(reason.into());
}

/// The reason the start-time listing failed in this process, if it did.
pub fn start_listing_failure() -> Option<String> {
    START_LISTING_FAILURE.get().cloned()
}

/// Which retained record set an item came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetainedOperatorOwnerKind {
    /// A dedicated session that has not ended; the item is its placement
    /// thread id.
    DedicatedSession,
    /// The sealed request of a live root thread carrying an admitted operator
    /// authority; the item is the thread id.
    SealedRequest,
    /// An unsettled qualification candidate allocation; the item is its
    /// placement thread id.
    QualificationAllocation,
    /// An active external-content binding; the item is its binding subject id.
    BindingOwner,
}

/// One retained item pinned by a key that is not the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedOperatorOwner {
    pub kind: RetainedOperatorOwnerKind,
    pub item_id: String,
    /// The pinning principal, in `fp:<fingerprint>` form.
    pub pinning_key: String,
    /// Both ways out, the preferred one first.
    pub cure: String,
}

/// The cure text for an item pinned by `key`: re-pinning is preferred because
/// trusting the key as an operator widens authority beyond this one item.
pub fn cure_for(key: &str) -> String {
    format!(
        "re-pin or re-issue this item under the operator key; or run \
         `ryeos trust pin --role operator {key}`, which gives that key full \
         operator authority on this node"
    )
}

/// Every retained item whose pinning key fails [`is_operator_key`] now.
///
/// Read-only: nothing is resumed, refused or rewritten. The order is stable
/// (by record set, then by item id) so a receipt of the result is comparable
/// across starts.
pub fn retained_operator_owners(state: &AppState) -> Result<Vec<RetainedOperatorOwner>> {
    let mut owners = Vec::new();
    let mut note = |kind: RetainedOperatorOwnerKind, item_id: &str, key: &str| {
        if !is_operator_key(&state.config.app_root, &state.engine.trust_store, key) {
            owners.push(RetainedOperatorOwner {
                kind,
                item_id: item_id.to_owned(),
                pinning_key: key.to_owned(),
                cure: cure_for(key),
            });
        }
    };

    for policy in crate::dedicated_session_service::SESSION_STATE_POLICY
        .iter()
        .filter(|policy| policy.state != "terminal")
    {
        for session in state
            .state_store
            .dedicated_sessions_in_state(policy.state)
            .with_context(|| format!("list `{}` dedicated sessions", policy.state))?
        {
            note(
                RetainedOperatorOwnerKind::DedicatedSession,
                &session.placement_thread_id,
                &session.owner_principal,
            );
        }
    }

    let mut live = state
        .state_store
        .list_threads_by_status(&["created", "running"])
        .context("list live threads")?;
    live.sort_by(|left, right| left.thread_id.cmp(&right.thread_id));
    for thread in live {
        if thread.chain_root_id != thread.thread_id || thread.admitted_launch_capsule_hash.is_none()
        {
            continue;
        }
        let Some(capsule) = state
            .state_store
            .admitted_launch_capsule(&thread.thread_id)
            .with_context(|| format!("load the launch capsule of `{}`", thread.thread_id))?
        else {
            continue;
        };
        let sealed =
            crate::thread_lifecycle::SealedRootExecutionRequest::decode_from_admitted_capsule(
                &capsule,
            )
            .with_context(|| format!("decode the sealed request of `{}`", thread.thread_id))?;
        if let Some(authority) = sealed.admitted_operator_authority() {
            note(
                RetainedOperatorOwnerKind::SealedRequest,
                &thread.thread_id,
                &authority.owner_principal,
            );
        }
    }

    for placement in state
        .state_store
        .unsettled_external_allocation_placements()
        .context("list unsettled external allocations")?
    {
        let Some(record) = state.state_store.external_allocation(&placement)? else {
            continue;
        };
        if let crate::runtime_db::external_execution::ExternalAllocationOwner::QualificationCandidate(
            owner,
        ) = &record.reservation.owner
        {
            note(
                RetainedOperatorOwnerKind::QualificationAllocation,
                &placement,
                &owner.operator_principal,
            );
        }
    }

    let authority = state.state_store.pinned_state_authority()?;
    let _guard = authority.acquire_shared_guard()?;
    let cas = authority.cas_store()?;
    let heads = state.state_store.with_state_db(|db| {
        db.list_generic_head_refs(ryeos_state::objects::EXTERNAL_CONTENT_BINDING_HEAD_NAMESPACE)
    })?;
    for head in heads {
        let value = cas
            .get_object(&head.target_hash)?
            .with_context(|| format!("binding head `{}` target is absent", head.name))?;
        let binding = ryeos_state::objects::ExternalContentBinding::from_value(&value)
            .with_context(|| format!("binding head `{}`", head.name))?;
        if binding.state != ryeos_state::objects::ExternalContentBindingState::Active {
            continue;
        }
        note(
            RetainedOperatorOwnerKind::BindingOwner,
            &binding.binding_subject_id,
            &format!("fp:{}", binding.authorized_by),
        );
    }
    Ok(owners)
}
