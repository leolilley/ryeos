//! An init over a node that is already set up adds the offline capabilities
//! the first holder's grant lacks.
//!
//! A first holder's grant gets one capability for each entry of the operation
//! table at genesis, so a stopped-node command added to the table afterwards
//! is out of its reach. Adding one extends authority, so the holder's own
//! signed statement, with the digest of the exact list shown, is what the act
//! applier admits. Nothing is added without that digest, and each holder
//! adds to its own grant only, with its own key.

use std::path::Path;

use anyhow::{Context as _, Result, bail};
use lillux::crypto::Ed25519SigningKey;
use ryeos_node_runtime::act_applier::{Applier, SignedTopUp, TopUpStatement, confirmation_digest};
use ryeos_node_runtime::grant_body::GrantCapability;
use ryeos_node_runtime::identity::{NodeIdentity, VerifiedAuthorizedKeyGrant};
use ryeos_node_runtime::state_lock::HeldStateLock;

use crate::offline_operation::table;

/// One capability a top-up would add, as the person is shown it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Addition {
    pub scope: String,
    /// The operation the capability admits.
    pub operation: &'static str,
    /// Information only: the operation changes what the node trusts or runs.
    pub authority_bearing: bool,
    /// The capability counts only for a request from this node's own machine.
    pub local_socket_only: bool,
    pub capability: GrantCapability,
}

/// What a top-up of one first holder's grant would add, and the digest that
/// confirms exactly that list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopUpPlan {
    /// Fingerprint (bare hex) of the holder's key.
    pub holder: String,
    /// Whole-file digest of the grant the top-up replaces.
    pub replaces: String,
    pub additions: Vec<Addition>,
    /// What the person passes back to confirm this list.
    pub confirmation: String,
}

/// The capabilities of the operation table that `grant` lacks, in the table's
/// order, each as a first holder's grant at genesis would carry it.
pub fn missing_capabilities(grant: &VerifiedAuthorizedKeyGrant) -> Vec<Addition> {
    let genesis = super::genesis::first_holder_offline_capabilities();
    table::operations()
        .iter()
        .filter_map(|spec| {
            let scope = spec.scope();
            if grant
                .content
                .capabilities
                .iter()
                .any(|held| held.name == scope)
            {
                return None;
            }
            let capability = genesis.iter().find(|entry| entry.name == scope)?.clone();
            Some(Addition {
                scope,
                operation: spec.id,
                authority_bearing: spec.authority_bearing,
                local_socket_only: spec.local_socket_only,
                capability,
            })
        })
        .collect()
}

/// Whether the node's authority log holds a position for the grant file with
/// `digest`.
fn grant_is_logged(app_root: &Path, node: &NodeIdentity, digest: &str) -> bool {
    ryeos_node_runtime::authority_log::AuthorityLog::open_read(
        app_root,
        &node.signing_key().public_key(),
    )
    .ok()
    .and_then(|log| log.grant_position(digest).ok().flatten())
    .is_some()
}

/// The top-up of the grant held by the key `holder` (bare hex), or none when
/// the grant lacks nothing and the log holds it. A grant the log does not hold
/// gets an empty top-up that records it. Refused, typed, when the key holds no first
/// holder's grant or that grant is ended, revoked or expired: a top-up never
/// brings one back.
pub fn plan(
    app_root: &Path,
    node: &NodeIdentity,
    holder: &str,
    now: u64,
) -> Result<Option<TopUpPlan>> {
    let directory = crate::offline_operation::authorized_keys_dir(app_root);
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        holder, &directory, node,
    )
    .map_err(|error| anyhow::anyhow!("top_up_grant_not_live: {error:#}"))?
    .ok_or_else(|| {
        anyhow::anyhow!(
            "first_holder_key_unavailable: the key {holder} holds no grant on this node"
        )
    })?;
    grant
        .ensure_unexpired(now)
        .map_err(|error| anyhow::anyhow!("top_up_grant_not_live: {error}"))?;
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .context("load the node signer registry")?;
    let node_principal = ryeos_node_runtime::identity::identity_of_key(
        &trust,
        &ryeos_engine::trust::compute_fingerprint(&node.signing_key().public_key()),
    )?;
    if !grant.issued.is_genesis_by(&node_principal) {
        bail!(
            "first_holder_key_unavailable: the key {holder} is not a first holder's key of this node"
        );
    }
    let additions = missing_capabilities(&grant);
    // A grant that lacks nothing is still offered once when the authority log
    // does not hold it: the same list, empty, records it as the holder's own
    // confirmed act, and the completion this init writes then names a grant
    // the log holds.
    if additions.is_empty() && grant_is_logged(app_root, node, &grant.source_file_hash) {
        return Ok(None);
    }
    let capabilities: Vec<GrantCapability> = additions
        .iter()
        .map(|addition| addition.capability.clone())
        .collect();
    let confirmation = confirmation_digest(&grant.source_file_hash, &capabilities)?;
    Ok(Some(TopUpPlan {
        holder: holder.to_owned(),
        replaces: grant.source_file_hash,
        additions,
        confirmation,
    }))
}

/// Add `plan`'s capabilities to the grant of `holder_key`, on the statement
/// that key signs, when `confirm` is the digest of exactly that list. The
/// caller holds the stopped node's state lock.
pub fn apply(
    app_root: &Path,
    held: &dyn HeldStateLock,
    node_key: &Ed25519SigningKey,
    node: &NodeIdentity,
    holder_key: &Ed25519SigningKey,
    plan: &TopUpPlan,
    confirm: &str,
) -> Result<SignedTopUp> {
    let holder = ryeos_engine::trust::compute_fingerprint(&holder_key.public_key());
    if holder != plan.holder {
        bail!(
            "first_holder_key_unavailable: the key given is {holder}, not the first holder's \
             key {}",
            plan.holder
        );
    }
    if confirm != plan.confirmation {
        bail!(
            "top_up_confirmation_mismatch: the digest given is not that of this list; the list \
             to confirm has digest {}",
            plan.confirmation
        );
    }
    let capabilities = plan
        .additions
        .iter()
        .map(|addition| addition.capability.clone())
        .collect();
    let signed = TopUpStatement::new(&holder, &plan.replaces, capabilities)?.sign(holder_key)?;
    // An act carries the window the log's head states, so only a node whose
    // log has no head yet needs the policy's: the top-up's entry then starts
    // the log. When the policy does not load, the refusal names why.
    let has_head = ryeos_node_runtime::authority_log::AuthorityLog::open_read(
        app_root,
        &node_key.public_key(),
    )
    .is_ok_and(|log| log.head().is_some());
    let policy = if has_head {
        None
    } else {
        Some(
            ryeos_node_runtime::node_policy::sections::authority_log::AuthorityLogPolicy::load_offline(
                app_root, node,
            )
            .map(|policy| policy.retention()),
        )
    };
    let (retention, policy_error) = match policy {
        Some(Ok(retention)) => (Some(retention), None),
        Some(Err(error)) => (None, Some(error)),
        None => (None, None),
    };
    Applier {
        authorized_keys_dir: None,
        app_root,
        held,
        node_key,
        retention: retention.as_ref(),
        now: lillux::time::unix_secs_now(),
    }
    .extend_first_holder_grant(
        node,
        &crate::offline_operation::authorized_keys_dir(app_root),
        &signed,
    )
    .map_err(|refusal| match policy_error {
        Some(cause) => {
            anyhow::anyhow!("{refusal}; the node's authority log policy did not load: {cause:#}")
        }
        None => anyhow::anyhow!("{refusal}"),
    })
    .context("add the first holder's capabilities")?;
    Ok(signed)
}

/// What an init reports of a first holder's top-up: the list, the digest that
/// confirms it, and whether it was applied by this run.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ScopeAdditions {
    /// The first holder's key (bare hex) whose grant the list is for.
    pub holder: String,
    pub confirmation: String,
    pub applied: bool,
    pub additions: Vec<ShownAddition>,
    /// Set when the run ended on this list because it needed a capability
    /// the list adds: what the confirmed run cures.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needed_by_run: Option<String>,
}

impl ScopeAdditions {
    /// The scope this unapplied list adds that `refusal` says a key lacks,
    /// when the refusal is exactly that kind. Any other refusal, or a scope
    /// the list does not add, is not one a confirmed run cures.
    pub fn adds_the_scope_refused(&self, refusal: &anyhow::Error) -> Option<&str> {
        let missing = refusal.downcast_ref::<crate::apply_authority::CapabilityMissing>()?;
        if self.applied {
            return None;
        }
        self.additions
            .iter()
            .find(|addition| addition.scope == missing.scope)
            .map(|addition| addition.scope.as_str())
    }
}

/// One capability of the list, as the person is shown it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ShownAddition {
    pub scope: String,
    pub operation: &'static str,
    pub authority_bearing: bool,
    pub local_socket_only: bool,
}

/// The top-up an init run owes the grant of `holder_key`: the list with its
/// digest, applied when `confirm` is that digest. None when the grant lacks
/// nothing, or, with no digest given, when the key holds no live first
/// holder's grant (a digest given for such a key is refused, typed).
pub fn run(
    app_root: &Path,
    held: &dyn HeldStateLock,
    node_key: &Ed25519SigningKey,
    holder_key: &Ed25519SigningKey,
    confirm: Option<&str>,
) -> Result<Option<ScopeAdditions>> {
    let node = NodeIdentity::from_signing_key(node_key.clone())?;
    let holder = ryeos_engine::trust::compute_fingerprint(&holder_key.public_key());
    let plan = match plan(app_root, &node, &holder, lillux::time::unix_secs_now()) {
        Ok(Some(plan)) => plan,
        Ok(None) => {
            if confirm.is_some() {
                bail!(
                    "top_up_nothing_to_add: the first holder's grant lacks no capability of the operation table"
                );
            }
            return Ok(None);
        }
        Err(error) if confirm.is_none() => {
            tracing::debug!(%error, "no first holder's top-up is offered to this key");
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let shown = |applied| ScopeAdditions {
        needed_by_run: None,
        holder: plan.holder.clone(),
        confirmation: plan.confirmation.clone(),
        applied,
        additions: plan
            .additions
            .iter()
            .map(|addition| ShownAddition {
                scope: addition.scope.clone(),
                operation: addition.operation,
                authority_bearing: addition.authority_bearing,
                local_socket_only: addition.local_socket_only,
            })
            .collect(),
    };
    let Some(confirm) = confirm else {
        return Ok(Some(shown(false)));
    };
    apply(app_root, held, node_key, &node, holder_key, &plan, confirm)?;
    Ok(Some(shown(true)))
}

#[cfg(test)]
#[path = "first_holder_top_up_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "first_holder_top_up_rotation_tests.rs"]
mod rotation_tests;

#[cfg(test)]
#[path = "first_holder_top_up_second_tests.rs"]
mod second_tests;

#[cfg(test)]
#[path = "first_holder_top_up_logged_tests.rs"]
mod logged_tests;
