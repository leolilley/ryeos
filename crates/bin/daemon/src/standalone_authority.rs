//! The authority a stopped-node service is judged with.
//!
//! `ryeosd run-service` is made by the node's configured local operator on
//! the node's own machine. The service gate judges it by the same check as a
//! live call: the operator's stored grant (the node-signed grant written for
//! the operator's key), with each role it names read live and its conditions
//! judged against the facts this call carries. An operator with no stored
//! grant holds no capability, so the gate refuses the service.

use std::path::Path;

use anyhow::{Context, Result};
use ryeos_engine::engine::Engine;
use ryeos_node_runtime::condition::{RequestFacts, judge_all};
use ryeos_node_runtime::identity::NodeIdentity;
use ryeos_runtime::grant_check::CallerGrant;

/// The caller a stopped-node service runs as: the operator's grant as the
/// check reads it, and the names it hands on.
pub(crate) struct StoppedNodeCaller {
    pub grant: Option<CallerGrant>,
    pub scopes: Vec<String>,
}

impl StoppedNodeCaller {
    /// A caller that holds nothing: every service with a required
    /// capability refuses it.
    fn holding_nothing() -> Self {
        Self {
            grant: None,
            scopes: Vec::new(),
        }
    }
}

/// The local operator `operator_fingerprint` (bare hex) as the gate judges
/// it, from its stored grant under `authorized_keys_dir`.
///
/// No signed request arrives, so the call carries no arrival fact: only the
/// key's algorithm. A grant condition this call does not meet refuses it; a
/// role condition it does not meet leaves that role's entries unmet, as at
/// the live gate.
pub(crate) fn operator_caller(
    authorized_keys_dir: &Path,
    engine: &Engine,
    node: &NodeIdentity,
    operator_fingerprint: &str,
) -> Result<StoppedNodeCaller> {
    let Some(stored) = ryeos_node_runtime::identity::load_verified_authorized_key(
        operator_fingerprint,
        authorized_keys_dir,
        node,
    )
    .context("read the local operator's stored grant")?
    else {
        return Ok(StoppedNodeCaller::holding_nothing());
    };
    let identity = match engine.trust_store.owner_for(operator_fingerprint) {
        Ok(owner) => Some(owner.principal),
        Err(ryeos_engine::trust::OwnerRefusal::Unavailable) => None,
        Err(refusal) => anyhow::bail!(
            "{}: the local operator's key acts for no identity on this node: {refusal}",
            refusal.code()
        ),
    };
    let facts = RequestFacts {
        algorithm: Some(lillux::crypto::KeyAlgorithm::Ed25519.tag().to_owned()),
        ..RequestFacts::default()
    };
    judge_all(&stored.content.conditions, &facts)
        .map_err(|unmet| anyhow::anyhow!("{}: {unmet}", unmet.code()))?;
    let grant = ryeos_node_runtime::role_gate::caller_grant_with_roles(
        &stored.content,
        engine,
        node.fingerprint(),
        identity,
        &facts,
    )
    .map_err(|refusal| anyhow::anyhow!("{}: {refusal}", refusal.code()))?;
    Ok(StoppedNodeCaller {
        scopes: grant.unnarrowed_names(),
        grant: Some(grant),
    })
}
