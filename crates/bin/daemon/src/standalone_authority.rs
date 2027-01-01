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
use ryeos_node_runtime::condition::{RequestFacts, judge_all, key_custody, names_custody};
use ryeos_node_runtime::identity::NodeIdentity;
use ryeos_node_runtime::role::Role;
use ryeos_node_runtime::role_gate::RoleRefusal;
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

/// A stopped-node call is made on this node's own machine: the fact is the
/// call path's, never an input's.
const STOPPED_NODE_CALL_IS_LOCAL: bool = true;

/// The local operator `operator_fingerprint` (bare hex) as the gate judges
/// it, from its stored grant under `authorized_keys_dir`.
///
/// The call can only be made on this node's own machine, by a process that
/// holds the node's volume, so it carries the `local_socket` fact: the call
/// path sets it, and nothing in the request, its arguments or the environment
/// can set or clear it. It carries the key's algorithm and, when the grant or a role it names has a custody
/// condition, where the operator's key is held, worked out by the same rule
/// as at the live gate (the node finds the operator's key file on its volume
/// under `app_root`; no private key is read). A grant condition this call
/// does not meet refuses it; a role condition it does not meet leaves that
/// role's entries unmet, as at the live gate.
pub(crate) fn operator_caller(
    app_root: &Path,
    authorized_keys_dir: &Path,
    engine: &Engine,
    node: &NodeIdentity,
    operator_fingerprint: &str,
) -> Result<StoppedNodeCaller> {
    let Some(stored) = ryeos_node_runtime::identity::load_grant_through_end(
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
    ryeos_node_runtime::identity::refuse_moved_genesis_holder(
        operator_fingerprint,
        &stored.content,
        &stored.issued,
        identity.as_ref(),
    )
    .map_err(|error| anyhow::anyhow!("{}: {error}", error.code()))?;
    let refused = |refusal: RoleRefusal| anyhow::anyhow!("{}: {refusal}", refusal.code());
    let effective =
        ryeos_node_runtime::role_gate::content_at(&stored, lillux::time::unix_secs_now(), |name| {
            Role::read_live(engine, name, node.fingerprint())
        })
        .map_err(|error| match error {
            ryeos_node_runtime::role_gate::StandingRefusal::Role(refusal) => refused(refusal),
            ryeos_node_runtime::role_gate::StandingRefusal::Ended(error) => {
                anyhow::anyhow!("{}: {error}", error.code())
            }
        })?;
    let roles = effective
        .roles
        .iter()
        .map(|name| Role::read_live(engine, name, node.fingerprint()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(refused)?;
    let needs_custody =
        names_custody(&effective.conditions) || roles.iter().any(Role::names_custody);
    let facts = RequestFacts {
        custody: needs_custody
            .then(|| {
                key_custody(
                    app_root,
                    node.fingerprint(),
                    &engine.trust_store,
                    operator_fingerprint,
                    stored.issued.custody,
                )
            })
            .flatten(),
        algorithm: Some(lillux::crypto::KeyAlgorithm::Ed25519.tag().to_owned()),
        local_socket: STOPPED_NODE_CALL_IS_LOCAL,
        ..RequestFacts::default()
    };
    judge_all(&effective.conditions, &facts)
        .map_err(|unmet| anyhow::anyhow!("{}: {unmet}", unmet.code()))?;
    let grant =
        ryeos_node_runtime::role_gate::caller_grant_from(&effective, identity, &facts, |name| {
            roles
                .iter()
                .find(|role| role.name == name)
                .cloned()
                .ok_or_else(|| {
                    RoleRefusal::Source(ryeos_engine::role_source::RoleSourceRefusal::Unknown {
                        name: name.to_owned(),
                    })
                })
        })
        .map_err(refused)?;
    Ok(StoppedNodeCaller {
        scopes: grant.unnarrowed_names(),
        grant: Some(grant),
    })
}
