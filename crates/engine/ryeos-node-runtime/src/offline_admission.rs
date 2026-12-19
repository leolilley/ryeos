//! An offline operation's signer, judged by the one check from its stored
//! grant.
//!
//! Offline operations are judged before the node's bundles are read, and they
//! repair what an engine is built from, so no role is read here: a grant
//! holds an offline operation only as a direct capability that names its
//! exact scope. A grant that has it only through a role does not hold it
//! offline. The grant's conditions are judged against the facts the node can
//! verify without its daemon (where the signer's key is held, its algorithm),
//! and a grant that was passed on is judged against its issuers' direct
//! capabilities, read now.

use std::path::Path;

use ryeos_engine::trust::{OwnerRefusal, TrustStore};
use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
use ryeos_runtime::grant_check::{CallerGrant, Target};
use ryeos_state::principal_id::PrincipalId;

use crate::condition::{ConditionUnmet, RequestFacts, judge_all, key_custody, names_custody};
use crate::grant_body::IssueKind;
use crate::identity::{NodeIdentity, VerifiedAuthorizedKeyGrant, refuse_moved_genesis_holder};
use crate::issuer_chain::{IssuerRefusal, judge_grant, mark_broken};
use crate::issuer_chain_source::{DirectoryIssuerGrants, held_grant};
use crate::role::Role;

/// Why an offline signer is not admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfflineRefusal {
    /// A condition of the signer's grant is not met.
    Condition(ConditionUnmet),
    /// The one check refuses: `code` is its stable code (`capability_missing`
    /// for a grant with no direct entry for the operation).
    Refused { code: &'static str, detail: String },
    /// The node could not read what it needs to judge; a later attempt may.
    Unavailable(String),
}

/// Judge the signer holding `grant` for the offline operation whose exact
/// scope is `scope`. `authorized_keys_dir` is where the node's grants live;
/// `now` is unix seconds; `local_socket` is whether the request arrived on
/// this node's own machine.
pub fn judge_offline_signer(
    app_root: &Path,
    authorized_keys_dir: &Path,
    node: &NodeIdentity,
    now: u64,
    grant: &VerifiedAuthorizedKeyGrant,
    scope: &str,
    local_socket: bool,
) -> Result<(), OfflineRefusal> {
    // Offline operations repair the registry too, so one that does not read
    // stops nothing here: it gives no stated facts and resolves no identity,
    // and the signer is judged by its grant's direct entries and conditions
    // alone. What the registry could have given is missing, never assumed.
    let trust = TrustStore::load_node_registry(app_root).unwrap_or_else(|error| {
        tracing::warn!(
            error = %error,
            "the trust registry does not load; the offline signer is judged by its grant alone"
        );
        TrustStore::empty()
    });
    let fingerprint = &grant.fingerprint;
    let identity = trust
        .owner_for(fingerprint)
        .ok()
        .map(|owner| owner.principal);
    // A genesis grant stands for the identity it names, offline as live.
    refuse_moved_genesis_holder(
        fingerprint,
        &grant.content,
        &grant.issued,
        identity.as_ref(),
    )
    .map_err(|refusal| OfflineRefusal::Refused {
        code: refusal.code(),
        detail: refusal.to_string(),
    })?;
    let facts = RequestFacts {
        custody: names_custody(&grant.content.conditions)
            .then(|| {
                key_custody(
                    app_root,
                    node.fingerprint(),
                    &trust,
                    fingerprint,
                    grant.issued.custody,
                )
            })
            .flatten(),
        algorithm: Some(lillux::crypto::KeyAlgorithm::Ed25519.tag().to_owned()),
        // Whether the request arrived on this node's own machine, as the
        // inbox's writer recorded it: the one source of the fact offline.
        local_socket,
        ..RequestFacts::default()
    };
    judge_all(&grant.content.conditions, &facts).map_err(OfflineRefusal::Condition)?;

    // Only a direct entry naming a scope exactly holds an offline operation:
    // neither a role nor a wildcard reaches one.
    let mut direct = grant.clone();
    direct.content.roles.clear();
    direct
        .content
        .capabilities
        .retain(|capability| !capability.name.contains('*'));
    let mut caller =
        crate::role_gate::caller_grant_from(&direct.content, identity, &facts, |name| {
            Err(no_role_offline(name))
        })
        .map_err(|refusal| OfflineRefusal::Unavailable(refusal.to_string()))?;
    if grant.issued.kind == IssueKind::PassedOn {
        caller = judge_issuers(authorized_keys_dir, node, now, &trust, &direct, caller)?;
    }
    Authorizer::new()
        .check(
            &caller,
            &AuthorizationPolicy::require(scope),
            &Target::undeclared(),
        )
        .map(|_| ())
        .map_err(|refusal| match refusal {
            ryeos_runtime::grant_check::Refusal::Machine(machine) => {
                OfflineRefusal::Unavailable(machine.cause)
            }
            grant_refusal => OfflineRefusal::Refused {
                code: grant_refusal.code(),
                detail: grant_refusal.to_string(),
            },
        })
}

/// Mark each entry of the presented grant whose issuer no longer holds it,
/// reading every issuer's direct capabilities only.
fn judge_issuers(
    authorized_keys_dir: &Path,
    node: &NodeIdentity,
    now: u64,
    trust: &TrustStore,
    grant: &VerifiedAuthorizedKeyGrant,
    mut caller: CallerGrant,
) -> Result<CallerGrant, OfflineRefusal> {
    // A role an issuer names holds nothing offline.
    let roles_hold_nothing = |name: &str| Ok(Role::holding_nothing(name));
    let presented = held_grant(grant, roles_hold_nothing).map_err(OfflineRefusal::Unavailable)?;
    let mut source = DirectoryIssuerGrants::new(
        authorized_keys_dir,
        node,
        now,
        |key| issuer_identity(trust, key),
        roles_hold_nothing,
    )
    .map_err(OfflineRefusal::Unavailable)?;
    match judge_grant(&presented, &mut source) {
        Ok((_, dead)) => mark_broken(&mut caller.entries, &dead),
        Err(IssuerRefusal::Store(cause)) => return Err(OfflineRefusal::Unavailable(cause)),
        Err(refusal) => {
            let dead: Vec<_> = presented
                .holdings
                .iter()
                .cloned()
                .map(|holding| (holding, refusal.clone()))
                .collect();
            mark_broken(&mut caller.entries, &dead);
        }
    }
    Ok(caller)
}

/// The identity an issuer's key acts for. A key that no longer acts holds
/// nothing; a node that cannot resolve owners cannot tell.
fn issuer_identity(trust: &TrustStore, key: &str) -> Result<Option<PrincipalId>, String> {
    match trust.owner_for(key) {
        Ok(owner) => Ok(Some(owner.principal)),
        Err(refusal @ (OwnerRefusal::Unavailable | OwnerRefusal::ChainCorrupt { .. })) => {
            Err(format!("{}: {refusal}", refusal.code()))
        }
        Err(_) => Ok(None),
    }
}

fn no_role_offline(name: &str) -> crate::role_gate::RoleRefusal {
    crate::role_gate::RoleRefusal::Source(ryeos_engine::role_source::RoleSourceRefusal::Unknown {
        name: name.to_owned(),
    })
}

/// The conditions a grant passing each of `names` on at scope any through
/// the key `issuer_key` carries, once the issuer's identity is proved to
/// hold each of them now with leave to pass it on. The issuer's holdings are
/// read as everything offline is: its grants' direct capabilities, a role
/// holding nothing. Otherwise `issuer_not_holding`, naming the first
/// capability it lacks.
pub fn offline_pass_on_conditions(
    app_root: &Path,
    authorized_keys_dir: &Path,
    node: &NodeIdentity,
    now: u64,
    issuer_key: &str,
    names: &[String],
) -> Result<Vec<crate::condition::Condition>, OfflineRefusal> {
    use crate::issuer_chain::{Holding, conditions_passed_on, issuer_holds, live_holdings};
    use ryeos_runtime::grant_check::Scope;

    let trust = TrustStore::load_node_registry(app_root)
        .map_err(|error| OfflineRefusal::Unavailable(format!("load the signer registry: {error}")))?;
    let issuer = crate::identity::identity_of_key(&trust, issuer_key)
        .map_err(|error| OfflineRefusal::Unavailable(format!("{error:#}")))?;
    let roles_hold_nothing = |name: &str| Ok(Role::holding_nothing(name));
    let mut source = DirectoryIssuerGrants::new(
        authorized_keys_dir,
        node,
        now,
        |key| issuer_identity(&trust, key),
        roles_hold_nothing,
    )
    .map_err(OfflineRefusal::Unavailable)?;
    let held = match live_holdings(&issuer, &mut source) {
        Ok((live, _)) => live,
        Err(IssuerRefusal::Store(cause)) => return Err(OfflineRefusal::Unavailable(cause)),
        Err(_) => Vec::new(),
    };
    let mut carried = Vec::new();
    for name in names {
        for condition in conditions_passed_on(&held, name) {
            if !carried.contains(&condition) {
                carried.push(condition);
            }
        }
    }
    for name in names {
        let passed = Holding {
            capability: name.clone(),
            scope: Scope::Any,
            resources: None,
            conditions: carried.clone(),
            pass_on: true,
            max_hops: None,
        };
        if !issuer_holds(&issuer, &held, &passed) {
            return Err(OfflineRefusal::Refused {
                code: "issuer_not_holding",
                detail: format!(
                    "{name} cannot be passed on: {issuer} does not hold it now at scope any, \
                     or may not pass it on"
                ),
            });
        }
    }
    Ok(carried)
}
