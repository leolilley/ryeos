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
use crate::identity::{
    AuthorizedKeyError, NodeIdentity, VerifiedAuthorizedKeyGrant, refuse_moved_genesis_holder,
};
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
    // A recorded end ends what an offline operation can use: its leaver roles
    // are roles, and roles are not read offline.
    if let Some(ends_at) = grant.ends_at.filter(|ends| now >= *ends) {
        let ended = AuthorizedKeyError::Ended {
            fingerprint: grant.fingerprint.clone(),
            ended_at: lillux::time::iso8601_from_unix_secs(ends_at),
        };
        return Err(OfflineRefusal::Refused {
            code: ended.code(),
            detail: ended.to_string(),
        });
    }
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
    if grant.issued.kind.stands_on_issuer() {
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

/// What a stopped node holds for the signer of `grant`, by the live rule: its
/// direct capabilities and every role it names, read as the live engine reads
/// them, with the conditions judged against the facts the node can verify
/// without its daemon. A role that cannot be read holds nothing. An entry whose
/// condition is unmet stays, so the check can name the condition.
pub fn signer_caller_grant(
    app_root: &Path,
    authorized_keys_dir: &Path,
    node: &NodeIdentity,
    now: u64,
    grant: &VerifiedAuthorizedKeyGrant,
    local_socket: bool,
) -> Result<CallerGrant, OfflineRefusal> {
    let trust = TrustStore::load_node_registry(app_root).map_err(|error| {
        OfflineRefusal::Unavailable(format!("load the signer registry: {error}"))
    })?;
    let fingerprint = &grant.fingerprint;
    let identity = trust
        .owner_for(fingerprint)
        .ok()
        .map(|owner| owner.principal);
    let facts = RequestFacts {
        custody: names_custody_in(grant)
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
        local_socket,
        ..RequestFacts::default()
    };
    let roles = OfflineRoles::load(app_root, node, trust.clone());
    let mut caller =
        crate::role_gate::caller_grant_from(&grant.content, identity, &facts, |name| {
            roles.read(name).map_err(|cause| {
                crate::role_gate::RoleRefusal::Source(
                    ryeos_engine::role_source::RoleSourceRefusal::Unknown {
                        name: format!("{name}: {cause}"),
                    },
                )
            })
        })
        .map_err(|refusal| OfflineRefusal::Unavailable(refusal.to_string()))?;
    if grant.issued.kind.stands_on_issuer() {
        caller = judge_issuers(authorized_keys_dir, node, now, &trust, grant, caller)?;
    }
    Ok(caller)
}

/// Whether the grant's own conditions, or any entry's, name the key's custody.
fn names_custody_in(grant: &VerifiedAuthorizedKeyGrant) -> bool {
    names_custody(&grant.content.conditions)
        || grant
            .content
            .capabilities
            .iter()
            .any(|capability| names_custody(&capability.conditions))
        || !grant.content.roles.is_empty()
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

/// The roles of the stopped node read the one way the live engine reads
/// them ([`ryeos_engine::role_source::read_role_in`]): over the node-config
/// root and the registered bundles, built once for one request. A role that
/// cannot be read holds nothing, and the first refusal is kept so the answer
/// can name it.
pub(crate) struct OfflineRoles {
    kinds: Option<ryeos_engine::kind_registry::KindRegistry>,
    roots: Option<ryeos_engine::item_resolution::ResolutionRoots>,
    trust: TrustStore,
    node_fingerprint: String,
    /// What the node's log, opened with its chain verified, records of the
    /// node-space role files; `None` when the log does not open, so every
    /// node-space role is refused.
    logged: Option<crate::authority_log::node_roles::OpenedLogRoles>,
    unreadable: Option<String>,
    /// Whether the node has no bundle registrations at all, so no service
    /// item is installed.
    no_bundles: bool,
    refusal: std::cell::RefCell<Option<String>>,
}

type RoleSources = (
    ryeos_engine::kind_registry::KindRegistry,
    ryeos_engine::item_resolution::ResolutionRoots,
);

impl OfflineRoles {
    pub(crate) fn load(app_root: &Path, node: &NodeIdentity, trust: TrustStore) -> Self {
        let no_bundles = crate::bundle_bootstrap::BundleBootstrapLoader {
            app_root,
            trust_store: &trust,
        }
        .load_registrations()
        .err()
        .is_some_and(|error| {
            crate::bundle_bootstrap::BundleRegistrationRefusal::find(&error).is_some_and(
                |refusal| refusal.code == crate::bundle_bootstrap::BUNDLE_REGISTRATIONS_MISSING,
            )
        });
        let (kinds, roots, unreadable) = match Self::build(app_root, &trust) {
            Ok((kinds, roots)) => (Some(kinds), Some(roots), None),
            Err(cause) => (None, None, Some(cause)),
        };
        // The caller holds the node's state lock; the log is read with its
        // whole chain verified, not from a bare head file.
        let logged = Some(crate::authority_log::node_roles::OpenedLogRoles::open(
            app_root,
            node.verifying_key(),
        ));
        Self {
            kinds,
            roots,
            trust,
            node_fingerprint: node.fingerprint().to_owned(),
            logged,
            unreadable,
            no_bundles,
            refusal: std::cell::RefCell::new(None),
        }
    }

    fn build(app_root: &Path, trust: &TrustStore) -> Result<RoleSources, String> {
        use ryeos_engine::contracts::{LogicalProject, LogicalProjectAbsence};
        let records = crate::bundle_bootstrap::BundleBootstrapLoader {
            app_root,
            trust_store: trust,
        }
        .load_registrations()
        .map_err(|error| format!("read the bundle registrations: {error:#}"))?;
        let generation = crate::engine_init::VerifiedBundleGeneration::capture(records, trust)
            .map_err(|error| format!("the registered bundles: {error:#}"))?;
        let schema_roots: Vec<_> = generation
            .records()
            .iter()
            .filter(|record| record.lane.is_none())
            .map(|record| {
                record
                    .path
                    .join(ryeos_engine::AI_DIR)
                    .join(ryeos_engine::KIND_SCHEMAS_DIR)
            })
            .filter(|dir| dir.is_dir())
            .collect();
        let kinds = ryeos_engine::kind_registry::KindRegistry::load_base(&schema_roots, trust)
            .map_err(|error| format!("load the bundles' kind schemas: {error}"))?;
        let roots = ryeos_engine::item_resolution::ResolutionRoots::from_registered(
            None,
            &generation.registered_roots(),
            LogicalProject::Absent(LogicalProjectAbsence::Projectless),
        );
        let roots = ryeos_engine::engine::launch_config_roots_for(Some(app_root), &roots)
            .map_err(|error| error.to_string())?;
        Ok((kinds, roots))
    }

    /// The role `name` as the installed bundles provide it, or the typed
    /// code and cause of why it cannot be read.
    pub(crate) fn try_read(&self, name: &str) -> Result<Role, (String, String)> {
        let (Some(kinds), Some(roots)) = (&self.kinds, &self.roots) else {
            return Err((
                "roles_unreadable".to_owned(),
                self.unreadable.clone().unwrap_or_default(),
            ));
        };
        match ryeos_engine::role_source::read_role_in(
            kinds,
            roots,
            &self.trust,
            name,
            &self.node_fingerprint,
            self.logged
                .as_ref()
                .map(|logged| logged as &dyn ryeos_engine::role_source::NodeRoleRecord),
        ) {
            Ok(source) => Role::parse(name, &source.body)
                .map_err(|error| ("role_unreadable".to_owned(), error.to_string())),
            Err(refusal) => Err((refusal.code().to_owned(), refusal.to_string())),
        }
    }

    /// The `required_caps` the signed service item `service_ref` declares,
    /// read from the installed bundles only (never the node's own space or
    /// a project), its signer judged against the node's registry. A service
    /// no installed bundle provides, on a node with bundles or with none,
    /// declares nothing; bundles that do not read are an error.
    pub(crate) fn service_required_caps(&self, service_ref: &str) -> Result<Vec<String>, String> {
        let (Some(kinds), Some(roots)) = (&self.kinds, &self.roots) else {
            if self.no_bundles {
                return Ok(Vec::new());
            }
            return Err(self.unreadable.clone().unwrap_or_default());
        };
        crate::service_item::bundle_required_caps(kinds, roots, &self.trust, service_ref)
    }

    fn read(&self, name: &str) -> Result<Role, String> {
        Ok(self.try_read(name).unwrap_or_else(|(code, cause)| {
            self.refusal
                .borrow_mut()
                .get_or_insert_with(|| format!("{code}: {cause}"));
            Role::holding_nothing(name)
        }))
    }
}

/// The roles `grant` names that the installed bundles cannot provide now,
/// each with why. A role that cannot be read holds nothing, so a grant whose
/// roles are listed here holds less than it was issued.
pub fn unreadable_grant_roles(
    app_root: &Path,
    node: &NodeIdentity,
    grant: &VerifiedAuthorizedKeyGrant,
) -> Result<Vec<(String, String)>, OfflineRefusal> {
    let trust = TrustStore::load_node_registry(app_root).map_err(|error| {
        OfflineRefusal::Unavailable(format!("load the signer registry: {error}"))
    })?;
    let roles = OfflineRoles::load(app_root, node, trust);
    let mut unreadable = Vec::new();
    for name in &grant.content.roles {
        match roles.try_read(name) {
            Ok(_) => {}
            // A failure of the machine at this moment says nothing about the
            // role: the caller retries and does not repair.
            Err((code, cause)) if code == "role_unavailable" => {
                return Err(OfflineRefusal::Unavailable(format!(
                    "installed_roles_unavailable: role `{name}`: {cause}; run the command again"
                )));
            }
            Err((code, cause)) => unreadable.push((name.clone(), format!("{code}: {cause}"))),
        }
    }
    Ok(unreadable)
}

/// The conditions a grant passing each of `names` on at scope any through
/// the key `issuer_key` carries, once the issuer's identity is proved to
/// hold each of them now with leave to pass it on: the live rule, over the
/// issuer's grants and roles read as the live engine reads them. A role that
/// cannot be read holds nothing, and the refusal says why
/// (`issuer_not_holding`, naming the role refusal).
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

    let trust = TrustStore::load_node_registry(app_root).map_err(|error| {
        OfflineRefusal::Unavailable(format!("load the signer registry: {error}"))
    })?;
    let issuer = crate::identity::identity_of_key(&trust, issuer_key)
        .map_err(|error| OfflineRefusal::Unavailable(format!("{error:#}")))?;
    let roles = OfflineRoles::load(app_root, node, trust.clone());
    let mut source = DirectoryIssuerGrants::new(
        authorized_keys_dir,
        node,
        now,
        |key| issuer_identity(&trust, key),
        |name| roles.read(name),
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
            hops: 0,
        };
        if !issuer_holds(&issuer, &held, &passed) {
            let mut detail = format!(
                "{name} cannot be passed on: {issuer} does not hold it now at scope any, \
                 or may not pass it on"
            );
            if let Some(refusal) = roles.refusal.borrow().as_ref() {
                detail.push_str(&format!(
                    "; a role could not be read (role_refusal {refusal}): repair the bundles \
                     with `node.bundle.replace`, or run authorize-client on the live node"
                ));
            }
            return Err(OfflineRefusal::Refused {
                code: "issuer_not_holding",
                detail,
            });
        }
    }
    Ok(carried)
}
