//! Every launch, whatever path reaches it (a request, a resume, a
//! continuation, a recovery, a schedule fire, a callback child), is judged
//! by the one check against the acting key's grant as it stands now.
//!
//! The grant is read live: a missing, expired or revoked grant refuses, a
//! genesis grant whose key now acts for another identity refuses, each role
//! the grant names is read from its signed item, and a grant passed on holds
//! only what its issuers still hold. Conditions are judged against the facts
//! of the request that reaches the launch; a launch no live request reaches
//! has only the facts the node establishes itself (where the key is held,
//! its algorithm), so an entry that needs a fact only a request carries is
//! unmet there.

use ryeos_engine::trust::{OwnerRefusal, ResolvedOwner};
use ryeos_node_runtime::condition::{RequestFacts, judge_all, key_custody, names_custody};
use ryeos_node_runtime::grant_body::IssueKind;
use ryeos_node_runtime::identity::{
    AuthorizedKeyError, VerifiedAuthorizedKeyGrant, load_verified_authorized_key,
    refuse_moved_genesis_holder,
};
use ryeos_node_runtime::role::Role;
use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
use ryeos_runtime::grant_check::{CallerGrant, Owner, Refusal, Target};
use ryeos_state::principal_id::PrincipalId;

use crate::state::AppState;

/// What one launch is judged on.
#[derive(Debug, Clone)]
pub struct LaunchInputs {
    /// The principal the launch acts for: a key's fingerprint (`fp:<hex>` or
    /// bare), or a route invoker's principal.
    pub acting_principal: String,
    /// The capabilities judged: the launch's delegated ones and the launched
    /// item's own execute capability.
    pub capabilities: Vec<String>,
    /// The owner of what the launch runs as, judged for scope own or any.
    pub owner: Owner,
    /// The facts of the live request that reaches the launch; `None` on a
    /// path no request reaches.
    pub request_facts: Option<RequestFacts>,
}

impl LaunchInputs {
    /// The inputs for a launch acting for `acting_principal`: the delegated
    /// part of `capabilities` and, when an item is launched, that item's own
    /// execute capability. The owner is the stamp of the first of `threads`
    /// that is recorded (the launched thread, then its parent), else the
    /// identity the acting key acts for (the owner a new root is stamped
    /// with). The request facts are the live
    /// request's when `handler_context` came from a signed request.
    pub fn for_launch(
        state: &AppState,
        acting_principal: &str,
        handler_context: Option<&crate::handler_context::HandlerContext>,
        launched: Option<&ryeos_engine::canonical_ref::CanonicalRef>,
        capabilities: &[String],
        threads: &[&str],
    ) -> Self {
        let mut judged = crate::membership_judgement::delegated_capabilities(capabilities);
        if let Some(launched) = launched {
            judged.push(ryeos_runtime::authorizer::canonical_cap(
                &launched.kind,
                &launched.bare_id,
                "execute",
            ));
        }
        Self {
            acting_principal: acting_principal.to_owned(),
            capabilities: judged,
            owner: launch_owner(state, acting_principal, threads),
            request_facts: handler_context
                .filter(|context| context.verified && context.signed_request_digest.is_some())
                .map(|context| context.facts.clone()),
        }
    }
}

/// The owner a launch runs as: the stamp of a recorded thread's chain, or,
/// for a thread not yet recorded, the identity the acting key acts for. An
/// unstamped chain declares no owner (only scope any reaches it); an owner
/// the node cannot work out is the node's failure, never the caller's.
fn launch_owner(state: &AppState, acting_principal: &str, threads: &[&str]) -> Owner {
    let unresolved = |cause: String| Owner::Unresolved { cause };
    for &thread_id in threads {
        match state.state_store.get_thread(thread_id) {
            Ok(Some(thread)) => {
                return match state
                    .state_store
                    .thread_owner(&thread.chain_root_id, thread_id)
                {
                    Ok(Some(owner)) => Owner::Known(owner),
                    Ok(None) => Owner::NoneDeclared,
                    Err(error) => {
                        unresolved(format!("read the owner of thread {thread_id}: {error:#}"))
                    }
                };
            }
            Ok(None) => {}
            Err(error) => return unresolved(format!("read thread {thread_id}: {error:#}")),
        }
    }
    let key = acting_principal
        .strip_prefix("fp:")
        .unwrap_or(acting_principal);
    match state.engine.trust_store.owner_for(key) {
        Ok(owner) => Owner::Known(owner.principal),
        Err(refusal @ (OwnerRefusal::Unavailable | OwnerRefusal::ChainCorrupt { .. })) => {
            unresolved(format!("{}: {refusal}", refusal.code()))
        }
        Err(_) => Owner::NoneDeclared,
    }
}

/// Why a launch is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LaunchRefusal {
    /// The acting key's grant does not admit the launch: `code` is stable.
    #[error("{code}: {message}")]
    Refused { code: &'static str, message: String },
    /// The node could not read what it needs to judge; a later attempt may.
    #[error("launch authority unavailable: {0}")]
    Unavailable(String),
}

impl LaunchRefusal {
    fn refused(code: &'static str, message: impl Into<String>) -> Self {
        Self::Refused {
            code,
            message: message.into(),
        }
    }

    /// The stable code of a refusal, `launch_authority_unavailable` when the
    /// node could not judge.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Refused { code, .. } => code,
            Self::Unavailable(_) => "launch_authority_unavailable",
        }
    }
}

/// Whether `principal` is a route invoker's own principal (one of the closed
/// forms the route invokers produce, with a non-empty route id). Such a
/// principal names no key and holds no grant: its authority is the route's
/// own signed `authority.capabilities`, judged at the route.
fn is_route_invoker_principal(principal: &str) -> bool {
    crate::membership_judgement::ROUTE_INVOKER_PRINCIPAL_FORMS
        .iter()
        .any(|(prefix, _)| {
            principal
                .strip_prefix(prefix)
                .is_some_and(|id| !id.is_empty())
        })
}

/// Judge one launch. `Ok(())` admits it.
pub fn admit_launch(state: &AppState, inputs: &LaunchInputs) -> Result<(), LaunchRefusal> {
    let principal = inputs.acting_principal.as_str();
    let fingerprint = principal.strip_prefix("fp:").unwrap_or(principal);
    if lillux::crypto::Fingerprint::parse(fingerprint).is_err() {
        if is_route_invoker_principal(principal) {
            return Ok(());
        }
        return Err(LaunchRefusal::refused(
            "launch_principal_unrecognised",
            format!("the launch acts for `{principal}`, which names no key"),
        ));
    }
    let grant = match load_verified_authorized_key(
        fingerprint,
        &state.config.authorized_keys_dir,
        &state.identity,
    ) {
        Ok(Some(grant)) => grant,
        Ok(None) => {
            return Err(LaunchRefusal::refused(
                "launch_grant_missing",
                format!("key {fingerprint} holds no grant on this node"),
            ));
        }
        Err(error) => {
            return Err(match error.downcast_ref::<AuthorizedKeyError>() {
                Some(refusal) => LaunchRefusal::refused(refusal.code(), refusal.to_string()),
                None => LaunchRefusal::Unavailable(format!("{error:#}")),
            });
        }
    };
    let caller = live_caller_grant(state, fingerprint, &grant, inputs.request_facts.as_ref())?;
    let target = Target {
        owner: inputs.owner.clone(),
        resource: None,
    };
    let authorizer = Authorizer::new();
    for capability in &inputs.capabilities {
        authorizer
            .check(&caller, &AuthorizationPolicy::require(capability), &target)
            .map_err(|refusal| match refusal {
                Refusal::Machine(machine) => LaunchRefusal::Unavailable(machine.cause),
                refusal => LaunchRefusal::refused(
                    refusal.code(),
                    format!("the launch needs `{capability}`: {refusal}"),
                ),
            })?;
    }
    Ok(())
}

/// The acting key's grant as the one check reads it, judged live.
fn live_caller_grant(
    state: &AppState,
    fingerprint: &str,
    grant: &VerifiedAuthorizedKeyGrant,
    request_facts: Option<&RequestFacts>,
) -> Result<CallerGrant, LaunchRefusal> {
    let identity = match state.engine.trust_store.owner_for(fingerprint) {
        Ok(owner) => Some(owner.principal),
        Err(OwnerRefusal::Unavailable) => None,
        Err(refusal) => {
            return Err(LaunchRefusal::refused(
                refusal.code(),
                format!("key {fingerprint} acts for no identity on this node: {refusal}"),
            ));
        }
    };
    let content = &grant.content;
    refuse_moved_genesis_holder(fingerprint, content, &grant.issued, identity.as_ref())
        .map_err(|refusal| LaunchRefusal::refused(refusal.code(), refusal.to_string()))?;
    let node_fingerprint = state.identity.fingerprint().to_owned();
    let roles = content
        .roles
        .iter()
        .map(|name| Role::read_live(&state.engine, name, &node_fingerprint))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|refusal| LaunchRefusal::refused(refusal.code(), refusal.to_string()))?;
    let facts = match request_facts {
        Some(facts) => facts.clone(),
        None => node_facts(
            state,
            fingerprint,
            grant,
            names_custody(&content.conditions) || roles.iter().any(Role::names_custody),
        ),
    };
    judge_all(&content.conditions, &facts)
        .map_err(|unmet| LaunchRefusal::refused(unmet.code(), unmet.to_string()))?;
    let caller =
        ryeos_node_runtime::role_gate::caller_grant_from(content, identity, &facts, |name| {
            roles
                .iter()
                .find(|role| role.name == name)
                .cloned()
                .ok_or_else(|| {
                    ryeos_node_runtime::role_gate::RoleRefusal::Source(
                        ryeos_engine::role_source::RoleSourceRefusal::Unknown {
                            name: name.to_owned(),
                        },
                    )
                })
        })
        .map_err(|refusal| LaunchRefusal::refused(refusal.code(), refusal.to_string()))?;
    judge_issuer_chain(state, grant, caller).map_err(LaunchRefusal::Unavailable)
}

/// The facts the node establishes itself for a launch no request reaches:
/// where the key is held and its algorithm. Arrival, origin site,
/// forwarding and delegation are facts of a request and are absent.
fn node_facts(
    state: &AppState,
    fingerprint: &str,
    grant: &VerifiedAuthorizedKeyGrant,
    needs_custody: bool,
) -> RequestFacts {
    RequestFacts {
        custody: needs_custody
            .then(|| {
                key_custody(
                    &state.config.app_root,
                    state.identity.fingerprint(),
                    &state.engine.trust_store,
                    fingerprint,
                    grant.issued.custody,
                )
            })
            .flatten(),
        algorithm: Some(lillux::crypto::KeyAlgorithm::Ed25519.tag().to_owned()),
        ..RequestFacts::default()
    }
}

/// A grant passed on holds only what its issuer still holds: judge the
/// presented grant's entries against the issuer chain now, and mark each
/// entry whose link broke so the check refuses it naming the link. A grant
/// that stands on its own is returned as it is. `Err` is the node's own
/// failure to read.
pub fn judge_issuer_chain(
    state: &AppState,
    grant: &VerifiedAuthorizedKeyGrant,
    mut caller_grant: CallerGrant,
) -> Result<CallerGrant, String> {
    use ryeos_node_runtime::issuer_chain::{IssuerRefusal, judge_grant, mark_broken};
    use ryeos_node_runtime::issuer_chain_source::{DirectoryIssuerGrants, held_grant};
    if grant.issued.kind != IssueKind::PassedOn {
        return Ok(caller_grant);
    }
    let node_fingerprint = state.identity.fingerprint().to_owned();
    let read_role = |name: &str| {
        Role::read_live(&state.engine, name, &node_fingerprint)
            .map_err(|refusal| refusal.to_string())
    };
    let presented = held_grant(grant, read_role)?;
    let mut source = DirectoryIssuerGrants::new(
        &state.config.authorized_keys_dir,
        &state.identity,
        lillux::time::unix_secs_now(),
        |key| issuer_key_identity(state.engine.trust_store.owner_for(key)),
        read_role,
    )?;
    match judge_grant(&presented, &mut source) {
        Ok((_, dead)) => mark_broken(&mut caller_grant.entries, &dead),
        Err(refusal @ IssuerRefusal::Store(_)) => {
            return Err(format!("{}: {refusal:?}", refusal.code()));
        }
        Err(refusal) => {
            // The chain itself is broken or cyclic: every entry the grant
            // passed on is marked with that cause.
            let dead: Vec<_> = presented
                .holdings
                .iter()
                .cloned()
                .map(|holding| (holding, refusal.clone()))
                .collect();
            mark_broken(&mut caller_grant.entries, &dead);
        }
    }
    Ok(caller_grant)
}

/// The identity a key in an issuer chain acts for, from the node's
/// ownership resolver's answer. A key that no longer acts (retired, revoked,
/// not a key, conflicting records) acts for no one, so its grants hold
/// nothing. A node that cannot resolve owners (no succession records, or
/// damaged ones) cannot tell: that is the node's cause, never the caller's,
/// and is answered as a failure to read.
pub fn issuer_key_identity(
    answer: Result<ResolvedOwner, OwnerRefusal>,
) -> Result<Option<PrincipalId>, String> {
    match answer {
        Ok(owner) => Ok(Some(owner.principal)),
        Err(refusal @ (OwnerRefusal::Unavailable | OwnerRefusal::ChainCorrupt { .. })) => {
            Err(format!("{}: {refusal}", refusal.code()))
        }
        Err(_) => Ok(None),
    }
}

/// Admit a process a running job starts through its callback capability (a
/// dedicated session worker, a local model worker stream) by the one check.
/// The key judged is the one the job acts for, read from the job's own
/// thread row, never another key of its owner's; the owner is the job's
/// chain's stamp; the capabilities judged are the job's delegated ones. A
/// thread whose row names no acting key is refused.
pub fn admit_callback_start(
    state: &AppState,
    thread_id: &str,
    capabilities: &[String],
) -> Result<(), LaunchRefusal> {
    let thread = state
        .state_store
        .get_thread(thread_id)
        .map_err(|error| LaunchRefusal::Unavailable(format!("read thread {thread_id}: {error:#}")))?
        .ok_or_else(|| LaunchRefusal::Unavailable(format!("thread {thread_id} is not recorded")))?;
    let acting = thread.requested_by.as_deref().ok_or_else(|| {
        LaunchRefusal::refused(
            "launch_principal_unrecognised",
            format!("thread {thread_id} names no acting key"),
        )
    })?;
    admit_launch(
        state,
        &LaunchInputs::for_launch(state, acting, None, None, capabilities, &[thread_id]),
    )
}
