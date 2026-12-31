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
//! its algorithm, whether its host class enforces a member's tool limits),
//! so an entry that needs a fact only a request carries is unmet there.

use ryeos_engine::trust::{OwnerRefusal, ResolvedOwner};
use ryeos_node_runtime::condition::{RequestFacts, judge_all, key_custody, names_custody};
use ryeos_node_runtime::grant_body::IssueKind;
use ryeos_node_runtime::identity::{
    AuthorizedKeyError, VerifiedAuthorizedKeyGrant, refuse_moved_genesis_holder,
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
    /// The owner of what the launch runs as, judged for scope own or any, or
    /// why the launch has none it may run as.
    pub owner: Result<Owner, LaunchRefusal>,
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
        let mut judged = delegated_capabilities(capabilities);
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

/// The owner a launch runs as: the stamp of the first recorded thread of
/// `threads` (the launched thread, then its parent). Only a brand-new launch,
/// none of whose threads is recorded yet, runs as the identity the acting key
/// acts for (the owner a new root is stamped with). A recorded thread whose
/// chain carries no stamp is refused typed, never judged as owned by
/// whoever acts; an owner the node cannot work out is the node's failure.
fn launch_owner(
    state: &AppState,
    acting_principal: &str,
    threads: &[&str],
) -> Result<Owner, LaunchRefusal> {
    for &thread_id in threads {
        match state.state_store.get_thread(thread_id) {
            Ok(Some(thread)) => {
                return match state
                    .state_store
                    .thread_owner(&thread.chain_root_id, thread_id)
                {
                    Ok(Some(owner)) => Ok(Owner::Known(owner)),
                    Ok(None) => Err(LaunchRefusal::refused(
                        "thread_owner_missing",
                        format!(
                            "thread {thread_id} carries no owner stamp, so no launch may act for it"
                        ),
                    )),
                    Err(error) => Err(LaunchRefusal::Unavailable(format!(
                        "read the owner of thread {thread_id}: {error:#}"
                    ))),
                };
            }
            Ok(None) => {}
            Err(error) => {
                return Err(LaunchRefusal::Unavailable(format!(
                    "read thread {thread_id}: {error:#}"
                )));
            }
        }
    }
    let key = acting_principal
        .strip_prefix("fp:")
        .unwrap_or(acting_principal);
    match state.engine.trust_store.owner_for(key) {
        Ok(owner) => Ok(Owner::Known(owner.principal)),
        Err(refusal @ (OwnerRefusal::Unavailable | OwnerRefusal::ChainCorrupt { .. })) => Err(
            LaunchRefusal::Unavailable(format!("{}: {refusal}", refusal.code())),
        ),
        Err(_) => Ok(Owner::NoneDeclared),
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
    pub(crate) fn refused(code: &'static str, message: impl Into<String>) -> Self {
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

/// The principal forms a route invoker gives a launch it makes as the route
/// itself, each with its producer. Such a principal names no key and holds no
/// grant: its authority is the route's own signed `authority.capabilities`,
/// bounded by its bundle's manifest and judged at the route, so the launch
/// check has nothing to judge. The list is closed: any other principal that is not a
/// key's fingerprint is refused, never passed unjudged.
pub const ROUTE_INVOKER_PRINCIPAL_FORMS: &[(&str, &[&str])] = &[
    // `auth: none` launch and handler routes (`route:<route id>`) and the
    // anonymous service route (`route:anonymous`).
    (
        "route:",
        &[
            "ryeos-api/src/routes/invokers/none_invocation.rs",
            "ryeos-api/src/routes/invokers/service_invocation.rs",
        ],
    ),
    // `auth: hmac` webhook routes (`webhook:hmac:<route id>`).
    (
        "webhook:hmac:",
        &["ryeos-api/src/routes/invokers/hmac_invocation.rs"],
    ),
    // Handler routes, which run their handler as the route's own fixed
    // principal (`route-handler:<bundle>:<route id>`), built only by
    // `RouteHandlerPrincipal`.
    (
        crate::route_handler_principal::ROUTE_HANDLER_PRINCIPAL_PREFIX,
        &["ryeos-app/src/route_handler_principal.rs"],
    ),
];

/// The delegated part of a launch's capabilities: every capability except the
/// runtime authority a signed manifest mints, which no caller lends and a
/// composed item can never declare.
pub fn delegated_capabilities(capabilities: &[String]) -> Vec<String> {
    capabilities
        .iter()
        .filter(|capability| {
            ryeos_bundle::runtime_authority::reject_disallowed_composed_grants(
                std::slice::from_ref(*capability),
            )
            .is_ok()
        })
        .cloned()
        .collect()
}

/// Whether `principal` is a route invoker's own principal (one of the closed
/// forms the route invokers produce, with a non-empty route id). Such a
/// principal names no key and holds no grant: its authority is the route's
/// own signed `authority.capabilities`, judged at the route.
fn is_route_invoker_principal(principal: &str) -> bool {
    ROUTE_INVOKER_PRINCIPAL_FORMS.iter().any(|(prefix, _)| {
        principal
            .strip_prefix(prefix)
            .is_some_and(|id| !id.is_empty())
    })
}

/// Judge one launch. `Ok(())` admits it.
pub fn admit_launch(state: &AppState, inputs: &LaunchInputs) -> Result<(), LaunchRefusal> {
    judge_launch(&GrantReader::from_state(state), inputs)
}

/// What reading and judging a key's live grant needs from the node.
#[derive(Clone, Copy)]
pub struct GrantReader<'a> {
    pub authorized_keys_dir: &'a std::path::Path,
    pub node: &'a ryeos_node_runtime::identity::NodeIdentity,
    pub engine: &'a ryeos_engine::engine::Engine,
    pub app_root: &'a std::path::Path,
    /// The node's running host class enforces what a member's tool needs.
    pub host_enforces_tool_limits: bool,
}

impl<'a> GrantReader<'a> {
    pub fn from_state(state: &'a AppState) -> Self {
        Self {
            authorized_keys_dir: &state.config.authorized_keys_dir,
            node: &state.identity,
            engine: &state.engine,
            app_root: &state.config.app_root,
            host_enforces_tool_limits: host_enforces_tool_limits(state),
        }
    }
}

/// Whether `identity` holds every one of `capabilities` through its own
/// grants: some live grant of a key that acts for `identity`, other than
/// `except` (a fingerprint), admits each of them through the one check, with
/// `identity` as the owner of what is acted on and no live request's facts.
/// A grant that cannot be read or judged holds nothing.
pub fn identity_holds(
    state: &AppState,
    identity: &PrincipalId,
    capabilities: &[String],
    except: Option<&str>,
) -> anyhow::Result<bool> {
    Ok(identity_holding_key(state, identity, capabilities, except)?.is_some())
}

/// The bare fingerprint of the first live grant of a key that acts for
/// `identity` and admits each of `capabilities` through the one check, as
/// [`identity_holds`] judges it; `None` when no key does.
pub fn identity_holding_key(
    state: &AppState,
    identity: &PrincipalId,
    capabilities: &[String],
    except: Option<&str>,
) -> anyhow::Result<Option<String>> {
    let reader = GrantReader::from_state(state);
    let except = except.map(|key| key.strip_prefix("fp:").unwrap_or(key));
    for inspection in ryeos_node_runtime::identity::inspect_authorized_keys(
        &state.config.authorized_keys_dir,
        &state.identity,
    )? {
        let fingerprint = inspection.name.as_str();
        if Some(fingerprint) == except
            || !matches!(
                inspection.state,
                ryeos_node_runtime::identity::GrantFileState::Current(_)
            )
        {
            continue;
        }
        let acts_for = state
            .engine
            .trust_store
            .owner_for(fingerprint)
            .is_ok_and(|owner| &owner.principal == identity);
        if !acts_for {
            continue;
        }
        let inputs = LaunchInputs {
            acting_principal: fingerprint.to_owned(),
            capabilities: capabilities.to_vec(),
            owner: Ok(Owner::Known(identity.clone())),
            request_facts: None,
        };
        if judge_launch(&reader, &inputs).is_ok() {
            return Ok(Some(fingerprint.to_owned()));
        }
    }
    Ok(None)
}

/// The holdings the grant `grant` gives now, a grant that stands on its
/// issuer judged live through the chain: what a request under it is judged
/// by, as data.
pub fn grant_live_holdings(
    state: &AppState,
    grant: &VerifiedAuthorizedKeyGrant,
) -> Result<Vec<ryeos_node_runtime::issuer_chain::Holding>, String> {
    use ryeos_node_runtime::issuer_chain::{IssuerRefusal, judge_grant};
    use ryeos_node_runtime::issuer_chain_source::{DirectoryIssuerGrants, held_grant};
    let reader = GrantReader::from_state(state);
    let node_fingerprint = reader.node.fingerprint().to_owned();
    let read_role = |name: &str| {
        Role::read_live(reader.engine, name, &node_fingerprint)
            .map_err(|refusal| refusal.to_string())
    };
    let presented = held_grant(grant, read_role)?;
    let mut source = DirectoryIssuerGrants::new(
        reader.authorized_keys_dir,
        reader.node,
        lillux::time::unix_secs_now(),
        |key| issuer_key_identity(reader.engine.trust_store.owner_for(key)),
        read_role,
    )?;
    match judge_grant(&presented, &mut source) {
        Ok((live, _)) => Ok(live),
        Err(refusal @ IssuerRefusal::Store(_)) => Err(format!("{}: {refusal:?}", refusal.code())),
        Err(_) => Ok(Vec::new()),
    }
}

/// The live grant of the key `key` (bare fingerprint) when it bounds an
/// enrolment for `identity`: current, unexpired, held by a key that acts for
/// `identity`, and not itself enrolled (an enrolled grant bounds nothing).
pub fn enrolment_bounding_grant(
    state: &AppState,
    identity: &PrincipalId,
    key: &str,
) -> anyhow::Result<Option<VerifiedAuthorizedKeyGrant>> {
    let key = key.strip_prefix("fp:").unwrap_or(key);
    if !state
        .engine
        .trust_store
        .owner_for(key)
        .is_ok_and(|owner| &owner.principal == identity)
    {
        return Ok(None);
    }
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        key,
        &state.config.authorized_keys_dir,
        &state.identity,
    )?;
    Ok(grant.filter(|grant| {
        grant.issued.kind != IssueKind::Enrolled
            && grant
                .ensure_unexpired(lillux::time::unix_secs_now())
                .is_ok()
    }))
}

/// The key (bare fingerprint) of the first grant of `identity` that bounds
/// an enrolment of `capabilities`: one whose live holdings hold each with
/// leave to pass it on, by [`pass_on_bound`](ryeos_node_runtime::issuer_chain::pass_on_bound),
/// the check a request by the enrolled key is judged by. None when no single
/// grant does.
pub fn enrolment_bound_by(
    state: &AppState,
    identity: &PrincipalId,
    capabilities: &[String],
    except: Option<&str>,
) -> anyhow::Result<Option<String>> {
    let except = except.map(|key| key.strip_prefix("fp:").unwrap_or(key));
    for inspection in ryeos_node_runtime::identity::inspect_authorized_keys(
        &state.config.authorized_keys_dir,
        &state.identity,
    )? {
        let key = inspection.name.as_str();
        if Some(key) == except {
            continue;
        }
        let Some(grant) = enrolment_bounding_grant(state, identity, key)? else {
            continue;
        };
        let Ok(holdings) = grant_live_holdings(state, &grant) else {
            continue;
        };
        if ryeos_node_runtime::issuer_chain::pass_on_bound(identity, &holdings, capabilities)
            .is_ok()
        {
            return Ok(Some(key.to_owned()));
        }
    }
    Ok(None)
}

/// [`admit_launch`] over a [`GrantReader`].
pub fn judge_launch(reader: &GrantReader<'_>, inputs: &LaunchInputs) -> Result<(), LaunchRefusal> {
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
    let grant = match ryeos_node_runtime::identity::load_grant_through_end(
        fingerprint,
        reader.authorized_keys_dir,
        reader.node,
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
    let owner = inputs.owner.clone()?;
    let unattended = inputs.request_facts.is_none();
    let caller = live_caller_grant(reader, fingerprint, &grant, inputs.request_facts.as_ref())
        .map_err(|refusal| note_unattended(refusal, unattended))?;
    let target = Target {
        owner,
        resource: None,
    };
    let authorizer = Authorizer::new();
    for capability in &inputs.capabilities {
        authorizer
            .check(&caller, &AuthorizationPolicy::require(capability), &target)
            .map_err(|refusal| match refusal {
                Refusal::Machine(machine) => LaunchRefusal::Unavailable(machine.cause),
                refusal => note_unattended(
                    LaunchRefusal::refused(
                        refusal.code(),
                        format!("the launch needs `{capability}`: {refusal}"),
                    ),
                    unattended,
                ),
            })?;
    }
    Ok(())
}

/// On a launch no live request reaches, a condition that needs a fact only
/// a request carries (arrival, origin site, forwarding node) is unmet
/// because the fact is absent there, not because it was false: say so, so
/// an owner can tell a role that cannot run unattended from a request that
/// came from the wrong place.
fn note_unattended(refusal: LaunchRefusal, unattended: bool) -> LaunchRefusal {
    match refusal {
        LaunchRefusal::Refused { code, message } if unattended && code.contains("condition") => {
            LaunchRefusal::Refused {
                code,
                message: format!(
                    "{message}; no live request reaches this launch, so a fact only a request \
                     carries is absent here and an entry that needs it cannot run unattended"
                ),
            }
        }
        refusal => refusal,
    }
}

/// The acting key's grant as the one check reads it, judged live.
fn live_caller_grant(
    reader: &GrantReader<'_>,
    fingerprint: &str,
    grant: &VerifiedAuthorizedKeyGrant,
    request_facts: Option<&RequestFacts>,
) -> Result<CallerGrant, LaunchRefusal> {
    let identity = match reader.engine.trust_store.owner_for(fingerprint) {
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
    let node_fingerprint = reader.node.fingerprint().to_owned();
    let effective =
        ryeos_node_runtime::role_gate::content_at(grant, lillux::time::unix_secs_now(), |name| {
            Role::read_live(reader.engine, name, &node_fingerprint)
        })
        .map_err(|refused| match refused {
            ryeos_node_runtime::role_gate::StandingRefusal::Role(refusal) => {
                LaunchRefusal::refused(refusal.code(), refusal.to_string())
            }
            ryeos_node_runtime::role_gate::StandingRefusal::Ended(error) => {
                LaunchRefusal::refused(error.code(), error.to_string())
            }
        })?;
    let content = &effective;
    let roles = content
        .roles
        .iter()
        .map(|name| Role::read_live(reader.engine, name, &node_fingerprint))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|refusal| LaunchRefusal::refused(refusal.code(), refusal.to_string()))?;
    let facts = match request_facts {
        Some(facts) => facts.clone(),
        None => node_facts(
            reader,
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
    judge_issuer_chain(reader, grant, caller).map_err(LaunchRefusal::Unavailable)
}

/// Whether the node's running host class enforces what a member's tool
/// needs, from the isolation policy it booted under.
pub fn host_enforces_tool_limits(state: &AppState) -> bool {
    state
        .isolation
        .inspection()
        .member_tool_enforcement_gap()
        .is_none()
}

/// The facts the node establishes itself for a launch no request reaches:
/// where the key is held, its algorithm, and whether the host enforces a
/// member's tool limits. Arrival, origin site, forwarding and delegation are
/// facts of a request and are absent.
fn node_facts(
    reader: &GrantReader<'_>,
    fingerprint: &str,
    grant: &VerifiedAuthorizedKeyGrant,
    needs_custody: bool,
) -> RequestFacts {
    RequestFacts {
        custody: needs_custody
            .then(|| {
                key_custody(
                    reader.app_root,
                    reader.node.fingerprint(),
                    &reader.engine.trust_store,
                    fingerprint,
                    grant.issued.custody,
                )
            })
            .flatten(),
        algorithm: Some(lillux::crypto::KeyAlgorithm::Ed25519.tag().to_owned()),
        host_enforces_tool_limits: reader.host_enforces_tool_limits,
        ..RequestFacts::default()
    }
}

/// A grant passed on holds only what its issuer still holds: judge the
/// presented grant's entries against the issuer chain now, and mark each
/// entry whose link broke so the check refuses it naming the link. A grant
/// that stands on its own is returned as it is. `Err` is the node's own
/// failure to read.
pub fn judge_issuer_chain(
    reader: &GrantReader<'_>,
    grant: &VerifiedAuthorizedKeyGrant,
    mut caller_grant: CallerGrant,
) -> Result<CallerGrant, String> {
    use ryeos_node_runtime::issuer_chain::{IssuerRefusal, judge_grant, mark_broken};
    use ryeos_node_runtime::issuer_chain_source::{DirectoryIssuerGrants, held_grant};
    if !grant.issued.kind.stands_on_issuer() {
        return Ok(caller_grant);
    }
    let node_fingerprint = reader.node.fingerprint().to_owned();
    let read_role = |name: &str| {
        Role::read_live(reader.engine, name, &node_fingerprint)
            .map_err(|refusal| refusal.to_string())
    };
    let presented = held_grant(grant, read_role)?;
    let mut source = DirectoryIssuerGrants::new(
        reader.authorized_keys_dir,
        reader.node,
        lillux::time::unix_secs_now(),
        |key| issuer_key_identity(reader.engine.trust_store.owner_for(key)),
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

/// Admit `capabilities` for a launch acting for `acting_principal` by the one
/// check of its live grant, judged at the owner the launch runs as (the stamp
/// of the first recorded thread of `threads`, else the acting identity), with
/// the live request's facts when `handler_context` came from a signed
/// request. Unlike [`LaunchInputs::for_launch`], every capability given is
/// judged: none is set aside as a runtime-minted name. A route invoker holds
/// no grant: its launched item was judged at its route, and anything more is
/// judged against `route_capabilities`, the capability list its signed route
/// sealed, by the one check over that list.
pub fn admit_launch_capabilities(
    state: &AppState,
    acting_principal: &str,
    handler_context: Option<&crate::handler_context::HandlerContext>,
    threads: &[&str],
    capabilities: &[String],
    route_capabilities: &[String],
) -> Result<(), LaunchRefusal> {
    if is_route_invoker_principal(acting_principal) {
        return judge_route_capabilities(acting_principal, capabilities, route_capabilities);
    }
    let mut inputs =
        LaunchInputs::for_launch(state, acting_principal, handler_context, None, &[], threads);
    inputs.capabilities = capabilities.to_vec();
    admit_launch(state, &inputs)
}

/// Judge `capabilities` for a route invoker against the capability list its
/// signed route sealed.
fn judge_route_capabilities(
    acting_principal: &str,
    capabilities: &[String],
    route_capabilities: &[String],
) -> Result<(), LaunchRefusal> {
    let sealed = ryeos_runtime::grant_check::ThreadCaps::from_minted(route_capabilities);
    let authorizer = Authorizer::new();
    for capability in capabilities {
        authorizer
            .check_thread(&sealed, &AuthorizationPolicy::require(capability))
            .map_err(|refusal| {
                LaunchRefusal::refused(
                    "capability_missing",
                    format!(
                        "the route of `{acting_principal}` does not carry `{capability}`: {refusal}"
                    ),
                )
            })?;
    }
    Ok(())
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

#[cfg(test)]
#[path = "launch_authority_tests.rs"]
mod tests;
