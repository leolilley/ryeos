//! Typed handler context — the single entry point for caller identity.
//!
//! Passed as a typed parameter to every service handler. Not injected
//! into the request JSON — handlers receive it as a second argument
//! alongside `(Value, HandlerContext, Arc<AppState>)`.
//!
//! ## Fail-closed semantics
//!
//! `verified` is `true` **only** when the caller identity was
//! cryptographically verified (Ed25519 signature on the request).
//! Unauthenticated routes produce `verified: false` with a synthetic
//! fingerprint — handlers must check `verified` before trusting the
//! identity for ownership or authorization decisions.
//!
//! ## Ownership semantics
//!
//! - `require_owner()` asserts `verified == true` — unverified contexts
//!   always get `HandlerError::NotFound` (never 403).
//! - Owner check: fingerprint matches the resource owner.
//! - Not-found-never-forbidden: `require_owner()` returns
//!   `HandlerError::NotFound` (not 403) to avoid leaking resource
//!   existence to non-owners.

use crate::handler_error::HandlerError;
use std::sync::Arc;

/// Process-local clock authority derived only from the actual callback stores,
/// retained parent capsule and original execution ledger. Cloning preserves
/// the original owner; a later callback may only add its own earlier expiry.
#[derive(Clone)]
pub struct OriginalExecutionBudget {
    owner: Arc<OriginalExecutionBudgetOwner>,
    // Exact allocation payer scope verified for THIS callback. Sharing the
    // original execution clock never drops its narrower directive account.
    allocation_scope: ryeos_state::objects::AdmittedAccountingScope,
    callback_invocation_id: String,
    callback_thread_id: String,
    callback_launch_owner: String,
    callback_expires_at: lillux::time::MonotonicDeadline,
}

struct OriginalExecutionBudgetOwner {
    scope: ryeos_state::objects::AdmittedAccountingScope,
    root_chain_id: String,
    limits_digest: String,
    deadline_at_ms: i64,
    principal: String,
    current_site_id: String,
    origin_site_id: String,
    expires_at: lillux::time::MonotonicDeadline,
}

impl std::fmt::Debug for OriginalExecutionBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OriginalExecutionBudget { .. }")
    }
}

impl PartialEq for OriginalExecutionBudget {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.owner, &other.owner)
            && self.callback_invocation_id == other.callback_invocation_id
            && self.allocation_scope == other.allocation_scope
            && self.callback_thread_id == other.callback_thread_id
            && self.callback_launch_owner == other.callback_launch_owner
    }
}

impl Eq for OriginalExecutionBudget {}

impl OriginalExecutionBudget {
    /// A copy of the original clock, narrowed by this verified callback.
    /// This conveys no ability to construct or replace handler authority.
    pub fn contact_expiry(&self) -> lillux::time::MonotonicDeadline {
        self.owner.expires_at.min(self.callback_expires_at)
    }

    pub fn remaining(&self) -> lillux::time::Duration {
        self.contact_expiry().remaining()
    }
}

// Proposed read-only ORIGINAL authority borrow inside handler_context.rs.
// No public/serde constructor; borrowed from the existing opaque authority.
pub(crate) struct PrecontactBudgetBinding<'a> {
    pub scope: &'a ryeos_state::objects::AdmittedAccountingScope,
    pub root_chain_id: &'a str,
    pub limits_digest: &'a str,
    pub deadline_at_ms: i64,
    pub principal: &'a str,
    pub current_site_id: &'a str,
    pub origin_site_id: &'a str,
    pub callback_invocation_id: &'a str,
    pub callback_thread_id: &'a str,
    pub callback_launch_owner: &'a str,
}

impl OriginalExecutionBudget {
    pub(crate) fn precontact_binding(&self) -> PrecontactBudgetBinding<'_> {
        PrecontactBudgetBinding {
            scope: &self.allocation_scope,
            root_chain_id: &self.owner.root_chain_id,
            limits_digest: &self.owner.limits_digest,
            deadline_at_ms: self.owner.deadline_at_ms,
            principal: &self.owner.principal,
            current_site_id: &self.owner.current_site_id,
            origin_site_id: &self.owner.origin_site_id,
            callback_invocation_id: &self.callback_invocation_id,
            callback_thread_id: &self.callback_thread_id,
            callback_launch_owner: &self.callback_launch_owner,
        }
    }
}

/// The future of one service handler call.
pub type HandlerFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = anyhow::Result<serde_json::Value>> + Send + 'static>,
>;

/// Task-scoped authority that a service handler's own task must re-enter.
///
/// A recorded service runs its handler on a task the daemon owns, which does
/// not inherit the dispatching task's task-locals. A dispatcher that keeps
/// authority in a task-local installs the scope here, and the executor runs
/// the handler future inside it. It carries no authority of its own: it only
/// restores what the dispatcher already admitted for this one call.
#[derive(Clone)]
pub struct HandlerTaskScope(Arc<dyn Fn(HandlerFuture) -> HandlerFuture + Send + Sync>);

impl HandlerTaskScope {
    pub fn new(scope: impl Fn(HandlerFuture) -> HandlerFuture + Send + Sync + 'static) -> Self {
        Self(Arc::new(scope))
    }

    pub fn enter(&self, handler: HandlerFuture) -> HandlerFuture {
        (self.0)(handler)
    }
}

impl std::fmt::Debug for HandlerTaskScope {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("HandlerTaskScope")
    }
}

impl PartialEq for HandlerTaskScope {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for HandlerTaskScope {}

/// Typed caller context, passed to every service handler.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandlerContext {
    /// Fingerprint of the authenticated caller. Empty when unauthenticated.
    pub fingerprint: String,
    /// Capability scopes granted to the caller. Empty when unauthenticated.
    pub scopes: Vec<String>,
    /// Whether the caller identity was cryptographically verified.
    /// `true` only for signed-request auth (ryeos_signed, hmac).
    /// `false` for anonymous routes and synthetic principals.
    pub verified: bool,
    /// Closed class from the node-signed authorized-key grant. `None` for
    /// non-ryeos verifiers and synthetic contexts.
    pub authorized_key_class: Option<ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass>,
    /// Site identity established by a remote-node request, or by a
    /// remote-principal request plus its source-node co-signature. Request
    /// payloads never populate this field. `None` denotes a local or non-ryeos
    /// caller.
    pub authenticated_origin_site_id: Option<String>,
    /// Stable target/source grant generations observed by ryeos signed
    /// verification. This admission-only sideband is intentionally excluded
    /// from sealed invocation serialization.
    #[serde(skip)]
    pub authenticated_grant_authority:
        Option<ryeos_engine::principal_contract::AuthenticatedGrantAuthority>,
    /// `ryeos-request-v1` content hash of the signed request that
    /// authenticated this caller, when it arrived as one. Grant issuance
    /// records it as the evidence for who asked. Local dispatch context only:
    /// it is never serialized and never caller input.
    #[serde(skip)]
    pub signed_request_digest: Option<String>,
    /// Whether this call is itself an act of the person it acts for: set only
    /// by the entry that authenticated the request (the signed invokers, the
    /// browser-session invoker, the stopped-node host), never by a handler.
    /// A service item that declares `requires_fresh_act: true` is refused when
    /// it is false. Nested work (a run's callback, a detached or followed
    /// child) never carries it. Local dispatch context only: never serialized
    /// and never caller input.
    #[serde(skip)]
    pub fresh_act: bool,
    /// The fresh act of the request that authenticated this caller, held for
    /// the one in-process service step of the request's root item. It is not
    /// the fresh act itself: nothing reads it as one, and narrowing clears it.
    /// Local dispatch context only: never serialized and never caller input.
    #[serde(skip)]
    root_fresh_act: Option<crate::root_fresh_act::RootFreshAct>,
    /// Site of the node that forwarded this request under a delegation the
    /// caller signed. The caller is the delegating principal; this names the
    /// node that acted for it. `None` for every request that was not
    /// delegated. Local dispatch context only: never serialized and never
    /// caller input.
    #[serde(skip)]
    pub delegated_via: Option<String>,
    /// Where the request came from, resolved once at admission from the TCP
    /// peer and the node's client-address policy. `None` means the request's
    /// source was not resolved (in-process or synthetic contexts, or a
    /// request with no socket peer); any consumer that limits by address must
    /// refuse on `None` (fail closed). Local dispatch context only: never
    /// serialized and never caller input.
    #[serde(skip)]
    pub source_address:
        Option<ryeos_node_runtime::node_policy::sections::client_address::SourceAddress>,
    /// Scopes the forwarding node's own grant holds, for a request that node
    /// forwarded under a delegation. `None` for a request that was not
    /// forwarded. Local dispatch context only: never serialized and never
    /// caller input.
    #[serde(skip)]
    pub forwarding_scopes: Option<Vec<String>>,
    /// The identity the caller's key acts for, resolved at admission through
    /// the node's ownership resolver. Local dispatch context only: never
    /// serialized and never caller input.
    #[serde(skip)]
    pub identity: Option<ryeos_state::principal_id::PrincipalId>,
    /// The verified facts about how the request arrived and how its key is
    /// held, from admission. Local dispatch context only: never serialized
    /// and never caller input.
    #[serde(skip)]
    pub facts: ryeos_node_runtime::condition::RequestFacts,
    /// The caller's grant as the one authority check reads it, when the key
    /// acts on this node in its own right. Dropped when the scopes are
    /// narrowed for nested work, so nothing narrowed away comes back. Local
    /// dispatch context only: never serialized and never caller input.
    #[serde(skip)]
    pub caller_grant: Option<ryeos_runtime::grant_check::CallerGrant>,
    /// The proof the service gate made for this call, set where the gate
    /// hands the call to its handler, so a handler's own reads follow the
    /// scope that admitted it. Local dispatch context only: never serialized
    /// and never caller input.
    #[serde(skip)]
    pub gate_proof: Option<ryeos_runtime::grant_check::Proof>,
    /// The grant the service gate judged this call by, as the gate read it
    /// from the execution context. Local dispatch context only, like
    /// `gate_proof`.
    #[serde(skip)]
    pub gate_grant: Option<ryeos_runtime::grant_check::CallerGrant>,
    /// The record instance the service gate read a declared word at, when
    /// the service's capability clause takes its word from a record: the
    /// handler acts at that instance or refuses. Local dispatch context
    /// only, like `gate_proof`.
    #[serde(skip)]
    pub declared_at: Option<String>,
    /// Thread of the currently executing recorded service invocation: its own
    /// chain root for a direct invocation, or an inline in-process child in
    /// its callback parent's chain. The executor supplies this only after that
    /// thread is durably running; it is local dispatch context, never caller
    /// input or portable authority.
    #[serde(skip)]
    recorded_service_root_id: Option<String>,
    /// Chain a launch made by this handler records as its origin, when the
    /// service call itself was made from inside an execution (an inline child
    /// of a callback parent). `None` for a call no execution made. Local
    /// dispatch context only: never serialized and never caller input; it
    /// survives narrowing, so a nested launch still names where it came from.
    #[serde(skip)]
    launch_origin_chain: Option<String>,
    /// Authoritative chain root of the execution that dispatched this service
    /// call, read by the executor from that execution's own thread record.
    /// `None` for every call no execution dispatched. Meaning-blind: the
    /// executor sets it for any service. Local dispatch context only: never
    /// serialized, never caller input, never read from a sealed invocation,
    /// and dropped when the context is narrowed for a nested execution.
    #[serde(skip)]
    invoking_chain_root: Option<String>,
    /// Original managed caller budget. Service audit-root birth and JSON
    /// deserialization cannot create, locate or renew this authority.
    #[serde(skip)]
    original_execution_budget: Option<OriginalExecutionBudget>,
    /// Task-scoped dispatcher authority the handler's task re-enters.
    #[serde(skip)]
    task_scope: Option<HandlerTaskScope>,
    /// The node-minted grant of a live browser session that authenticated this
    /// call. Set only by the session verifier from the session it loaded; it
    /// is never request input, and it carries no signed key.
    #[serde(skip)]
    minted_session_grant: Option<MintedSessionGrant>,
    /// The bounds the invoked service's signed item declares for its handler.
    /// Set only by the executor from the verified item; never request input
    /// and never serialized.
    #[serde(skip)]
    service_limits: crate::service_registry::ServiceLimits,
    /// The media types the invoked service's signed item declares, when its
    /// handler labels what it returns. Set only by the executor from the
    /// verified item; never request input and never serialized.
    #[serde(skip)]
    service_media_types: Option<crate::service_media_types::ServiceMediaTypes>,
    /// The thread reader of the browser seat whose compiled binding made this
    /// call, set by that dispatch alone. A core thread read judges the seat
    /// through it instead of its bare key. It is never serialized, never
    /// carried across a node hop, and never survives narrowing for a nested
    /// execution: it belongs to the one call the seat made.
    #[serde(skip)]
    seat_reader: Option<crate::seat_authority::ThreadReader>,
    /// Set only where the `none` verifier's principal becomes a context: the
    /// request carried no key and no session. The keyless grant an unverified
    /// context may carry is accepted only beside this mark. Never serialized,
    /// never caller input, and dropped when the context is narrowed.
    #[serde(skip)]
    arrived_without_a_key: bool,
}

/// The grant a live browser session was minted with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintedSessionGrant {
    pub session_id: String,
    pub granted_caps: Vec<String>,
}

impl HandlerContext {
    /// Construct from a principal's identity fields.
    pub fn new(fingerprint: String, scopes: Vec<String>, verified: bool) -> Self {
        Self {
            fingerprint,
            scopes,
            verified,
            authorized_key_class: None,
            authenticated_origin_site_id: None,
            authenticated_grant_authority: None,
            signed_request_digest: None,
            fresh_act: false,
            root_fresh_act: None,
            delegated_via: None,
            source_address: None,
            forwarding_scopes: None,
            recorded_service_root_id: None,
            launch_origin_chain: None,
            invoking_chain_root: None,
            original_execution_budget: None,
            task_scope: None,
            minted_session_grant: None,
            service_limits: crate::service_registry::ServiceLimits::default(),
            service_media_types: None,
            seat_reader: None,
            arrived_without_a_key: false,
            identity: None,
            facts: Default::default(),
            caller_grant: None,
            gate_proof: None,
            gate_grant: None,
            declared_at: None,
        }
    }

    pub fn new_with_origin(
        fingerprint: String,
        scopes: Vec<String>,
        verified: bool,
        authenticated_origin_site_id: Option<String>,
    ) -> Self {
        Self {
            fingerprint,
            scopes,
            verified,
            authorized_key_class: None,
            authenticated_origin_site_id,
            authenticated_grant_authority: None,
            signed_request_digest: None,
            fresh_act: false,
            root_fresh_act: None,
            delegated_via: None,
            source_address: None,
            forwarding_scopes: None,
            recorded_service_root_id: None,
            launch_origin_chain: None,
            invoking_chain_root: None,
            original_execution_budget: None,
            task_scope: None,
            minted_session_grant: None,
            service_limits: crate::service_registry::ServiceLimits::default(),
            service_media_types: None,
            seat_reader: None,
            arrived_without_a_key: false,
            identity: None,
            facts: Default::default(),
            caller_grant: None,
            gate_proof: None,
            gate_grant: None,
            declared_at: None,
        }
    }

    pub fn new_with_authority(
        fingerprint: String,
        scopes: Vec<String>,
        verified: bool,
        authorized_key_class: Option<ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass>,
        authenticated_origin_site_id: Option<String>,
    ) -> Self {
        Self {
            fingerprint,
            scopes,
            verified,
            authorized_key_class,
            authenticated_origin_site_id,
            authenticated_grant_authority: None,
            signed_request_digest: None,
            fresh_act: false,
            root_fresh_act: None,
            delegated_via: None,
            source_address: None,
            forwarding_scopes: None,
            recorded_service_root_id: None,
            launch_origin_chain: None,
            invoking_chain_root: None,
            original_execution_budget: None,
            task_scope: None,
            minted_session_grant: None,
            service_limits: crate::service_registry::ServiceLimits::default(),
            service_media_types: None,
            seat_reader: None,
            arrived_without_a_key: false,
            identity: None,
            facts: Default::default(),
            caller_grant: None,
            gate_proof: None,
            gate_grant: None,
            declared_at: None,
        }
    }

    pub fn new_with_grant_authority(
        fingerprint: String,
        scopes: Vec<String>,
        authorized_key_class: ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass,
        authenticated_origin_site_id: Option<String>,
        authenticated_grant_authority:
            ryeos_engine::principal_contract::AuthenticatedGrantAuthority,
    ) -> Self {
        Self {
            fingerprint,
            scopes,
            verified: true,
            authorized_key_class: Some(authorized_key_class),
            authenticated_origin_site_id,
            authenticated_grant_authority: Some(authenticated_grant_authority),
            signed_request_digest: None,
            fresh_act: false,
            root_fresh_act: None,
            delegated_via: None,
            source_address: None,
            forwarding_scopes: None,
            recorded_service_root_id: None,
            launch_origin_chain: None,
            invoking_chain_root: None,
            original_execution_budget: None,
            task_scope: None,
            minted_session_grant: None,
            service_limits: crate::service_registry::ServiceLimits::default(),
            service_media_types: None,
            seat_reader: None,
            arrived_without_a_key: false,
            identity: None,
            facts: Default::default(),
            caller_grant: None,
            gate_proof: None,
            gate_grant: None,
            declared_at: None,
        }
    }

    /// Record the live browser session grant that authenticated this call.
    pub fn with_minted_session_grant(mut self, grant: Option<MintedSessionGrant>) -> Self {
        self.minted_session_grant = grant;
        self.facts.browser_session = self.minted_session_grant.is_some();
        self
    }

    /// The live browser session grant behind this call, if any.
    pub fn minted_session_grant(&self) -> Option<&MintedSessionGrant> {
        self.minted_session_grant.as_ref()
    }

    /// The browser session whose cookie admitted this call. Only the session
    /// verifier sets it, so the principal string is never read for it.
    pub fn browser_session_id(&self) -> Option<&str> {
        self.minted_session_grant
            .as_ref()
            .map(|grant| grant.session_id.as_str())
    }

    /// Attach the reader of the browser seat whose compiled binding made this
    /// call. Only that dispatch calls it, with the reader it builds from the
    /// sealed attachment.
    pub fn with_seat_reader(mut self, reader: crate::seat_authority::ThreadReader) -> Self {
        self.seat_reader = Some(reader);
        self
    }

    /// Whether a browser seat's compiled binding made this call.
    pub fn has_seat_reader(&self) -> bool {
        self.seat_reader.is_some()
    }

    /// The reader this caller reads threads as: the seat's reader when a seat
    /// made the call; otherwise, for a verified caller whose principal is a
    /// key, that key; otherwise none. A browser session principal, or any
    /// other principal that is not a key, reads no thread.
    pub fn thread_reader(&self) -> Option<crate::seat_authority::ThreadReader> {
        if let Some(reader) = &self.seat_reader {
            return Some(reader.clone());
        }
        if !self.is_present() {
            return None;
        }
        let hex = self
            .fingerprint
            .strip_prefix("fp:")
            .unwrap_or(&self.fingerprint);
        let is_key = lillux::crypto::Fingerprint::parse(hex).is_ok();
        is_key.then(|| crate::seat_authority::ThreadReader::for_signed_key(hex))
    }

    /// Bind the daemon-minted recorded thread of this service call (a chain
    /// root for a direct invocation, a same-chain child for an inline callback
    /// child). This is an executor-only causality coordinate, not an
    /// authorization input.
    pub fn with_recorded_service_root_id(mut self, root_thread_id: String) -> anyhow::Result<Self> {
        if root_thread_id.is_empty()
            || root_thread_id.len() > 256
            || root_thread_id.trim() != root_thread_id
            || root_thread_id.chars().any(char::is_control)
        {
            anyhow::bail!("recorded service invocation root is not canonical");
        }
        if self
            .recorded_service_root_id
            .replace(root_thread_id)
            .is_some()
        {
            anyhow::bail!("recorded service handler context already has an invocation root");
        }
        Ok(self)
    }

    /// Bind the origin chain launches made by this handler record. Set by the
    /// executor only for a service call made from inside an execution.
    pub fn with_launch_origin_chain(mut self, origin_chain: Option<String>) -> Self {
        self.launch_origin_chain = origin_chain;
        self
    }

    /// Origin chain launches made by this handler record, if the call was made
    /// from inside an execution.
    pub fn launch_origin_chain(&self) -> Option<&str> {
        self.launch_origin_chain.as_deref()
    }

    /// Bind the chain root of the execution that dispatched this service
    /// call. Set by the executor only, from the dispatching thread's own
    /// record; it replaces whatever the context carried.
    pub fn with_invoking_chain_root(mut self, chain_root: Option<String>) -> Self {
        self.invoking_chain_root = chain_root;
        self
    }

    /// Chain root of the execution that dispatched this service call, if an
    /// execution did.
    pub fn invoking_chain_root(&self) -> Option<&str> {
        self.invoking_chain_root.as_deref()
    }

    /// Record the content hash of the signed request that authenticated this
    /// caller.
    pub fn with_signed_request_digest(mut self, digest: Option<String>) -> Self {
        self.signed_request_digest = digest;
        self
    }

    /// Record that this call is itself the act of the person it acts for.
    /// Only an entry that authenticated the request calls it.
    pub fn with_fresh_act(mut self, fresh: bool) -> Self {
        self.fresh_act = fresh;
        self
    }

    /// Whether this call is itself the act of the person it acts for.
    pub fn is_fresh_act(&self) -> bool {
        self.fresh_act
    }

    /// What this request's own act is, read before the context is narrowed
    /// for nested work: `Some` only when an entry authenticated this very
    /// request.
    pub fn request_fresh_act(&self) -> Option<crate::root_fresh_act::RootFreshAct> {
        self.fresh_act
            .then(|| crate::root_fresh_act::RootFreshAct::new(self.signed_request_digest.clone()))
    }

    /// Hold the request's own act for its root service step.
    pub fn holding_root_fresh_act(
        mut self,
        act: Option<crate::root_fresh_act::RootFreshAct>,
    ) -> Self {
        self.root_fresh_act = act;
        self
    }

    /// Take the request's own act out of the context, whether it is held
    /// beside it or still set on it by an ingress that does not narrow, and
    /// leave a context that carries none.
    pub fn take_request_act(&mut self) -> Option<crate::root_fresh_act::RootFreshAct> {
        let held = self.root_fresh_act.take();
        let set = self.request_fresh_act();
        self.fresh_act = false;
        self.signed_request_digest = None;
        held.or(set)
    }

    /// The context of the request's root in-process service step: the act and
    /// the digest the request was signed under, given back.
    pub fn with_root_service_act(mut self, act: crate::root_fresh_act::RootFreshAct) -> Self {
        self.fresh_act = true;
        self.signed_request_digest = act.into_request_digest();
        self.root_fresh_act = None;
        self
    }

    /// Record the node that forwarded this request under the caller's
    /// delegation.
    pub fn with_delegated_via(mut self, site_id: Option<String>) -> Self {
        self.delegated_via = site_id;
        self
    }

    /// Record where the request came from; `None` leaves it unresolved.
    pub fn with_source_address(
        mut self,
        address: Option<ryeos_node_runtime::node_policy::sections::client_address::SourceAddress>,
    ) -> Self {
        self.source_address = address;
        self
    }

    /// Record the scopes the forwarding node's own grant holds.
    pub fn with_forwarding_scopes(mut self, scopes: Option<Vec<String>>) -> Self {
        self.forwarding_scopes = scopes;
        self
    }

    /// Record the identity admission resolved for the caller's key.
    pub fn with_identity(
        mut self,
        identity: Option<ryeos_state::principal_id::PrincipalId>,
    ) -> Self {
        self.identity = identity;
        self
    }

    /// Record the caller's grant as admission read it.
    pub fn with_caller_grant(
        mut self,
        grant: Option<ryeos_runtime::grant_check::CallerGrant>,
    ) -> Self {
        self.caller_grant = grant;
        self
    }

    /// What the service gate judges for this caller: its scopes at scope
    /// any, and the narrowed entries of its grant when it carries one.
    /// This context with the proof the service gate made for the call.
    /// Record the grant the service gate judged the call by.
    pub fn with_gate_grant(mut self, grant: ryeos_runtime::grant_check::CallerGrant) -> Self {
        self.gate_grant = Some(grant);
        self
    }

    pub fn with_declared_at(mut self, declared_at: Option<String>) -> Self {
        self.declared_at = declared_at;
        self
    }

    pub fn with_gate_proof(mut self, proof: ryeos_runtime::grant_check::Proof) -> Self {
        self.gate_proof = Some(proof);
        self
    }

    /// Whether the gate admitted this call at scope any for every capability
    /// it required: the call reaches objects of every owner. False when the
    /// call carries no proof or the proof required nothing.
    pub fn gate_reaches_every_owner(&self) -> bool {
        self.gate_proof.as_ref().is_some_and(|proof| {
            !proof.clauses().is_empty()
                && proof
                    .clauses()
                    .iter()
                    .all(|clause| clause.scope == ryeos_runtime::grant_check::Scope::Any)
        })
    }

    /// Whether this call reaches what every owner holds, and what no
    /// identity owns: the gate admitted it at scope any for every capability
    /// it required, and it is not a browser seat's call (the capability names
    /// a seat was minted with carry no owner scope). The one answer a handler
    /// asks before it acts beyond the caller's own records.
    pub fn reaches_every_owner(&self) -> bool {
        !self.has_seat_reader() && self.gate_reaches_every_owner()
    }

    /// The capabilities the service gate judged for this call: the
    /// policy its proof met. Empty when the call carries no proof or the
    /// service required nothing.
    pub fn gate_required(&self) -> Vec<String> {
        self.gate_proof
            .as_ref()
            .map(|proof| {
                proof
                    .clauses()
                    .iter()
                    .map(|clause| clause.required.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn grant_at_gate(&self) -> ryeos_runtime::grant_check::CallerGrant {
        // The grant the gate itself judged, when the executor recorded it: a
        // route's context does not carry the caller's stored grant.
        self.gate_grant.clone().unwrap_or_else(|| {
            ryeos_runtime::grant_check::CallerGrant::at_gate(
                self.caller_grant.as_ref(),
                &self.scopes,
            )
        })
    }

    /// Record the facts admission verified for the request.
    /// Whether the `none` verifier made this context (see
    /// [`Self::arriving_without_a_key`]).
    pub fn arrived_without_a_key(&self) -> bool {
        self.arrived_without_a_key
    }

    /// Mark this context as the `none` verifier's: a request with no key and
    /// no session. Only the route principal of that verifier sets it.
    pub fn arriving_without_a_key(mut self) -> Self {
        self.arrived_without_a_key = self.minted_session_grant.is_none();
        self
    }

    pub fn with_request_facts(
        mut self,
        facts: ryeos_node_runtime::condition::RequestFacts,
    ) -> Self {
        self.facts = facts;
        // A browser session is admitted by the session verifier alone.
        self.facts.browser_session = self.minted_session_grant.is_some();
        self
    }

    /// Install the scope the handler's own task must run inside.
    pub fn with_task_scope(mut self, scope: HandlerTaskScope) -> Self {
        self.task_scope = Some(scope);
        self
    }

    pub fn task_scope(&self) -> Option<&HandlerTaskScope> {
        self.task_scope.as_ref()
    }

    /// Install the bounds the invoked service's signed item declares.
    pub fn with_service_limits(mut self, limits: crate::service_registry::ServiceLimits) -> Self {
        self.service_limits = limits;
        self
    }

    /// The named bound the invoked service's signed item declares. A handler
    /// that needs a bound its item does not declare cannot run.
    pub fn service_limit(&self, name: &str) -> Result<u64, HandlerError> {
        self.service_limits.get(name).ok_or_else(|| {
            HandlerError::Internal(format!("the service definition declares no `{name}` limit"))
        })
    }

    /// Install the media types the invoked service's signed item declares.
    pub fn with_service_media_types(
        mut self,
        media_types: Option<crate::service_media_types::ServiceMediaTypes>,
    ) -> Self {
        self.service_media_types = media_types;
        self
    }

    /// The media type the service's item declares for the file `name`, or its
    /// declared default when there is no name or no listed extension. A
    /// handler whose item declares no media types cannot run.
    pub fn service_media_type(&self, name: Option<&str>) -> Result<String, HandlerError> {
        self.service_media_types
            .as_ref()
            .map(|declared| declared.for_name(name).to_owned())
            .ok_or_else(|| {
                HandlerError::Internal(
                    "the service definition declares no `media_types`".to_owned(),
                )
            })
    }

    pub fn recorded_service_root_id(&self) -> Option<&str> {
        self.recorded_service_root_id.as_deref()
    }

    pub fn original_execution_budget(&self) -> Option<&OriginalExecutionBudget> {
        self.original_execution_budget.as_ref()
    }

    /// Bind the same opaque owner to a narrowed callback context. Raw request
    /// fields cannot mint it, and a different owner cannot replace one already
    /// carried by this context.
    pub fn with_original_execution_budget(
        mut self,
        budget: Option<OriginalExecutionBudget>,
    ) -> anyhow::Result<Self> {
        if let Some(budget) = budget {
            if !self.is_present()
                || self.fingerprint != budget.owner.principal
                || self.execution_origin(&budget.owner.current_site_id)
                    != budget.owner.origin_site_id
            {
                anyhow::bail!(
                    "original execution budget differs from authenticated handler authority"
                );
            }
            if self
                .original_execution_budget
                .as_ref()
                .is_some_and(|existing| !Arc::ptr_eq(&existing.owner, &budget.owner))
            {
                anyhow::bail!("handler context cannot replace its original execution budget owner");
            }
            self.original_execution_budget = Some(budget);
        }
        Ok(self)
    }

    /// Revalidate the actual server-side callback pair and its retained CAS
    /// parent before deriving a clock. This reads existing authority only; it
    /// never ensures a budget or borrows the recorded-service audit root.
    /// Existing state/ledger locks are not claimed to have finite acquisition.
    pub fn budget_from_verified_callback(
        state: &crate::state::AppState,
        callback_token: &str,
        thread_auth_token: &str,
        thread_id: &str,
    ) -> anyhow::Result<Option<OriginalExecutionBudget>> {
        use anyhow::Context;
        let cap = state
            .callback_tokens
            .validate_token_and_thread(callback_token, thread_id)?;
        let auth = state.thread_auth.validate(thread_auth_token, thread_id)?;
        let launch_owner = cap
            .launch_owner
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("callback budget has no original launch owner"))?;
        state
            .state_store
            .assert_launch_owner(thread_id, launch_owner)?;
        crate::callback_token::refuse_callback_admission_after_stop(&state.state_store, thread_id)?;
        // Node-internal execution deliberately has no authenticated handler
        // boundary. Preserve that mode for Tool/Graph dispatch; it carries no
        // protected service sideband. Existing service selection preserves
        // verified=false and remote/run refuses it before target contact.
        let Some(handler) = auth
            .handler_context()
            .filter(|context| context.is_present())
        else {
            return Ok(None);
        };
        let limits: ryeos_engine::launch_envelope_types::HardLimits =
            if cap.accounting_scope.is_none() && cap.hard_limits.is_null() {
                // Existing unbudgeted method/augmentation capabilities use
                // Null. A PRESENT scope must still supply valid typed limits.
                Default::default()
            } else {
                serde_json::from_value(cap.hard_limits.clone())
                    .context("decode actual callback aggregate limits")?
            };
        let Some(scope) = cap.accounting_scope.as_ref() else {
            if !limits.aggregate.is_unlimited() {
                anyhow::bail!("bounded callback lost its admitted accounting scope");
            }
            if auth
                .handler_context()
                .and_then(Self::original_execution_budget)
                .is_some()
            {
                anyhow::bail!("callback lost its carried original accounting scope");
            }
            return Ok(None);
        };
        scope.validate()?;
        let caller = state
            .threads
            .get_thread(thread_id)?
            .ok_or_else(|| anyhow::anyhow!("callback budget parent thread is absent"))?;
        cap.assert_chain_root(&caller.chain_root_id)?;
        if caller.current_site_id != state.threads.site_id()
            || caller.requested_by.as_deref() != Some(auth.acting_principal.as_str())
        {
            anyhow::bail!("callback budget parent differs from actual thread authority");
        }
        let (parent_root, _, capsule) = state
            .state_store
            .admitted_launch_capsule_with_coordinates(thread_id)?
            .ok_or_else(|| anyhow::anyhow!("callback budget parent has no retained CAS capsule"))?;
        if parent_root != caller.chain_root_id || capsule.accounting_scope.as_ref() != Some(scope) {
            anyhow::bail!("callback budget scope contradicts its retained CAS parent");
        }
        let sealed =
            crate::thread_lifecycle::SealedRootExecutionRequest::decode_from_admitted_capsule(
                &capsule,
            )?;
        let subject = sealed.admitted_program_subject()?;
        // The existing protected workload grant carries the admitted exact
        // delegation intersection. Its capabilities intentionally differ
        // from the root program's own grants; no request DTO can supply it.
        let capability_binding_matches = if let Some(grant) = cap.workload_client_grant.as_ref() {
            grant.validate()?;
            grant.placement_thread_id == thread_id
                && grant.chain_root_id == parent_root
                && grant.owner_principal == auth.acting_principal
                && grant.origin_site_id == caller.origin_site_id
                && grant.root_launch_capsule_hash == capsule.content_hash()?
                && grant.effective_caps == cap.effective_caps
                && grant.effective_caps == auth.caller_scopes
        } else {
            cap.effective_caps == capsule.effective_caps
        };
        if sealed.requested_by() != Some(auth.acting_principal.as_str())
            || sealed.origin_site_id() != caller.origin_site_id
            || cap.item_ref.as_deref() != Some(subject.canonical_ref.as_str())
            || cap.root_raw_content_digest != subject.raw_content_digest
            || cap.effective_definition_digest.as_deref()
                != Some(sealed.effective_definition_digest().as_str())
            || !capability_binding_matches
        {
            anyhow::bail!("callback budget capability contradicts its exact admitted parent");
        }
        let accounting = state
            .accounting
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("present callback accounting scope lost its ledger"))?;
        let (site_id, epoch) = accounting.site_identity();
        if scope.budget_authority_site_id != site_id || scope.ledger_epoch != epoch {
            anyhow::bail!("callback accounting scope differs from original ledger site/epoch");
        }
        // Count lookup work against the wall-to-monotonic conversion rather
        // than starting a fresh relative duration after the reads complete.
        let started = lillux::time::MonotonicTimer::start();
        let observed_at_ms = lillux::time::timestamp_millis();
        let retained = accounting
            .execution_resource_budget_snapshot(&scope.execution_budget_id)?
            .ok_or_else(|| {
                anyhow::anyhow!("present callback scope lost its original resource budget")
            })?;
        let expected_limits = lillux::canonical_json(&serde_json::to_value(&limits.aggregate)?)?;
        if retained.limits_digest != lillux::sha256_hex(expected_limits.as_bytes()) {
            anyhow::bail!("callback aggregate limits differ from retained original budget");
        }
        let (root, _, root_capsule) = state
            .state_store
            .admitted_launch_capsule_with_coordinates(&retained.root_chain_id)?
            .ok_or_else(|| anyhow::anyhow!("original budget root has no retained CAS capsule"))?;
        let root_scope = root_capsule
            .accounting_scope
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("original budget CAS root has no accounting scope"))?;
        // Descendants may have their own directive account; the shared
        // execution account and its first birth must remain identical.
        if root != retained.root_chain_id
            || root_scope.budget_authority_site_id != scope.budget_authority_site_id
            || root_scope.ledger_epoch != scope.ledger_epoch
            || root_scope.execution_budget_id != scope.execution_budget_id
        {
            anyhow::bail!("original execution budget root differs from retained CAS authority");
        }
        let Some(deadline_at_ms) = retained.deadline_at_ms else {
            if limits.aggregate.duration_seconds != 0 {
                anyhow::bail!("bounded callback budget lost its original deadline");
            }
            return Ok(None);
        };
        handler
            .require_verified()
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        handler.validate_execution_authority(
            &auth.acting_principal,
            &auth.caller_scopes,
            &caller.current_site_id,
            &caller.origin_site_id,
        )?;
        let callback_expires_at = handler
            .original_execution_budget()
            .map(OriginalExecutionBudget::contact_expiry)
            .unwrap_or(cap.expires_at)
            .min(cap.expires_at)
            .min(auth.expires_at);
        let owner = if let Some(existing) = handler.original_execution_budget() {
            let owner = &existing.owner;
            if owner.scope.budget_authority_site_id != scope.budget_authority_site_id
                || owner.scope.ledger_epoch != scope.ledger_epoch
                || owner.scope.execution_budget_id != scope.execution_budget_id
                || owner.root_chain_id != retained.root_chain_id
                || owner.limits_digest != retained.limits_digest
                || owner.deadline_at_ms != deadline_at_ms
                || owner.principal != auth.acting_principal
                || owner.current_site_id != caller.current_site_id
                || owner.origin_site_id != caller.origin_site_id
            {
                anyhow::bail!("callback cannot replace its carried original budget owner");
            }
            Arc::clone(owner)
        } else {
            let remaining_ms =
                u64::try_from(deadline_at_ms.saturating_sub(observed_at_ms)).unwrap_or(0);
            let remaining =
                lillux::time::Duration::from_millis(remaining_ms).saturating_sub(started.elapsed());
            Arc::new(OriginalExecutionBudgetOwner {
                scope: scope.clone(),
                root_chain_id: retained.root_chain_id,
                limits_digest: retained.limits_digest,
                deadline_at_ms,
                principal: auth.acting_principal,
                current_site_id: caller.current_site_id,
                origin_site_id: caller.origin_site_id,
                expires_at: lillux::time::MonotonicDeadline::after(remaining)
                    .min(cap.expires_at)
                    .min(auth.expires_at),
            })
        };
        let budget = OriginalExecutionBudget {
            owner,
            allocation_scope: scope.clone(),
            callback_thread_id: cap.thread_id.clone(),
            callback_launch_owner: launch_owner.to_owned(),
            callback_invocation_id: cap.invocation_id,
            callback_expires_at,
        };
        if budget.remaining().is_zero() {
            anyhow::bail!("original execution budget expired before callback preparation");
        }
        Ok(Some(budget))
    }

    /// Resolve execution origin from authenticated handler authority only.
    pub fn execution_origin(&self, current_site_id: &str) -> String {
        self.authenticated_origin_site_id
            .as_ref()
            .filter(|_| self.verified)
            .cloned()
            .unwrap_or_else(|| current_site_id.to_string())
    }

    /// Prove that this transport-authenticated context is the exact authority
    /// represented by a sealed execution principal and site pair. Scope order
    /// is not authority; duplicate or reordered grants compare canonically.
    #[track_caller]
    pub fn validate_execution_authority(
        &self,
        principal: &str,
        scopes: &[String],
        current_site_id: &str,
        origin_site_id: &str,
    ) -> anyhow::Result<()> {
        if self.fingerprint != principal {
            anyhow::bail!("handler fingerprint differs from sealed execution principal");
        }
        let mut expected_scopes = scopes.to_vec();
        expected_scopes.sort();
        expected_scopes.dedup();
        let mut actual_scopes = self.scopes.clone();
        actual_scopes.sort();
        actual_scopes.dedup();
        if actual_scopes != expected_scopes {
            let only = |from: &[String], other: &[String]| {
                let held: Vec<&String> =
                    from.iter().filter(|scope| !other.contains(scope)).collect();
                format!(
                    "{} entries, first {:?}",
                    held.len(),
                    held.iter().take(6).collect::<Vec<_>>()
                )
            };
            anyhow::bail!(
                "handler scopes differ from sealed execution scopes (checked at {}; handler holds {} and the sealed set {}; only in the sealed set: {}; only in the handler: {})",
                std::panic::Location::caller(),
                actual_scopes.len(),
                expected_scopes.len(),
                only(&expected_scopes, &actual_scopes),
                only(&actual_scopes, &expected_scopes),
            );
        }
        if !self.verified && self.carries_verified_authority() {
            anyhow::bail!("unverified handler context carries authenticated execution authority");
        }
        if let Some(origin) = self.authenticated_origin_site_id.as_deref() {
            ryeos_node_runtime::identity::validate_canonical_site_id(origin)?;
        }
        if self.execution_origin(current_site_id) != origin_site_id {
            anyhow::bail!("handler origin differs from sealed execution origin");
        }
        Ok(())
    }

    /// Whether the context holds anything only a verified key earns: a key
    /// class, an origin, a grant authority, an identity, or a request fact
    /// other than the browser session its own minted grant states.
    fn carries_verified_authority(&self) -> bool {
        let unverified_facts = ryeos_node_runtime::condition::RequestFacts {
            browser_session: self.minted_session_grant.is_some(),
            ..Default::default()
        };
        self.authorized_key_class.is_some()
            || self.authenticated_origin_site_id.is_some()
            || self.authenticated_grant_authority.is_some()
            || self.identity.is_some()
            || self
                .caller_grant
                .as_ref()
                .is_some_and(|grant| !(self.arrived_without_a_key && is_keyless_role_grant(grant)))
            || self.facts != unverified_facts
    }

    /// Narrow only the capability vector while preserving the exact
    /// authenticated principal class and origin established at ingress.
    #[track_caller]
    pub fn narrowed_for_execution(
        &self,
        scopes: Vec<String>,
        current_site_id: &str,
        origin_site_id: &str,
    ) -> anyhow::Result<Self> {
        let mut narrowed = self.clone();
        narrowed.scopes = scopes;
        // Nested work holds the narrowed names alone: an entry of the
        // caller's grant at scope own, for named owners or narrowed to
        // resources is never handed on.
        narrowed.caller_grant = None;
        narrowed.arrived_without_a_key = false;
        narrowed.gate_grant = None;
        // A nested execution receives its own lifecycle root. The parent
        // service's append authority must never cross that boundary.
        narrowed.recorded_service_root_id = None;
        // The bounds belong to the service that was invoked, not to whatever
        // the nested execution runs.
        narrowed.service_limits = crate::service_registry::ServiceLimits::default();
        narrowed.service_media_types = None;
        // A seat reader belongs to the one call its seat made.
        narrowed.seat_reader = None;
        // Nested work is neither the request that launched it nor the
        // person's own act: the fact and the digest end here.
        narrowed.fresh_act = false;
        narrowed.root_fresh_act = None;
        narrowed.signed_request_digest = None;
        // A nested execution's own service calls are bound by the executor
        // from that execution's chain, never from this caller's.
        narrowed.invoking_chain_root = None;
        narrowed.validate_execution_authority(
            &narrowed.fingerprint,
            &narrowed.scopes,
            current_site_id,
            origin_site_id,
        )?;
        Ok(narrowed)
    }

    /// Anonymous context — no identity, no scopes, not verified.
    pub fn anonymous() -> Self {
        Self::default()
    }

    /// Returns true when a verified fingerprint is present.
    ///
    /// Unlike checking `!fingerprint.is_empty()`, this requires
    /// `verified == true`, so synthetic principals from anonymous routes
    /// are correctly excluded.
    pub fn is_present(&self) -> bool {
        self.verified && !self.fingerprint.is_empty()
    }

    /// Returns `Ok(())` when the caller is cryptographically verified.
    ///
    /// Use this as a guard at the top of handlers that read
    /// `fingerprint` or `scopes` directly (not through `require_owner`).
    /// Returns `HandlerError::BadRequest` with a clear message.
    pub fn require_verified(&self) -> Result<(), HandlerError> {
        if self.verified && !self.fingerprint.is_empty() {
            Ok(())
        } else {
            Err(HandlerError::BadRequest(
                "verified caller context required".to_string(),
            ))
        }
    }

    /// The identity this caller acts for in an owner check: the one
    /// admission stated (the signed verifier records it), else the one the
    /// caller's verified key acts for in `trust` (the node registry store) at
    /// this check. Every path that carries the acting key (a browser session,
    /// a local socket call, a callback, a sealed request rebuilt for a
    /// schedule or continuation) is judged by the same rule. A key that acts
    /// for no identity (retired, revoked, no registry) gives none.
    pub fn acting_identity(
        &self,
        trust: &ryeos_engine::trust::TrustStore,
    ) -> Option<ryeos_state::principal_id::PrincipalId> {
        if !self.verified {
            return None;
        }
        if let Some(identity) = &self.identity {
            return Some(identity.clone());
        }
        if self.fingerprint.is_empty() {
            return None;
        }
        trust
            .owner_for(&self.fingerprint)
            .ok()
            .map(|owner| owner.principal)
    }

    /// The identity this caller acts for, which a record it creates is owned
    /// by; refused, typed by cause, when it has none. An unverified caller is
    /// refused as unverified. A node that cannot resolve owners (no registry,
    /// damaged succession records) answers 503 with the resolver's code: the
    /// cause is the node's, not the caller's. A key the node resolves to no
    /// identity (retired or revoked, not a key, conflicting records) answers
    /// 403 with the resolver's code.
    pub fn require_acting_identity(
        &self,
        trust: &ryeos_engine::trust::TrustStore,
    ) -> Result<ryeos_state::principal_id::PrincipalId, HandlerError> {
        self.require_verified()?;
        if let Some(identity) = self.acting_identity(trust) {
            return Ok(identity);
        }
        acting_identity_of_key(trust, &self.fingerprint)
    }
}

/// The identity `key` acts for in `trust`, refused typed by cause: a node that
/// cannot resolve owners answers 503 with the resolver's code (the cause is
/// the node's), a key that acts for no identity (retired or revoked, not a
/// key, conflicting records) answers 403 with the resolver's code.
pub fn acting_identity_of_key(
    trust: &ryeos_engine::trust::TrustStore,
    key: &str,
) -> Result<ryeos_state::principal_id::PrincipalId, HandlerError> {
    trust
        .owner_for(key)
        .map(|owner| owner.principal)
        .map_err(|refusal| owner_refusal_answer(&refusal))
}

/// The typed answer for a key whose owner cannot be resolved: 503 when the
/// node cannot resolve owners at all or its succession records are damaged,
/// 403 for a key that acts for no identity.
pub fn owner_refusal_answer(refusal: &ryeos_engine::trust::OwnerRefusal) -> HandlerError {
    use ryeos_engine::trust::OwnerRefusal;
    let (code, status, message) = match refusal {
        OwnerRefusal::Unavailable => (
            "owner_resolution_unavailable",
            503,
            "this node cannot resolve which identity the calling key acts for",
        ),
        refusal @ OwnerRefusal::ChainCorrupt { .. } => (
            refusal.code(),
            503,
            "this node's succession records are damaged, so the calling key's identity cannot be resolved",
        ),
        refusal => (
            refusal.code(),
            403,
            "the calling key acts for no identity on this node",
        ),
    };
    crate::handler_error::typed_refusal(code, status, message)
}

impl HandlerContext {
    /// Returns true when the caller is verified and acts for `owner`, the
    /// identity that owns a stored record (`crate::record_owner`). A caller
    /// with no identity owns nothing, and a record with no owner is nobody's.
    pub fn is_owner(
        &self,
        trust: &ryeos_engine::trust::TrustStore,
        owner: Option<&ryeos_state::principal_id::PrincipalId>,
    ) -> bool {
        ryeos_runtime::grant_check::is_own(self.acting_identity(trust).as_ref(), owner)
    }

    /// Returns `Ok(())` when the caller is verified and acts for `owner`.
    ///
    /// Returns `HandlerError::NotFound` on miss (never 403) to avoid
    /// leaking resource existence to non-owners.
    pub fn require_owner(
        &self,
        trust: &ryeos_engine::trust::TrustStore,
        owner: Option<&ryeos_state::principal_id::PrincipalId>,
    ) -> Result<(), HandlerError> {
        if self.is_owner(trust, owner) {
            Ok(())
        } else {
            Err(HandlerError::NotFound)
        }
    }
}

/// Signed persistence fixture for the joined clock controls. This deliberately
/// bypasses engine root admission and executes no runtime: it tests actual
/// stores, retained CAS verification and ledger reads, never GPU qualification.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod budget_test_support {
    use super::*;
    use ryeos_state::objects::*;
    use std::collections::BTreeMap;

    pub struct Fixture {
        pub state: crate::state::AppState,
        pub context: HandlerContext,
        pub callback_token: String,
        pub thread_auth_token: String,
        pub thread_id: String,
        /// Owner of the accounting ledger behind `state`; it closes after
        /// the application and context drop their aliases.
        pub accounting_owner: crate::state_store::test_native::TestAccountingDb,
        /// Owner of the Store behind `state`. Fields drop in declaration
        /// order, so the application and context drop before it closes.
        pub store_owner: crate::state_store::test_native::TestStateStore,
    }

    pub fn build(
        root: &std::path::Path,
        callback_ttl: lillux::time::Duration,
    ) -> anyhow::Result<Fixture> {
        build_with_spend_limit(root, callback_ttl, None)
    }

    /// Actual-store financial fixture; the existing no-cap clock controls
    /// retain their original behavior. No executable root/GPU admission.
    pub fn build_with_spend_limit(
        root: &std::path::Path,
        callback_ttl: lillux::time::Duration,
        spend_limit: Option<ryeos_accounting::UsdNanos>,
    ) -> anyhow::Result<Fixture> {
        let (store_owner, mut state) = crate::state::test_support::build(root)?;
        let thread_id = "T-original-budget-fixture";
        let operator = ryeos_node_runtime::operator_identity::test_support::load_operator(
            &state.config.app_root,
        )?;
        let principal = operator.principal_id();
        let site = state.threads.site_id().to_string();
        let context = HandlerContext::new_with_authority(
            principal.clone(),
            Vec::new(),
            true,
            Some(ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::LocalClient),
            None,
        );
        let accounting_owner = crate::state_store::test_native::TestAccountingDb::open(
            &root.join("budget-fixture-ledger"),
        )?;
        let accounting = accounting_owner.shared();
        accounting.create_execution_account_prepared(
            "B-original-fixture",
            thread_id,
            spend_limit,
        )?;
        let limits = ryeos_engine::launch_envelope_types::HardLimits {
            spend_usd: spend_limit.unwrap_or(ryeos_accounting::UsdNanos::ZERO),
            aggregate: ryeos_engine::launch_envelope_types::AggregateExecutionLimits {
                duration_seconds: 60,
                worker_executions: 1,
                provider_contacts: 1,
            },
            ..Default::default()
        };
        accounting.ensure_execution_resource_budget("B-original-fixture", &limits.aggregate)?;
        let (budget_authority_site_id, ledger_epoch) = accounting.site_identity();
        let scope = AdmittedAccountingScope {
            budget_authority_site_id,
            ledger_epoch,
            execution_budget_id: "B-original-fixture".into(),
            directive_budget_id: None,
        };
        state.accounting = Some(accounting);
        let pinned = ExecutionProjectAuthority::pinned(
            "project:budget-fixture".into(),
            None,
            "b".repeat(64),
            PinnedProjectRealization::ReadOnly,
            EnvironmentAuthority::None,
            Vec::new(),
        )?;
        let mut metadata = crate::state_store::external_fixture_launch_metadata(
            pinned,
            serde_json::json!({"binding_records":{}}),
            serde_json::json!({}),
        );
        let project = ExecutionProjectAuthority::PROJECTLESS;
        let mut sealed = serde_json::to_value(metadata.sealed_root_request.as_ref().unwrap())?;
        sealed["current_site_id"] = serde_json::json!(site);
        sealed["origin_site_id"] = serde_json::json!(site);
        sealed["handler_context"] = serde_json::to_value(&context)?;
        sealed["requested_by"] = serde_json::json!(principal);
        sealed["planning_principal"]["fingerprint"] = serde_json::json!(principal);
        sealed["project_authority"] = serde_json::to_value(&project)?;
        sealed["project_context"] =
            serde_json::to_value(ryeos_engine::contracts::ProjectContext::None)?;
        let subject_authority =
            serde_json::to_value(ryeos_engine::contracts::SubjectResolutionAuthority::Projectless)?;
        sealed["project_binding_subject_authority"] = subject_authority.clone();
        sealed["resolution_subject_authority"] = subject_authority.clone();
        sealed["verified_subject"]["subject_resolution_authority"] = subject_authority;
        let AdmittedLaunchArtifactIdentity::ManagedRuntime {
            runtime_content_hash,
            runtime_signer_fingerprint,
            runtime_ref,
            ..
        } = metadata.admitted_artifact_identity.as_ref().unwrap()
        else {
            unreachable!()
        };
        sealed["executor_route"]["runtime_content_hash"] = serde_json::json!(runtime_content_hash);
        sealed["executor_route"]["runtime_signer_fingerprint"] =
            serde_json::json!(runtime_signer_fingerprint);
        let contract_ref = runtime_ref.clone();
        let contract_digest = runtime_content_hash.clone();
        metadata.sealed_root_request = Some(serde_json::from_value(sealed)?);
        metadata.admitted_project_authority = Some(project.clone());
        metadata.accounting_scope = Some(scope.clone());
        let resume = metadata.resume_context.as_mut().unwrap();
        resume.current_site_id = site.clone();
        resume.origin_site_id = site.clone();
        resume.project_authority = project.clone();
        resume.project_context = ryeos_engine::contracts::ProjectContext::None;
        resume.original_snapshot_hash = None;
        resume.requested_by = ryeos_engine::contracts::EffectivePrincipal::Local(
            ryeos_engine::contracts::Principal {
                fingerprint: principal.clone(),
                scopes: Vec::new(),
            },
        );
        let provisional = metadata.admitted_launch_capsule()?.unwrap();
        let authority = provisional.launch_authority();
        let substrate = crate::execution_identity_probe::boot_node_execution_identity(
            &state.state_store,
            &state.identity,
            &crate::build_info::get(),
        )?;
        let realization = AdmittedExecutionRealization {
            schema: EXECUTION_REALIZATION_SCHEMA_VERSION,
            kind: ADMITTED_EXECUTION_REALIZATION_KIND.into(),
            substrate_identity_hash: substrate.identity_hash.clone(),
            substrate_attestation_hash: substrate.attestation_hash.clone(),
            launch_authority_digest: authority.digest()?,
            effective_definition_digest: provisional.exact_program["effective_definition_digest"]
                .as_str()
                .unwrap()
                .into(),
            artifact_identity_digest: authority.artifact_identity_digest()?,
            execution_closure_digest: authority.execution_closure_digest()?,
            contract_ref,
            contract_digest,
            components: Vec::new(),
            properties: BTreeMap::new(),
        };
        let cas = state.state_store.pinned_state_authority()?.cas_store()?;
        metadata.execution_realization_hash = Some(cas.store_object(&realization.to_value()?)?);
        let sealed = metadata.sealed_root_request.as_ref().unwrap();
        let record = crate::state_store::NewThreadRecord {
            thread_id: thread_id.into(),
            chain_root_id: thread_id.into(),
            kind: "graph_run".into(),
            item_ref: sealed.item_ref().into(),
            executor_ref: sealed.executor_ref().into(),
            launch_mode: "detached".into(),
            current_site_id: site.clone(),
            origin_site_id: site.clone(),
            upstream_thread_id: None,
            requested_by: Some(principal.clone()),
            backend_kind: None,
            project_root: None,
            project_authority: project.clone(),
            base_project_snapshot_hash: None,
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy: Some(sealed.captured_history_policy().clone()),
            owner: Some(crate::state_store::fixture_owner()),
        };
        state
            .state_store
            .create_root_thread_for_test_with_launch_metadata(&record, &metadata)?;
        let claim = state.state_store.claim_thread_launch(
            thread_id,
            "budget-fixture-claim",
            "daemon:budget-fixture",
        )?;
        anyhow::ensure!(claim == crate::runtime_db::LaunchClaimOutcome::Claimed);
        let launch_owner = state
            .state_store
            .get_launch_claim(thread_id)?
            .ok_or_else(|| anyhow::anyhow!("budget fixture lost its original launch claim"))?
            .claimed_by;
        let workspace = root.join("budget-fixture-workspace");
        std::fs::create_dir_all(&workspace)?;
        let provenance = crate::execution_provenance::ExecutionProvenance::root_projectless(
            workspace.clone(),
            state.engine.clone(),
            Arc::new(crate::temp_dir_guard::TempDirGuard::new(workspace)),
            project,
        )?;
        let subject = sealed.admitted_program_subject()?;
        let cap = state.callback_tokens.generate_with_context(
            thread_id,
            root.to_path_buf(),
            callback_ttl,
            Vec::new(),
            provenance,
            None,
            Some(subject.canonical_ref),
            subject.raw_content_digest,
            Some(sealed.effective_definition_digest().to_string()),
            serde_json::to_value(limits)?,
            0,
            ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
        );
        anyhow::ensure!(
            state
                .callback_tokens
                .set_launch_owner(&cap.token, launch_owner)
        );
        anyhow::ensure!(
            state
                .callback_tokens
                .set_accounting_scope(&cap.token, scope)
        );
        let auth = state.thread_auth.mint(
            thread_id,
            principal,
            Vec::new(),
            Some(context),
            &site,
            &site,
            callback_ttl,
        )?;
        let budget = HandlerContext::budget_from_verified_callback(
            &state,
            &cap.token,
            &auth.token,
            thread_id,
        )?;
        let context = auth
            .handler_context()
            .unwrap()
            .clone()
            .with_original_execution_budget(budget)?;
        Ok(Fixture {
            state,
            context,
            callback_token: cap.token,
            thread_auth_token: auth.token,
            thread_id: thread_id.into(),
            accounting_owner,
            store_owner,
        })
    }

    /// Derive a narrower real callback scope while preserving the original
    /// clock Arc. This records an actual separate audit root/capsule and uses
    /// the real callback and thread-auth stores; no raw budget constructor.
    pub fn derive_directive_callback_for_test(
        fixture: &Fixture,
        directive: &str,
        limit: ryeos_accounting::UsdNanos,
    ) -> anyhow::Result<OriginalExecutionBudget> {
        use anyhow::Context as _;
        let state = &fixture.state;
        let parent = fixture
            .context
            .original_execution_budget()
            .context("actual original budget absent")?;
        let original_remaining = parent.remaining();
        let accounting = state.accounting.as_ref().context("actual ledger absent")?;
        let mut scope = parent.precontact_binding().scope.clone();
        anyhow::ensure!(
            scope.directive_budget_id.is_none(),
            "test parent must have no directive"
        );
        accounting.create_directive_account_prepared(
            &scope.execution_budget_id,
            directive,
            Some(limit),
        )?;
        accounting.activate_account(&scope.execution_budget_id, "directive_item", directive)?;
        scope.directive_budget_id = Some(directive.to_owned());
        let mut metadata = state
            .state_store
            .get_launch_metadata(&fixture.thread_id)?
            .context("actual root metadata absent")?
            .with_accounting_scope(scope.clone());
        let provisional = metadata
            .admitted_launch_capsule()?
            .context("actual child capsule absent")?;
        let authority = state.state_store.pinned_state_authority()?;
        let cas = authority.cas_store()?;
        let mut realization = crate::execution_realization::load_realization(
            state,
            metadata
                .execution_realization_hash
                .as_deref()
                .context("actual node realization absent")?,
        )?;
        realization.launch_authority_digest = provisional.launch_authority().digest()?;
        metadata.execution_realization_hash = Some(cas.store_object(&realization.to_value()?)?);
        let sealed = metadata
            .sealed_root_request
            .as_ref()
            .context("actual sealed subject absent")?;
        let thread_id = "T-original-budget-directive-fixture";
        let site = state.threads.site_id();
        let record = crate::state_store::NewThreadRecord {
            thread_id: thread_id.into(),
            chain_root_id: thread_id.into(),
            kind: "graph_run".into(),
            item_ref: sealed.item_ref().into(),
            executor_ref: sealed.executor_ref().into(),
            launch_mode: "detached".into(),
            current_site_id: site.into(),
            origin_site_id: site.into(),
            upstream_thread_id: None,
            requested_by: Some(fixture.context.fingerprint.clone()),
            backend_kind: None,
            project_root: None,
            project_authority: ExecutionProjectAuthority::PROJECTLESS,
            base_project_snapshot_hash: None,
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy: Some(sealed.captured_history_policy().clone()),
            owner: None,
        };
        state
            .state_store
            .create_root_thread_for_test_with_launch_metadata(&record, &metadata)?;
        anyhow::ensure!(
            state.state_store.claim_thread_launch(
                thread_id,
                "directive-fixture-claim",
                "daemon:directive-fixture"
            )? == crate::runtime_db::LaunchClaimOutcome::Claimed
        );
        let launch_owner = state
            .state_store
            .get_launch_claim(thread_id)?
            .context("actual directive claim absent")?
            .claimed_by;
        let original = state
            .callback_tokens
            .validate_token_and_thread(&fixture.callback_token, &fixture.thread_id)?;
        let cap = state.callback_tokens.generate_with_context(
            thread_id,
            original.project_path.clone(),
            lillux::time::Duration::from_secs(60),
            original.effective_caps.clone(),
            original.provenance.clone(),
            original.effective_bundle_id.clone(),
            original.item_ref.clone(),
            original.root_raw_content_digest.clone(),
            original.effective_definition_digest.clone(),
            original.hard_limits.clone(),
            original.depth,
            original.thread_ceiling,
        );
        anyhow::ensure!(
            state
                .callback_tokens
                .set_launch_owner(&cap.token, launch_owner)
        );
        anyhow::ensure!(
            state
                .callback_tokens
                .set_accounting_scope(&cap.token, scope.clone())
        );
        let auth = state.thread_auth.mint(
            thread_id,
            fixture.context.fingerprint.clone(),
            original.effective_caps.clone(),
            Some(fixture.context.clone()),
            site,
            site,
            lillux::time::Duration::from_secs(60),
        )?;
        let budget = HandlerContext::budget_from_verified_callback(
            state,
            &cap.token,
            &auth.token,
            thread_id,
        )?
        .context("actual directive callback budget absent")?;
        anyhow::ensure!(
            Arc::ptr_eq(&parent.owner, &budget.owner),
            "directive callback renewed original clock owner"
        );
        anyhow::ensure!(
            budget.precontact_binding().scope == &scope,
            "directive callback lost exact allocation scope"
        );
        anyhow::ensure!(
            budget.remaining() <= original_remaining,
            "directive callback renewed original expiry"
        );
        Ok(budget)
    }
}

/// Whether `grant` is what a caller with no key holds: no identity, and every
/// entry from a role (the node's no-key role, read live by the `none`
/// verifier). It is the one grant an unverified context may carry; it names
/// no owner, so it earns nothing a verified key does.
fn is_keyless_role_grant(grant: &ryeos_runtime::grant_check::CallerGrant) -> bool {
    grant.identity.is_none()
        && grant.entries.iter().all(|entry| {
            matches!(
                entry.source,
                ryeos_runtime::grant_check::EntrySource::Role { .. }
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> String {
        format!("fp:{}", "a".repeat(64))
    }

    fn identity(digit: char) -> ryeos_state::principal_id::PrincipalId {
        format!("pid:v1:{}", digit.to_string().repeat(64))
            .parse()
            .unwrap()
    }

    /// Own compares identities: any verified key of the owning identity owns,
    /// whatever key created the record; a key of another identity, a key with
    /// no identity, an unverified caller and a record with no owner do not.
    #[test]
    fn own_is_judged_by_identity_not_by_key() {
        let owner = identity('a');
        let first_key = HandlerContext::new(key(), vec![], true).with_identity(Some(owner.clone()));
        let second_key = HandlerContext::new(format!("fp:{}", "b".repeat(64)), vec![], true)
            .with_identity(Some(owner.clone()));
        assert!(first_key.is_owner(&ryeos_engine::trust::TrustStore::empty(), Some(&owner)));
        assert!(
            second_key
                .require_owner(&ryeos_engine::trust::TrustStore::empty(), Some(&owner))
                .is_ok()
        );

        let other = HandlerContext::new(key(), vec![], true).with_identity(Some(identity('c')));
        assert!(matches!(
            other.require_owner(&ryeos_engine::trust::TrustStore::empty(), Some(&owner)),
            Err(HandlerError::NotFound)
        ));
        let no_identity = HandlerContext::new(key(), vec![], true);
        assert!(!no_identity.is_owner(&ryeos_engine::trust::TrustStore::empty(), Some(&owner)));
        let unverified =
            HandlerContext::new(key(), vec![], false).with_identity(Some(owner.clone()));
        assert!(!unverified.is_owner(&ryeos_engine::trust::TrustStore::empty(), Some(&owner)));
        assert!(!first_key.is_owner(&ryeos_engine::trust::TrustStore::empty(), None));
        assert!(!no_identity.is_owner(&ryeos_engine::trust::TrustStore::empty(), None));
    }

    /// A caller whose path stated no identity (a browser session, a local
    /// socket call, a callback, a rebuilt sealed request) is judged by the
    /// identity its verified key acts for at the check: one rule for every
    /// path. A stated identity is used as stated.
    #[test]
    fn a_key_caller_without_a_stated_identity_owns_by_its_keys_identity() {
        let trust = ryeos_engine::trust::TrustStore::empty().with_succession_chain(&[]);
        let owner = trust.owner_for(&key()).unwrap().principal;
        let caller = HandlerContext::new(key(), vec![], true);
        assert_eq!(caller.acting_identity(&trust), Some(owner.clone()));
        assert!(caller.is_owner(&trust, Some(&owner)));
        let other = HandlerContext::new(format!("fp:{}", "b".repeat(64)), vec![], true);
        assert!(!other.is_owner(&trust, Some(&owner)));
        let unverified = HandlerContext::new(key(), vec![], false);
        assert!(!unverified.is_owner(&trust, Some(&owner)));
        let stated = HandlerContext::new(key(), vec![], true).with_identity(Some(identity('c')));
        assert!(!stated.is_owner(&trust, Some(&owner)));
    }

    /// The acting identity is refused by cause: unverified as unverified, a
    /// node that cannot resolve owners as the node's (503), a key with no
    /// identity as the caller's (403).
    #[test]
    fn a_missing_acting_identity_is_refused_by_its_cause() {
        let trust = ryeos_engine::trust::TrustStore::empty().with_succession_chain(&[]);
        let caller = HandlerContext::new(key(), vec![], true);
        assert_eq!(
            caller.require_acting_identity(&trust).unwrap(),
            trust.owner_for(&key()).unwrap().principal
        );

        let unverified = HandlerContext::new(key(), vec![], false);
        assert!(matches!(
            unverified.require_acting_identity(&trust),
            Err(HandlerError::BadRequest(_))
        ));

        let no_registry = ryeos_engine::trust::TrustStore::empty();
        match caller.require_acting_identity(&no_registry) {
            Err(HandlerError::Structured { code, status, .. }) => {
                assert_eq!(code, "owner_resolution_unavailable");
                assert_eq!(status, 503);
            }
            other => panic!("expected a node refusal, got {other:?}"),
        }

        let not_a_key = HandlerContext::new("user:someone".to_owned(), vec![], true);
        match not_a_key.require_acting_identity(&trust) {
            Err(HandlerError::Structured { code, status, .. }) => {
                assert_eq!(code, "owner_not_a_key_fingerprint");
                assert_eq!(status, 403);
            }
            other => panic!("expected a caller refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_key_principal_reads_threads_as_its_key() {
        let ctx = HandlerContext::new(key(), vec![], true);
        assert_eq!(
            ctx.thread_reader(),
            Some(crate::seat_authority::ThreadReader::for_signed_key(&key()))
        );
        let bare = HandlerContext::new("a".repeat(64), vec![], true);
        assert_eq!(
            bare.thread_reader(),
            Some(crate::seat_authority::ThreadReader::for_signed_key(&key()))
        );
        assert!(!ctx.has_seat_reader());
    }

    #[test]
    fn an_uppercase_key_principal_reads_no_thread() {
        let upper = "A".repeat(64);
        for fingerprint in [upper.clone(), format!("fp:{upper}")] {
            let ctx = HandlerContext::new(fingerprint, vec![], true);
            assert_eq!(ctx.thread_reader(), None, "{}", ctx.fingerprint);
        }
    }

    #[test]
    fn a_browser_session_comes_from_the_minted_grant_alone() {
        let lookalike = HandlerContext::new("session:abc".into(), vec![], false)
            .with_request_facts(ryeos_node_runtime::condition::RequestFacts {
                browser_session: true,
                ..Default::default()
            });
        assert_eq!(lookalike.browser_session_id(), None);
        assert!(!lookalike.facts.browser_session);
        let verified = HandlerContext::new("session:abc".into(), vec![], true)
            .with_request_facts(Default::default());
        assert_eq!(verified.browser_session_id(), None);
        assert!(!verified.facts.browser_session);

        let grant = MintedSessionGrant {
            session_id: "abc".into(),
            granted_caps: vec![],
        };
        let session = HandlerContext::new("anything".into(), vec![], false)
            .with_minted_session_grant(Some(grant))
            .with_request_facts(Default::default());
        assert_eq!(session.browser_session_id(), Some("abc"));
        assert!(session.facts.browser_session);
    }

    #[test]
    fn a_session_or_unverified_principal_reads_no_thread() {
        for ctx in [
            HandlerContext::new("session:abc".into(), vec![], true),
            HandlerContext::new(format!("session:{}", "a".repeat(64)), vec![], true),
            HandlerContext::new("operator".into(), vec![], true),
            HandlerContext::new(key(), vec![], false),
            HandlerContext::anonymous(),
        ] {
            assert_eq!(ctx.thread_reader(), None, "{}", ctx.fingerprint);
        }
    }

    #[test]
    fn a_seat_reader_answers_for_the_call_and_never_survives_narrowing() {
        let seat = crate::seat_authority::ThreadReader::for_sealed_seat(
            &key(),
            false,
            &ryeos_state::project_identity::LogicalProject::Absent(
                ryeos_state::project_identity::LogicalProjectAbsence::NotStated,
            ),
            false,
        );
        let ctx =
            HandlerContext::new(key(), vec!["cap".into()], true).with_seat_reader(seat.clone());
        assert!(ctx.has_seat_reader());
        assert_eq!(ctx.thread_reader(), Some(seat));
        let nested = ctx
            .narrowed_for_execution(vec!["cap".into()], "site:a", "site:a")
            .unwrap();
        assert!(!nested.has_seat_reader());
        let serialized = serde_json::to_value(&ctx).unwrap();
        assert!(serialized.get("seat_reader").is_none());
    }

    #[test]
    fn a_request_cannot_supply_the_invoking_chain_root() {
        let base = serde_json::to_value(HandlerContext::new("fp".into(), vec!["cap".into()], true))
            .unwrap();
        assert!(
            base.get("invoking_chain_root").is_none(),
            "the invoking chain root is never serialized"
        );
        let mut supplied = base.clone();
        supplied["invoking_chain_root"] = serde_json::json!("T-forged");
        assert!(
            serde_json::from_value::<HandlerContext>(supplied).is_err(),
            "a context deserialized from request JSON refuses the field"
        );
        let decoded = serde_json::from_value::<HandlerContext>(base).unwrap();
        assert_eq!(decoded.invoking_chain_root(), None);

        let dispatched = decoded.with_invoking_chain_root(Some("T-graph".into()));
        assert_eq!(dispatched.invoking_chain_root(), Some("T-graph"));
        assert!(
            serde_json::to_value(&dispatched)
                .unwrap()
                .get("invoking_chain_root")
                .is_none()
        );
        let narrowed = dispatched
            .narrowed_for_execution(vec!["cap".into()], "site:a", "site:a")
            .unwrap();
        assert_eq!(
            narrowed.invoking_chain_root(),
            None,
            "a nested execution never inherits its caller's chain root"
        );
    }

    #[test]
    fn a_service_calls_launch_origin_survives_narrowing_for_a_nested_launch() {
        let direct = HandlerContext::new("fp".into(), vec!["cap".into()], true);
        assert_eq!(direct.launch_origin_chain(), None);
        let from_inside = direct.with_launch_origin_chain(Some("T-session".into()));
        let narrowed = from_inside
            .narrowed_for_execution(vec!["cap".into()], "site:a", "site:a")
            .unwrap();
        assert_eq!(narrowed.launch_origin_chain(), Some("T-session"));
        assert_eq!(
            narrowed.recorded_service_root_id(),
            None,
            "the service's own root never crosses, its origin does"
        );
    }

    #[test]
    fn a_scope_mismatch_names_the_entries_that_differ() {
        let context = HandlerContext::new("fp:caller".into(), vec!["*".into(), "a".into()], true);
        let refusal = context
            .validate_execution_authority(
                "fp:caller",
                &["a".into(), "b".into()],
                "site:a",
                "site:a",
            )
            .unwrap_err()
            .to_string();
        assert!(
            refusal.contains("handler holds 2 and the sealed set 2"),
            "{refusal}"
        );
        assert!(
            refusal.contains("only in the sealed set: 1 entries, first [\"b\"]"),
            "{refusal}"
        );
        assert!(
            refusal.contains("only in the handler: 1 entries, first [\"*\"]"),
            "{refusal}"
        );
    }

    #[test]
    fn an_unverified_context_carries_no_authority() {
        let bare = HandlerContext::new("fp:caller".into(), vec!["cap".into()], false);
        assert!(
            bare.validate_execution_authority("fp:caller", &["cap".into()], "site:a", "site:a")
                .is_ok()
        );

        let session = HandlerContext::new("session:abc".into(), vec![], false)
            .with_minted_session_grant(Some(MintedSessionGrant {
                session_id: "abc".into(),
                granted_caps: vec![],
            }));
        assert!(session.facts.browser_session);
        assert!(
            session
                .validate_execution_authority("session:abc", &[], "site:a", "site:a")
                .is_ok()
        );

        let mut with_identity = bare.clone();
        with_identity.identity = Some(format!("pid:v1:{}", "ab".repeat(32)).parse().unwrap());
        let mut with_class = bare.clone();
        with_class.authorized_key_class =
            Some(ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::LocalClient);
        // A keyless caller's grant (no identity, every entry from a role) is
        // the one grant an unverified context may carry.
        let entry = |source| ryeos_runtime::grant_check::GrantEntry {
            capability: "cap".into(),
            scope: ryeos_runtime::grant_check::Scope::Any,
            resources: None,
            conditions: ryeos_runtime::grant_check::Judged::Met,
            source,
        };
        let role = || ryeos_runtime::grant_check::EntrySource::Role {
            name: "no-key".into(),
        };
        let mut keyless = bare.clone().arriving_without_a_key();
        keyless.caller_grant = Some(ryeos_runtime::grant_check::CallerGrant {
            identity: None,
            entries: vec![entry(role())],
        });
        assert!(
            keyless
                .validate_execution_authority("fp:caller", &["cap".into()], "site:a", "site:a")
                .is_ok()
        );
        // The same shape of grant from another role, on a context the
        // keyless verifier did not make, is refused: only the origin mark
        // lets an unverified context carry a grant.
        let mut unmarked = bare.clone();
        unmarked.caller_grant = Some(ryeos_runtime::grant_check::CallerGrant {
            identity: None,
            entries: vec![entry(ryeos_runtime::grant_check::EntrySource::Role {
                name: "full".into(),
            })],
        });
        assert!(
            unmarked
                .validate_execution_authority("fp:caller", &["cap".into()], "site:a", "site:a")
                .is_err()
        );
        // A session context cannot take the mark.
        assert!(
            !session
                .clone()
                .arriving_without_a_key()
                .arrived_without_a_key
        );
        let mut with_grant = bare.clone();
        with_grant.caller_grant = Some(ryeos_runtime::grant_check::CallerGrant {
            identity: None,
            entries: vec![
                entry(role()),
                entry(ryeos_runtime::grant_check::EntrySource::Direct),
            ],
        });
        let mut with_owned_grant = bare.clone();
        with_owned_grant.caller_grant = Some(ryeos_runtime::grant_check::CallerGrant {
            identity: Some(format!("pid:v1:{}", "cd".repeat(32)).parse().unwrap()),
            entries: vec![entry(role())],
        });
        let mut planted = vec![with_identity, with_class, with_grant, with_owned_grant];
        let facts: [fn(&mut ryeos_node_runtime::condition::RequestFacts); 7] = [
            |facts| facts.local_socket = true,
            |facts| facts.origin_site = Some("site:other".into()),
            |facts| facts.browser_session = true,
            |facts| facts.forwarded_by = Some("ab".repeat(32)),
            |facts| facts.delegation = true,
            |facts| {
                facts.custody = Some((
                    ryeos_node_runtime::condition::KeyCustody::NodeVolumeFile,
                    ryeos_node_runtime::condition::CustodyProof::FoundByNode,
                ))
            },
            |facts| facts.algorithm = Some("ed25519".into()),
        ];
        for plant in facts {
            let mut context = bare.clone();
            plant(&mut context.facts);
            planted.push(context);
        }
        for context in planted {
            assert!(
                context
                    .validate_execution_authority("fp:caller", &["cap".into()], "site:a", "site:a")
                    .is_err()
            );
        }
    }

    #[test]
    fn verified_remote_origin_is_authoritative() {
        let context = HandlerContext::new_with_origin(
            "fp:remote".to_string(),
            Vec::new(),
            true,
            Some("site:remote".to_string()),
        );
        assert_eq!(context.execution_origin("site:local"), "site:remote");
    }

    #[test]
    fn unverified_origin_claim_is_ignored() {
        let context = HandlerContext::new_with_origin(
            "fp:synthetic".to_string(),
            Vec::new(),
            false,
            Some("site:spoofed".to_string()),
        );
        assert_eq!(context.execution_origin("site:local"), "site:local");
    }

    #[test]
    fn original_budget_authority_requires_actual_stores_cas_and_ledger() {
        let directory = tempfile::tempdir().unwrap();
        let fixture =
            budget_test_support::build(directory.path(), lillux::time::Duration::from_secs(5))
                .unwrap();
        // The same finite parent may legitimately dispatch internal Tool or
        // Graph work without a transport-authenticated handler boundary.
        for context in [
            None,
            Some(HandlerContext::new(
                fixture.context.fingerprint.clone(),
                Vec::new(),
                false,
            )),
        ] {
            let internal = fixture
                .state
                .thread_auth
                .mint(
                    &fixture.thread_id,
                    fixture.context.fingerprint.clone(),
                    Vec::new(),
                    context,
                    fixture.state.threads.site_id(),
                    fixture.state.threads.site_id(),
                    lillux::time::Duration::from_secs(5),
                )
                .unwrap();
            let budget = HandlerContext::budget_from_verified_callback(
                &fixture.state,
                &fixture.callback_token,
                &internal.token,
                &fixture.thread_id,
            )
            .unwrap();
            assert!(budget.is_none());
            let prepared_context = internal
                .narrowed_handler_context(
                    Vec::new(),
                    fixture.state.threads.site_id(),
                    fixture.state.threads.site_id(),
                )
                .unwrap()
                .map(|context| context.with_original_execution_budget(budget))
                .transpose()
                .unwrap();
            assert!(
                !prepared_context
                    .as_ref()
                    .is_some_and(HandlerContext::is_present)
            );
            assert!(
                prepared_context
                    .as_ref()
                    .and_then(HandlerContext::original_execution_budget)
                    .is_none()
            );
        }
        let original_cap = fixture
            .state
            .callback_tokens
            .validate_token_and_thread(&fixture.callback_token, &fixture.thread_id)
            .unwrap();
        // Persistence/store proof only: this fixture intentionally bypasses
        // actual worker/session admission. The real issuer already admits the
        // intersection and stores it before exposing the callback bearer.
        let (_, _, root_capsule) = fixture
            .state
            .state_store
            .admitted_launch_capsule_with_coordinates(&fixture.thread_id)
            .unwrap()
            .unwrap();
        let delegated_caps = vec!["ryeos.execute.tool.project/check".to_owned()];
        assert_ne!(delegated_caps, root_capsule.effective_caps);
        let execution = ryeos_runtime::workload_client::WorkloadClientExecutionCeiling {
            item_ref: "tool:project/check".into(),
            ref_bindings: std::collections::BTreeMap::new(),
            calls: vec![ryeos_runtime::workload_client::WorkloadClientCallCeiling::Default],
            effect_classes: vec!["live".into()],
            workspace_access:
                ryeos_engine::kind_registry::WorkspaceAccess::ImmutableCurrentGeneration,
            detached: false,
            collect: false,
        };
        let grant = crate::callback_token::AdmittedWorkloadClientGrant {
            schema: crate::callback_token::AdmittedWorkloadClientGrant::SCHEMA,
            protocol: ryeos_runtime::workload_client::WORKLOAD_CLIENT_PROTOCOL.into(),
            chain_root_id: fixture.thread_id.clone(),
            placement_thread_id: fixture.thread_id.clone(),
            owner_principal: fixture.context.fingerprint.clone(),
            origin_site_id: fixture.state.threads.site_id().into(),
            worker_instance_id: "worker-budget-storage-fixture".into(),
            worker_boot_epoch: 1,
            worker_boot_identity_hash: "b".repeat(64),
            root_launch_capsule_hash: root_capsule.content_hash().unwrap(),
            session_capsule_hash: "d".repeat(64),
            project_authority_digest: "e".repeat(64),
            request_digest: "f".repeat(64),
            caller_scope_digest: "1".repeat(64),
            operator_grant_digest: "2".repeat(64),
            root_delegation_digest: "3".repeat(64),
            node_policy_generation_digest: "4".repeat(64),
            ingresses: vec![ryeos_runtime::workload_client::WorkloadClientIngress::Cli],
            execution_presentation: serde_json::json!([{
                "authority": ryeos_runtime::workload_client::execution_ceiling_presentation(&execution)
            }]),
            executions: vec![execution],
            execution_product_selections: std::collections::BTreeMap::new(),
            effective_caps: delegated_caps.clone(),
            max_in_flight: 1,
            max_invocations_per_boot: 1,
            max_lifetime_seconds: 5,
            max_request_bytes: 4096,
            max_collect_result_bytes: 4096,
        };
        let delegated_budget =
            |stored_grant: Option<crate::callback_token::AdmittedWorkloadClientGrant>,
             cap_scopes: Vec<String>,
             auth_scopes: Vec<String>| {
                let callback = fixture.state.callback_tokens.generate_with_context(
                    &fixture.thread_id,
                    original_cap.project_path.clone(),
                    lillux::time::Duration::from_secs(5),
                    cap_scopes,
                    original_cap.provenance.clone(),
                    original_cap.effective_bundle_id.clone(),
                    original_cap.item_ref.clone(),
                    original_cap.root_raw_content_digest.clone(),
                    original_cap.effective_definition_digest.clone(),
                    original_cap.hard_limits.clone(),
                    original_cap.depth,
                    original_cap.thread_ceiling,
                );
                assert!(fixture.state.callback_tokens.set_launch_owner(
                    &callback.token,
                    original_cap.launch_owner.as_ref().unwrap().clone(),
                ));
                assert!(fixture.state.callback_tokens.set_accounting_scope(
                    &callback.token,
                    original_cap.accounting_scope.clone().unwrap()
                ));
                if let Some(grant) = stored_grant {
                    assert!(
                        fixture
                            .state
                            .callback_tokens
                            .set_workload_client_grant(&callback.token, grant)
                            .unwrap()
                    );
                }
                let narrowed = fixture
                    .context
                    .narrowed_for_execution(
                        auth_scopes.clone(),
                        fixture.state.threads.site_id(),
                        fixture.state.threads.site_id(),
                    )
                    .unwrap();
                let auth = fixture
                    .state
                    .thread_auth
                    .mint(
                        &fixture.thread_id,
                        fixture.context.fingerprint.clone(),
                        auth_scopes,
                        Some(narrowed),
                        fixture.state.threads.site_id(),
                        fixture.state.threads.site_id(),
                        lillux::time::Duration::from_secs(5),
                    )
                    .unwrap();
                HandlerContext::budget_from_verified_callback(
                    &fixture.state,
                    &callback.token,
                    &auth.token,
                    &fixture.thread_id,
                )
            };
        let before_delegation = fixture
            .context
            .original_execution_budget()
            .unwrap()
            .remaining();
        let delegated = delegated_budget(
            Some(grant.clone()),
            delegated_caps.clone(),
            delegated_caps.clone(),
        )
        .unwrap()
        .unwrap();
        assert!(Arc::ptr_eq(
            &delegated.owner,
            &fixture.context.original_execution_budget().unwrap().owner
        ));
        assert!(delegated.remaining() <= before_delegation);
        let wrong_caps = vec!["ryeos.execute.tool.project/other".to_owned()];
        assert!(delegated_budget(None, delegated_caps.clone(), delegated_caps.clone()).is_err());
        assert!(
            delegated_budget(
                Some(grant.clone()),
                wrong_caps.clone(),
                delegated_caps.clone()
            )
            .is_err()
        );
        assert!(delegated_budget(Some(grant.clone()), delegated_caps.clone(), wrong_caps).is_err());
        for dimension in 0..5 {
            let mut wrong = grant.clone();
            match dimension {
                0 => wrong.root_launch_capsule_hash = "0".repeat(64),
                1 => wrong.owner_principal = format!("fp:{}", "0".repeat(64)),
                2 => wrong.origin_site_id = "site:other".into(),
                3 => wrong.placement_thread_id = "T-other".into(),
                _ => wrong.chain_root_id = "T-other".into(),
            }
            assert!(
                delegated_budget(Some(wrong), delegated_caps.clone(), delegated_caps.clone())
                    .is_err()
            );
        }
        let unscoped = fixture.state.callback_tokens.generate(
            &fixture.thread_id,
            fixture.state.config.app_root.clone(),
            lillux::time::Duration::from_secs(5),
            Vec::new(),
            original_cap.provenance.clone(),
            original_cap.root_raw_content_digest.clone(),
        );
        assert!(fixture.state.callback_tokens.set_launch_owner(
            &unscoped.token,
            original_cap.launch_owner.as_ref().unwrap().clone(),
        ));
        assert!(
            HandlerContext::budget_from_verified_callback(
                &fixture.state,
                &unscoped.token,
                &fixture.thread_auth_token,
                &fixture.thread_id,
            )
            .unwrap()
            .is_none()
        );
        assert!(
            fixture
                .state
                .callback_tokens
                .set_accounting_scope(&unscoped.token, original_cap.accounting_scope.unwrap())
        );
        assert!(
            HandlerContext::budget_from_verified_callback(
                &fixture.state,
                &unscoped.token,
                &fixture.thread_auth_token,
                &fixture.thread_id,
            )
            .is_err(),
            "PRESENT verified scope with Null limits must refuse"
        );
        let before = fixture
            .context
            .original_execution_budget()
            .unwrap()
            .remaining();
        let narrowed = fixture
            .context
            .narrowed_for_execution(
                Vec::new(),
                fixture.state.threads.site_id(),
                fixture.state.threads.site_id(),
            )
            .unwrap()
            .with_recorded_service_root_id("T-service-audit".into())
            .unwrap();
        assert_eq!(
            narrowed.original_execution_budget(),
            fixture.context.original_execution_budget()
        );
        assert!(narrowed.original_execution_budget().unwrap().remaining() <= before);
        let inherited_auth = fixture
            .state
            .thread_auth
            .mint(
                &fixture.thread_id,
                fixture.context.fingerprint.clone(),
                Vec::new(),
                Some(narrowed.clone()),
                fixture.state.threads.site_id(),
                fixture.state.threads.site_id(),
                lillux::time::Duration::from_secs(30),
            )
            .unwrap();
        let inherited = HandlerContext::budget_from_verified_callback(
            &fixture.state,
            &fixture.callback_token,
            &inherited_auth.token,
            &fixture.thread_id,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            Some(&inherited),
            fixture.context.original_execution_budget()
        );
        assert!(
            inherited.remaining() <= before,
            "later authentication cannot restart the original clock"
        );
        let wire = serde_json::to_value(&narrowed).unwrap();
        assert!(wire.get("original_execution_budget").is_none());
        let restored: HandlerContext = serde_json::from_value(wire.clone()).unwrap();
        assert!(restored.original_execution_budget().is_none());
        let mut spoofed = wire;
        spoofed["original_execution_budget"] = serde_json::json!({"duration_seconds":60});
        assert!(serde_json::from_value::<HandlerContext>(spoofed).is_err());
        let foreign = HandlerContext::new("session:other".into(), Vec::new(), true);
        assert!(
            foreign
                .with_original_execution_budget(
                    fixture.context.original_execution_budget().cloned()
                )
                .is_err()
        );
        assert!(
            HandlerContext::budget_from_verified_callback(
                &fixture.state,
                "cbt-json-forgery",
                &fixture.thread_auth_token,
                &fixture.thread_id
            )
            .is_err()
        );
        let scope = fixture
            .state
            .callback_tokens
            .validate_token_and_thread(&fixture.callback_token, &fixture.thread_id)
            .unwrap()
            .accounting_scope
            .unwrap();
        for dimension in 0..3 {
            let mut wrong = scope.clone();
            match dimension {
                0 => wrong.budget_authority_site_id = "site:other".into(),
                1 => wrong.ledger_epoch += 1,
                _ => wrong.execution_budget_id = "B-other".into(),
            }
            assert!(
                fixture
                    .state
                    .callback_tokens
                    .set_accounting_scope(&fixture.callback_token, wrong)
            );
            assert!(
                HandlerContext::budget_from_verified_callback(
                    &fixture.state,
                    &fixture.callback_token,
                    &fixture.thread_auth_token,
                    &fixture.thread_id,
                )
                .is_err(),
                "stored scope must agree with its original CAS parent"
            );
        }
        assert!(
            fixture
                .state
                .callback_tokens
                .set_accounting_scope(&fixture.callback_token, scope)
        );
        assert!(
            HandlerContext::budget_from_verified_callback(
                &fixture.state,
                &fixture.callback_token,
                "tat-json-forgery",
                &fixture.thread_id
            )
            .is_err()
        );
        let mut missing_ledger = fixture.state.clone();
        missing_ledger.accounting = None;
        assert!(
            HandlerContext::budget_from_verified_callback(
                &missing_ledger,
                &fixture.callback_token,
                &fixture.thread_auth_token,
                &fixture.thread_id
            )
            .is_err()
        );
        fixture
            .state
            .state_store
            .release_thread_launch_claim(&fixture.thread_id, "budget-fixture-claim")
            .unwrap();
        assert!(
            HandlerContext::budget_from_verified_callback(
                &fixture.state,
                &fixture.callback_token,
                &fixture.thread_auth_token,
                &fixture.thread_id
            )
            .is_err()
        );
    }
}
