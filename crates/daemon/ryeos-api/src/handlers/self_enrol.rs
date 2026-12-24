//! `identity/self-enrol` and `identity/self-enrol-renew`: a key that holds no
//! grant enrols itself, under the operator's signed `self_enrolment` and
//! `caller_roles` policies.
//!
//! The request is signed by the key being enrolled and reaches the node
//! through the one route verifier that admits a key with no grant (see
//! `routes::invokers::self_certified_invocation`). Eligibility is judged here,
//! once, when the grant is written or renewed; every later request runs under
//! the grant like any key's.
//!
//! A key arrives by one of two paths:
//! - **listed**: its owner (a pinned record or a lineage) is a principal the
//!   `self_enrolment` policy lists, and `caller_roles.unknown_key.listed`
//!   names a role. The grant gives that role, expires after the policy's
//!   lifetime and renews in its window. It records the owner the key resolved
//!   to and the policy generation as evidence, so that a later move of the
//!   owner ends it.
//! - **open**: its owner is not listed, and `caller_roles.unknown_key.open`
//!   names a role. The grant gives that role and expires after the role's
//!   lifetime; it does not renew. It is written through the act applier, so
//!   the authority log holds one `open_grant` entry for it, and no more than
//!   the role's `open_grants_per_window` such entries fall in one
//!   `open_grants_window_secs` ([`OPEN_LIMIT_EXCEEDED`] past that, with
//!   nothing written). The count is the log's, so a restart keeps it.
//!
//! On either path every failure of these returns the same code,
//! [`NOT_ELIGIBLE`], so the entry reveals nothing about who is listed,
//! retired or already holds a grant:
//! - the path's role is named and was admitted at load;
//! - the configured operator's own grant is current and still covers every
//!   capability of the role, and the role is within the node's host-class
//!   floor;
//! - the key is not the node key, an authoring key or the configured operator;
//! - the key is not retired or revoked (it then has no owner);
//! - the key holds no grant yet (or, renewing, holds its enrolled one).

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use serde_json::Value;
use std::sync::Arc;

use crate::handler_context::HandlerContext;
use crate::handler_error::{HandlerError, HandlerResult};
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node_runtime::identity::{
    AuthorizedBy, AuthorizedKeyCreateError, GrantExpiry, GrantTerms, WildcardPolicy,
};
use ryeos_node_runtime::node_policy::sections::self_enrolment::{
    AdmissionFacts, AdmittedRole, AdmittedSelfEnrolment, EnrolmentEvidence, PathRole, ScopeSubject,
    SelfEnrolmentRecord,
};

pub(crate) use super::self_enrol_open::AdmittedOpenRole;

/// The one code every eligibility failure returns.
pub const NOT_ELIGIBLE: &str = "self_enrolment_not_eligible";

/// Returned when one key asks more often than [`ATTEMPTS_PER_WINDOW`].
pub const ATTEMPTS_EXCEEDED: &str = "self_enrolment_attempts_exceeded";

/// The most self-enrolment or renewal requests one key may make in one
/// [`ATTEMPT_WINDOW`], whatever their outcome. A key enrols once and renews
/// rarely, so a handful covers retries; the bound keeps the entry from being
/// used to probe eligibility by repetition.
const ATTEMPTS_PER_WINDOW: usize = 5;

/// The span one key's attempts are counted over.
const ATTEMPT_WINDOW: Duration = Duration::from_secs(300);

/// Most distinct keys counted at once. A key is free to make, so the count is
/// bounded in memory: when it is full of unexpired entries, every new key is
/// refused until some lapse.
const MAX_TRACKED_KEYS: usize = 4096;

/// The label an enrolled grant carries.
const ENROLLED_LABEL: &str = "self-enrolled";

/// Returned when the open path has made its role's bound of grants in the
/// current window.
pub const OPEN_LIMIT_EXCEEDED: &str = "unknown_key_open_limit_exceeded";

/// The kind of the authority log entry an open-path grant writes, which the
/// open path's bound counts.
pub const OPEN_GRANT_KIND: &str = "open_grant";

/// The label an open-path grant carries.
pub(crate) const OPEN_LABEL: &str = "first-contact";

/// The evidence an open-path grant records: the open path, then the policy
/// generation it was written under. It is not an enrolment's, so it never
/// renews.
pub(crate) const OPEN_EVIDENCE_PREFIX: &str = "open-contact|";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Ed25519 public key of the key being enrolled, `ed25519:<base64>`. The
    /// request is signed by this key.
    pub public_key: String,
}

#[derive(serde::Serialize)]
pub struct Response {
    pub fingerprint: String,
    /// `listed` or `open`.
    pub path: &'static str,
    /// The role the grant gives.
    pub role: String,
    /// The names of the role's capabilities.
    pub scopes: Vec<String>,
    /// RFC 3339 UTC time at which the grant stops authenticating.
    pub expires_at: String,
    /// The principal the key's owner resolved to.
    pub owner: String,
    /// The node-policy generation the grant was issued under.
    pub policy_generation: String,
}

// ── Attempt bound ───────────────────────────────────────────────────────

#[derive(Default)]
struct AttemptGuard {
    seen: HashMap<String, Vec<Instant>>,
}

impl AttemptGuard {
    /// Count one attempt by `key`; `false` when the key is over its bound or
    /// the table is full.
    fn admit(&mut self, key: &str, now: Instant) -> bool {
        self.seen.retain(|_, attempts| {
            attempts.retain(|at| now.duration_since(*at) < ATTEMPT_WINDOW);
            !attempts.is_empty()
        });
        if !self.seen.contains_key(key) && self.seen.len() >= MAX_TRACKED_KEYS {
            return false;
        }
        let attempts = self.seen.entry(key.to_owned()).or_default();
        if attempts.len() >= ATTEMPTS_PER_WINDOW {
            return false;
        }
        attempts.push(now);
        true
    }
}

static ATTEMPTS: LazyLock<Mutex<AttemptGuard>> =
    LazyLock::new(|| Mutex::new(AttemptGuard::default()));

fn admit_attempt(key: &str) -> Result<(), HandlerError> {
    let admitted = ATTEMPTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .admit(key, Instant::now());
    if admitted {
        Ok(())
    } else {
        Err(HandlerError::Structured {
            code: ATTEMPTS_EXCEEDED.to_owned(),
            status: 429,
            body: serde_json::json!({
                "error": "too many self-enrolment attempts by this key; wait and try again",
                "error_code": ATTEMPTS_EXCEEDED,
            }),
        })
    }
}

// ── Eligibility ─────────────────────────────────────────────────────────

pub(crate) fn not_eligible() -> HandlerError {
    HandlerError::Structured {
        code: NOT_ELIGIBLE.to_owned(),
        status: 403,
        body: serde_json::json!({
            "error": "this key is not eligible for self-enrolment, or its enrolment is not due",
            "error_code": NOT_ELIGIBLE,
        }),
    }
}

/// A key found eligible, with what the grant is written from.
struct Eligible {
    /// Bare fingerprint.
    fingerprint: String,
    public_key_b64: String,
    admitted: Arc<AdmittedSelfEnrolment>,
    evidence: EnrolmentEvidence,
}

fn via_text(via: &ryeos_engine::trust::OwnerVia) -> String {
    // The owner graph's own tagged form, so the evidence names exactly how the
    // owner resolved whatever ways the graph has. It holds no `|`.
    serde_json::to_string(via).unwrap_or_else(|_| "unrepresentable".to_owned())
}

/// The scopes of the configured operator's own grant, when it is current.
fn operator_scopes(state: &AppState, now: u64) -> Option<Vec<String>> {
    let operator =
        ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(&state.config.app_root)
            .ok()?;
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        operator.fingerprint(),
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .ok()??;
    grant.ensure_unexpired(now).ok()?;
    Some(grant.gate_scopes())
}

pub(crate) fn refuse(reason: &str) -> HandlerError {
    tracing::info!(reason, "self-enrolment refused");
    not_eligible()
}

/// The key the request names, signed by itself and none the node holds as
/// its own: its bare fingerprint, its raw key in base64, and its owner.
pub(crate) struct Presented {
    pub(crate) fingerprint: String,
    pub(crate) public_key_b64: String,
    pub(crate) owner: ryeos_engine::trust::ResolvedOwner,
}

/// Judge the key named by the request on what every path asks. Every refusal
/// is [`not_eligible`]; the reason is logged, never returned.
fn presented(
    state: &AppState,
    ctx: &HandlerContext,
    request: &Request,
) -> Result<Presented, HandlerError> {
    if !ctx.verified {
        return Err(refuse("the request is not signed"));
    }
    let public_key =
        lillux::crypto::PublicKey::parse_ed25519(&request.public_key).map_err(|error| {
            HandlerError::BadRequest(format!("public_key must be `ed25519:<base64>`: {error}"))
        })?;
    let fingerprint = lillux::signature::compute_fingerprint(&public_key);
    // The signer must be the key being enrolled: one key cannot enrol another.
    if ctx
        .fingerprint
        .strip_prefix("fp:")
        .unwrap_or(&ctx.fingerprint)
        != fingerprint
    {
        return Err(refuse("the signer is not the key named by the request"));
    }
    let trust = &state.engine.trust_store;
    let operator_fingerprint =
        ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(&state.config.app_root)
            .map(|operator| operator.fingerprint().to_owned())
            .map_err(|_| refuse("the configured operator cannot be read"))?;
    if fingerprint == state.identity.fingerprint()
        || fingerprint == operator_fingerprint
        || trust.records().any(|record| {
            record.role == ryeos_engine::trust::SignerRole::Authoring
                && record.fingerprint == fingerprint
        })
    {
        return Err(refuse(
            "the key is the node key, an authoring key or the operator",
        ));
    }
    let owner = trust
        .owner_for(&fingerprint)
        .map_err(|error| refuse(error.code()))?;
    Ok(Presented {
        fingerprint,
        public_key_b64: base64::engine::general_purpose::STANDARD.encode(public_key.raw_bytes()),
        owner,
    })
}

/// Whether the key's owner is a principal the node's `self_enrolment` policy
/// lists, whether or not the listed path is open.
fn owner_listed(state: &AppState, presented: &Presented) -> bool {
    SelfEnrolmentRecord::of(&state.node_policy)
        .enabled_policy()
        .is_some_and(|policy| policy.lists_principal(&presented.owner.principal.to_string()))
}

/// The role a path gives, judged again now against the operator's grant and
/// the host class.
pub(crate) fn recheck_role(
    state: &AppState,
    role: &AdmittedRole,
    now: u64,
) -> Result<(), HandlerError> {
    let operator_scopes =
        operator_scopes(state, now).ok_or_else(|| refuse("the operator's grant is not current"))?;
    let facts = AdmissionFacts {
        operator_scopes: &operator_scopes,
        host_class: &state.isolation.inspection().host_class,
    };
    role.recheck(&facts)
        .map_err(|refusal| refuse(refusal.code()))
}

/// Judge the key named by the request for the listed path. Every refusal is
/// [`not_eligible`]; the reason is logged, never returned.
fn eligibility(
    state: &AppState,
    ctx: &HandlerContext,
    request: &Request,
) -> Result<Eligible, HandlerError> {
    let presented = presented(state, ctx, request)?;
    listed_eligibility(state, presented)
}

fn listed_eligibility(state: &AppState, presented: Presented) -> Result<Eligible, HandlerError> {
    let Some(admitted) = state.extensions.get::<AdmittedSelfEnrolment>() else {
        return Err(refuse("the listed path is closed on this node"));
    };
    let Presented {
        fingerprint,
        public_key_b64,
        owner,
    } = presented;
    let principal = owner.principal.to_string();
    if !admitted.policy().lists_principal(&principal) {
        return Err(refuse("the key's owner is not a listed principal"));
    }
    let now = lillux::time::unix_secs_now();
    recheck_role(state, admitted.role(), now)?;
    // Never grant what the owner's own grants do not hold.
    let held = ryeos_app::launch_authority::identity_holds(
        state,
        &owner.principal,
        admitted.role().capabilities(),
        Some(&fingerprint),
    )
    .map_err(|_| refuse("the owner's grants cannot be read"))?;
    if !held {
        return Err(refuse("a role capability is beyond the owner's own grants"));
    }

    Ok(Eligible {
        fingerprint,
        public_key_b64,
        evidence: EnrolmentEvidence {
            owner: principal,
            policy_generation: state.node_policy.generation_digest().to_owned(),
            via: via_text(&owner.via),
        },
        admitted,
    })
}

/// The node admits an enrolled key under its own identity, recording the
/// enrolment evidence.
fn terms(
    state: &AppState,
    eligible: &Eligible,
    ctx: &HandlerContext,
    now: u64,
) -> Result<GrantTerms, HandlerError> {
    Ok(GrantTerms {
        expires_at: GrantExpiry::At(now + eligible.admitted.policy().grant_lifetime_secs),
        authorized_by: AuthorizedBy::principal_request(
            &ctx.fingerprint,
            ctx.signed_request_digest.clone(),
        ),
        issued: ryeos_node_runtime::identity::Issuance::admission(
            super::grant_terms::node_identity(state)?,
            eligible.evidence.to_granted_by(),
        ),
    })
}

/// A grant held by `holder` that gives `role` and nothing directly.
pub(crate) fn role_content(
    holder: ryeos_node_runtime::grant_body::PrincipalId,
    label: &str,
    role: &str,
) -> ryeos_node_runtime::identity::GrantContent {
    ryeos_node_runtime::identity::GrantContent {
        roles: vec![role.to_owned()],
        ..ryeos_node_runtime::identity::GrantContent::direct_any(holder, label, &[])
    }
}

/// The enrolled grant: held by the owner the evidence names, giving the
/// listed role.
fn enrolled_content(
    eligible: &Eligible,
) -> Result<ryeos_node_runtime::identity::GrantContent, HandlerError> {
    let holder = eligible
        .evidence
        .owner
        .parse()
        .map_err(|error| HandlerError::Internal(format!("enrolment owner: {error:#}")))?;
    Ok(role_content(
        holder,
        ENROLLED_LABEL,
        eligible.admitted.role().role(),
    ))
}

fn response(eligible: Eligible, terms: &GrantTerms) -> Result<Value, HandlerError> {
    serde_json::to_value(Response {
        fingerprint: eligible.fingerprint,
        path: "listed",
        role: eligible.admitted.role().role().to_owned(),
        scopes: eligible.admitted.role().capabilities().to_vec(),
        expires_at: terms.expires_at.to_grant_text(),
        owner: eligible.evidence.owner,
        policy_generation: eligible.evidence.policy_generation,
    })
    .map_err(|error| HandlerError::Internal(error.to_string()))
}

// ── identity/self-enrol ─────────────────────────────────────────────────

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    admit_attempt(&ctx.fingerprint)?;
    let presented = presented(&state, &ctx, &req)?;
    if !owner_listed(&state, &presented)
        && let Some(open) = state.extensions.get::<AdmittedOpenRole>()
    {
        return super::self_enrol_open::grant(&state, &ctx, presented, &open);
    }
    let eligible = listed_eligibility(&state, presented)?;
    let now = lillux::time::unix_secs_now();
    let terms = terms(&state, &eligible, &ctx, now)?;
    let created = ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &eligible.fingerprint,
        &eligible.public_key_b64,
        &enrolled_content(&eligible)?,
        &lillux::time::iso8601_from_unix_secs(now),
        &terms,
        state.identity.signing_key(),
    );
    match created {
        Ok(_) => {}
        // A key that already holds a grant renews; saying so would tell a
        // caller which keys hold one.
        Err(error)
            if matches!(
                error.downcast_ref::<AuthorizedKeyCreateError>(),
                Some(AuthorizedKeyCreateError::AlreadyExists)
            ) =>
        {
            return Err(not_eligible());
        }
        Err(error) => return Err(HandlerError::Internal(format!("{error:#}"))),
    }
    response(eligible, &terms)
}

// ── identity/self-enrol-renew ───────────────────────────────────────────

pub async fn handle_renew(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    admit_attempt(&ctx.fingerprint)?;
    let eligible = eligibility(&state, &ctx, &req)?;
    let now = lillux::time::unix_secs_now();
    let policy = eligible.admitted.policy();

    // Only an enrolled grant renews, only for the owner it was written for,
    // and only once it is near its end.
    let existing = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        &eligible.fingerprint,
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .ok()
    .flatten()
    .ok_or_else(not_eligible)?;
    let recorded = EnrolmentEvidence::parse(existing.evidence()).ok_or_else(not_eligible)?;
    if recorded.owner != eligible.evidence.owner {
        return Err(not_eligible());
    }
    let GrantExpiry::At(expires) = existing.expires_at else {
        return Err(not_eligible());
    };
    if now.saturating_add(policy.renew_before_secs) < expires {
        return Err(not_eligible());
    }

    let terms = terms(&state, &eligible, &ctx, now)?;
    ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
        &state.config.authorized_keys_dir,
        &eligible.fingerprint,
        &eligible.public_key_b64,
        &enrolled_content(&eligible)?,
        &lillux::time::iso8601_from_unix_secs(now),
        &terms,
        &state.identity,
        WildcardPolicy::Reject,
        false,
        None,
        false,
    )
    .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    response(eligible, &terms)
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:identity/self-enrol",
    endpoint: "identity.self-enrol",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const RENEW_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:identity/self-enrol-renew",
    endpoint: "identity.self-enrol-renew",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle_renew(req, ctx, state).await.map_err(Into::into)
        })
    },
};

// ── Policy admission at load ────────────────────────────────────────────

/// What a policy scope names, read from the signed service items and the
/// offline-operation table.
fn classify_scope(state: &AppState, scope: &str) -> ScopeSubject {
    if let Some(subject) = scope.strip_prefix("ryeos.execute.service.") {
        return classify_service(state, subject);
    }
    if let Some(operation) =
        scope.strip_prefix(ryeos_node_runtime::identity::OFFLINE_OPERATION_SCOPE_PREFIX)
    {
        return match ryeos_node::offline_operation::table::lookup(operation) {
            Some(spec) => ScopeSubject::OfflineOperation {
                authority_bearing: spec.authority_bearing,
            },
            None => ScopeSubject::Unresolved,
        };
    }
    ScopeSubject::Other
}

fn classify_service(state: &AppState, subject: &str) -> ScopeSubject {
    let plan_ctx = ryeos_engine::contracts::PlanContext {
        logical_project: ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
        ),
        requested_by: ryeos_engine::contracts::EffectivePrincipal::Local(
            ryeos_engine::contracts::Principal {
                fingerprint: state.identity.principal_id(),
                scopes: Vec::new(),
            },
        ),
        project_context: ryeos_engine::contracts::ProjectContext::None,
        subject_resolution_authority:
            ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
        current_site_id: "site:local".into(),
        origin_site_id: "site:local".into(),
        execution_hints: ryeos_engine::contracts::ExecutionHints::default(),
        scheduled_fire: None,
        validate_only: true,
    };
    match ryeos_executor::executor::resolve_and_verify(
        &state.engine,
        &plan_ctx,
        &format!("service:{subject}"),
        Some("service"),
    ) {
        Ok(_) => ScopeSubject::Service,
        Err(_) => ScopeSubject::Unresolved,
    }
}

/// The names of the capabilities of the role `name`, read live.
fn role_capabilities(state: &AppState, field: &str, name: &str) -> anyhow::Result<Vec<String>> {
    Ok(read_role(state, field, name)?
        .capabilities
        .into_iter()
        .map(|capability| capability.name)
        .collect())
}

fn read_role(
    state: &AppState,
    field: &str,
    name: &str,
) -> anyhow::Result<ryeos_node_runtime::role::Role> {
    ryeos_node_runtime::role::Role::read_live(&state.engine, name, state.identity.fingerprint())
        .map_err(|refusal| {
            anyhow::anyhow!(
                "{}: node caller_roles policy `{field}` names role `{name}`, which this node \
                 cannot read: {}: {refusal}",
                ryeos_node_runtime::role_gate::CALLER_ROLE_UNKNOWN,
                refusal.code()
            )
        })
}

/// Load the roles a key with no grant may get (the listed role, when the
/// `self_enrolment` policy lists a principal, and the open role) against the
/// installed services, the offline-operation table, the operator's own grant
/// and the node's host class. A role with a capability that cannot be
/// enrolled refuses the node's start, naming the field, the role and the
/// capability; an open role without its bound refuses it
/// `caller_role_open_limit_missing`. Returns whether either path is open;
/// each admitted role is kept in the state's extensions for the service to
/// judge again at every issue.
pub fn admit_policy_at_startup(state: &AppState) -> anyhow::Result<bool> {
    use anyhow::Context as _;
    let record = SelfEnrolmentRecord::of(&state.node_policy);
    let Ok(caller_roles) =
        state
            .node_policy
            .require::<ryeos_node_runtime::node_policy::sections::caller_roles::CallerRolesPolicy>(
            )
    else {
        return Ok(false);
    };
    let listed = caller_roles
        .unknown_key
        .listed
        .as_deref()
        .filter(|_| record.enabled_policy().is_some());
    let open = caller_roles.unknown_key.open.as_deref();
    if listed.is_none() && open.is_none() {
        return Ok(false);
    }
    let now = lillux::time::unix_secs_now();
    let operator_scopes = operator_scopes(state, now).context(
        "a key with no grant may get a role on this node, but the configured operator holds no \
         current grant",
    )?;
    let mut on = false;
    if let Some(name) = listed {
        let capabilities = role_capabilities(state, "unknown_key.listed", name)?;
        let role = PathRole {
            field: "unknown_key.listed",
            role: name,
            capabilities: &capabilities,
        };
        on |= admit_policy(state, &record, Some(&role), &operator_scopes)?;
    }
    if let Some(name) = open {
        let role = read_role(state, "unknown_key.open", name)?;
        let bound = ryeos_node_runtime::role_gate::open_grant_bound(&role)?;
        let capabilities: Vec<String> = role
            .capabilities
            .iter()
            .map(|capability| capability.name.clone())
            .collect();
        let admitted = AdmittedRole::admit(
            &PathRole {
                field: "unknown_key.open",
                role: name,
                capabilities: &capabilities,
            },
            &facts(state, &operator_scopes),
            &|scope| classify_scope(state, scope),
        )
        .map_err(|refusal| anyhow::Error::new(refusal).context("load the open role"))?;
        state
            .extensions
            .insert(Arc::new(AdmittedOpenRole::new(admitted, bound)));
        on = true;
    }
    Ok(on)
}

fn facts<'a>(state: &'a AppState, operator_scopes: &'a [String]) -> AdmissionFacts<'a> {
    AdmissionFacts {
        operator_scopes,
        host_class: &state.isolation.inspection().host_class,
    }
}

/// Judge the record and its listed role against the node's facts, keeping
/// the admitted policy when self-enrolment is on.
fn admit_policy(
    state: &AppState,
    record: &SelfEnrolmentRecord,
    listed: Option<&PathRole<'_>>,
    operator_scopes: &[String],
) -> anyhow::Result<bool> {
    let admitted = record
        .admit(listed, &facts(state, operator_scopes), &|scope| {
            classify_scope(state, scope)
        })
        .map_err(|refusal| anyhow::Error::new(refusal).context("load the listed role"))?;
    match admitted {
        Some(admitted) => {
            state.extensions.insert(Arc::new(admitted));
            Ok(true)
        }
        None => Ok(false),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ryeos_node_runtime::node_policy::sections::self_enrolment::SelfEnrolmentPolicy;

    pub(crate) fn key(byte: u8) -> lillux::crypto::Ed25519SigningKey {
        lillux::crypto::Ed25519SigningKey::from_seed(&[byte; 32])
    }

    pub(crate) fn fingerprint(key: &lillux::crypto::Ed25519SigningKey) -> String {
        lillux::signature::compute_fingerprint(&key.public_key())
    }

    fn public_key_text(key: &lillux::crypto::Ed25519SigningKey) -> String {
        format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())
        )
    }

    pub(crate) const SCOPE: &str = "ryeos.execute.service.vault/list";
    const LIFETIME: u64 = 3_600;
    const RENEW_BEFORE: u64 = 600;
    /// The role the test node names under `unknown_key.listed`.
    const LISTED_ROLE: &str = "enrolled";

    /// A node-space role holding `capabilities` at scope any, signed by the
    /// node key, so a grant naming it reads it live.
    pub(crate) fn plant_role(state: &AppState, name: &str, capabilities: &[&str], extra: &str) {
        let directory = state.config.app_root.join(".ryeos/node/roles");
        std::fs::create_dir_all(&directory).unwrap();
        let entries: String = capabilities
            .iter()
            .map(|capability| format!("\n  - name: {capability}\n    scope: any"))
            .collect();
        let body = format!(
            "capabilities:{entries}\n{extra}expiry_required: true\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: true\nleaver_role: none\n"
        );
        std::fs::write(
            directory.join(format!("{name}.yaml")),
            lillux::signature::sign_content(&body, state.identity.signing_key(), "#", None),
        )
        .unwrap();
    }

    /// The capability names a grant gives once each role it names is read
    /// from the node-space item [`plant_role`] wrote.
    pub(crate) fn effective_names(
        state: &AppState,
        grant: &ryeos_node_runtime::identity::VerifiedAuthorizedKeyGrant,
    ) -> Vec<String> {
        let directory = state.config.app_root.join(".ryeos/node/roles");
        ryeos_node_runtime::role_gate::caller_grant_from(
            &grant.content,
            None,
            &ryeos_node_runtime::condition::RequestFacts::default(),
            |name| {
                let text = std::fs::read_to_string(directory.join(format!("{name}.yaml"))).unwrap();
                let body: String = text
                    .lines()
                    .filter(|line| !line.starts_with('#'))
                    .collect::<Vec<_>>()
                    .join("\n");
                Ok(ryeos_node_runtime::role::Role::parse(
                    name,
                    &serde_yaml::from_str(&body).unwrap(),
                )
                .unwrap())
            },
        )
        .expect("the grant's roles read")
        .unnarrowed_names()
    }

    /// A test node whose configured operator holds a wildcard grant, whose
    /// owner principal the policy lists, and whose policy is admitted.
    // Fields drop in declaration order: the state lets go of the store before
    // the store is released, and the directory goes last.
    pub(crate) struct Node {
        pub(crate) state: Arc<AppState>,
        pub(crate) operator: ryeos_node_runtime::identity::NodeIdentity,
        owner: String,
        /// Keys added to the operator's pinned principal record, in order.
        added: Vec<lillux::crypto::Ed25519SigningKey>,
        /// Keys the record then retired, in order.
        retired: Vec<lillux::crypto::Ed25519SigningKey>,
        pub(crate) _store: ryeos_app::test_support::TestStateStore,
        pub(crate) _tmp: tempfile::TempDir,
    }

    fn node_with(scopes: &[&str]) -> Node {
        let (tmp, store, mut state) = crate::test_support::build_test_state();
        let operator = ryeos_node_runtime::operator_identity::test_support::load_operator(
            &state.config.app_root,
        )
        .unwrap();
        let operator_b64 =
            base64::engine::general_purpose::STANDARD.encode(operator.verifying_key().raw_bytes());
        let owner_principal = state
            .engine
            .trust_store
            .owner_for(operator.fingerprint())
            .unwrap()
            .principal;
        // The genesis grant is held by the operator's own identity: a genesis
        // grant naming another holder is refused as moved.
        ryeos_node_runtime::identity::write_authorized_key_toml(
            &state.config.authorized_keys_dir,
            operator.fingerprint(),
            &operator_b64,
            &ryeos_node_runtime::identity::GrantContent::direct_any(
                owner_principal.clone(),
                "operator",
                &["*".to_owned()],
            ),
            "2026-01-01T00:00:00Z",
            &GrantTerms {
                expires_at: GrantExpiry::None,
                authorized_by: AuthorizedBy::principal_request(operator.fingerprint(), None),
                issued: ryeos_node_runtime::identity::Issuance::genesis(
                    ryeos_node_runtime::grant_body::test_identity(),
                ),
            },
            state.identity.signing_key(),
            WildcardPolicy::AllowBootstrap,
        )
        .unwrap();
        let owner = owner_principal.to_string();
        let record = SelfEnrolmentRecord::Configured(SelfEnrolmentPolicy {
            schema: 1,
            principals: vec![owner.clone()],
            grant_lifetime_secs: LIFETIME,
            renew_before_secs: RENEW_BEFORE,
        });
        state.node_policy = Arc::new(
            (*state.node_policy)
                .clone()
                .with_test_record(Arc::new(record.clone())),
        );
        plant_role(&state, LISTED_ROLE, scopes, "");
        let capabilities: Vec<String> = scopes.iter().map(|scope| (*scope).to_owned()).collect();
        state
            .extensions
            .insert(Arc::new(AdmittedSelfEnrolment::unchecked_for_tests(
                match &record {
                    SelfEnrolmentRecord::Configured(policy) => policy.clone(),
                    _ => unreachable!("the record was built configured"),
                },
                LISTED_ROLE,
                &capabilities,
            )));
        Node {
            _tmp: tmp,
            _store: store,
            state: Arc::new(state),
            operator,
            owner,
            added: Vec::new(),
            retired: Vec::new(),
        }
    }

    pub(crate) fn node() -> Node {
        node_with(&[SCOPE])
    }

    /// The pinned principal-record entries of the node's app root.
    fn pinned_records(node: &Node) -> Vec<ryeos_engine::trust::PrincipalPinEntry> {
        ryeos_engine::trust::load_principal_pins(
            &node.state.config.app_root,
            node.state.identity.verifying_key(),
        )
        .unwrap()
    }

    /// Add `added` to the operator's principal record (an inception and one
    /// `add_key` event per added key), pin the record, and rebuild the state's
    /// owner graph from the pins.
    fn add_to_record(node: &mut Node, added: &lillux::crypto::Ed25519SigningKey) {
        node.added.push(added.clone());
        pin_record(node);
    }

    /// Pin the operator's record holding every added key.
    fn pin_record(node: &mut Node) {
        use ryeos_engine::trust::PrincipalEventKind;
        let root = node.operator.signing_key().clone();
        let events: Vec<_> = node
            .added
            .iter()
            .map(|key| (PrincipalEventKind::AddKey, &root, key))
            .chain(
                node.retired
                    .iter()
                    .map(|key| (PrincipalEventKind::RetireKey, &root, key)),
            )
            .collect();
        let record = ryeos_engine::trust::principal_record_for_tests(&root, &events);
        ryeos_engine::trust::write_principal_pin(
            &node.state.config.app_root,
            node.state.identity.signing_key(),
            &record,
            &"a".repeat(64),
        )
        .unwrap();
        let pins = pinned_records(node);
        let state = Arc::get_mut(&mut node.state).expect("the state is not shared yet");
        let engine = Arc::make_mut(&mut state.engine);
        engine.trust_store = engine.trust_store.clone().with_principal_records(pins);
    }

    pub(crate) fn caller(key: &lillux::crypto::Ed25519SigningKey) -> HandlerContext {
        HandlerContext::new(format!("fp:{}", fingerprint(key)), Vec::new(), true)
            .with_signed_request_digest(Some("b".repeat(64)))
    }

    pub(crate) fn request(key: &lillux::crypto::Ed25519SigningKey) -> Request {
        Request {
            public_key: public_key_text(key),
        }
    }

    pub(crate) fn code_of(error: HandlerError) -> String {
        match error {
            HandlerError::Structured { code, .. } => code,
            other => panic!("expected a typed refusal, got {other:?}"),
        }
    }

    pub(crate) fn grant_of(
        node: &Node,
        key: &lillux::crypto::Ed25519SigningKey,
    ) -> Option<ryeos_node_runtime::identity::VerifiedAuthorizedKeyGrant> {
        ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
            &fingerprint(key),
            &node.state.config.authorized_keys_dir,
            &node.state.identity,
        )
        .ok()
        .flatten()
    }

    #[tokio::test]
    async fn self_enrol_writes_the_listed_role_and_expiry_for_a_key_added_to_the_owners_record() {
        let mut node = node();
        let laptop = key(81);
        add_to_record(&mut node, &laptop);
        let before = lillux::time::unix_secs_now();

        let response = handle(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .expect("a key joined to the operator's owner enrols");
        assert_eq!(response["scopes"], serde_json::json!([SCOPE]));
        assert_eq!(response["path"], "listed");
        assert_eq!(response["role"], LISTED_ROLE);
        assert_eq!(response["owner"], node.owner.as_str());

        let grant = grant_of(&node, &laptop).expect("the grant was written");
        // The grant names the listed role and gives nothing directly.
        assert_eq!(grant.content.roles, vec![LISTED_ROLE.to_owned()]);
        assert!(grant.gate_scopes().is_empty());
        assert_eq!(effective_names(&node.state, &grant), vec![SCOPE.to_owned()]);
        let GrantExpiry::At(expires) = grant.expires_at else {
            panic!("an enrolled grant expires");
        };
        assert!(expires >= before + LIFETIME && expires <= before + LIFETIME + 60);
        let evidence = EnrolmentEvidence::parse(grant.evidence()).expect("evidence is recorded");
        assert_eq!(evidence.owner, node.owner);
        assert!(evidence.via.contains("\"record\""), "{}", evidence.via);
        assert_eq!(
            evidence.policy_generation,
            node.state.node_policy.generation_digest()
        );
        assert_eq!(
            grant.authorized_by.request_digest.as_deref(),
            Some("b".repeat(64).as_str())
        );

        // Enrolling again is refused with the one code, not a conflict.
        let again = handle(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .unwrap_err();
        assert_eq!(code_of(again), NOT_ELIGIBLE);
    }

    /// A key the operator's own principal record holds, once enrolled, is a
    /// member of that owner and not the operator: the narrow operator judge
    /// refuses it, and request authentication gives it exactly the listed
    /// role's capabilities, with no operator standing. The configured operator
    /// key still passes the same judge.
    #[tokio::test]
    async fn self_enrol_an_operator_owned_key_is_not_judged_as_the_operator() {
        use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;

        let mut node = node();
        let laptop = key(86);
        add_to_record(&mut node, &laptop);
        handle(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .expect("a key joined to the operator's owner enrols");
        let laptop_key = format!("fp:{}", fingerprint(&laptop));
        let operator_key = format!("fp:{}", node.operator.fingerprint());
        let context = |key: &str, class| {
            HandlerContext::new_with_authority(
                key.to_owned(),
                vec!["*".to_owned()],
                true,
                Some(class),
                None,
            )
        };

        // The narrow judge: not the operator, by key or by request.
        assert!(!ryeos_app::operator_authority::is_operator_key(
            &node.state.config.app_root,
            &node.state.engine.trust_store,
            &laptop_key,
        ));
        let refused = ryeos_app::operator_authority::require_admitted_operator(
            &node.state,
            &context(&laptop_key, AuthorizedKeyPrincipalClass::LocalClient),
        )
        .expect_err("an operator-owned enrolled key is not the operator");
        assert!(
            format!("{refused:#}").contains("operator_key_required"),
            "{refused:#}"
        );
        assert!(
            ryeos_app::operator_authority::require_admitted_operator_or_this_node(
                &node.state,
                &context(&laptop_key, AuthorizedKeyPrincipalClass::LocalClient),
            )
            .is_err()
        );

        // Request authentication gives it exactly the listed role: its
        // capability, not the operator's wildcard.
        let grant = grant_of(&node, &laptop).expect("the grant was written");
        assert_eq!(effective_names(&node.state, &grant), vec![SCOPE.to_owned()]);

        // The configured operator key still passes the same judge.
        assert!(ryeos_app::operator_authority::is_operator_key(
            &node.state.config.app_root,
            &node.state.engine.trust_store,
            &operator_key,
        ));
        ryeos_app::operator_authority::require_admitted_operator(
            &node.state,
            &context(&operator_key, AuthorizedKeyPrincipalClass::LocalClient),
        )
        .expect("the configured operator is the operator");
    }

    #[tokio::test]
    async fn self_enrol_refuses_every_ineligible_key_with_the_one_code() {
        let mut node = node();
        // A key of another principal: it resolves to its own solo principal.
        let stranger = key(82);
        let error = handle(request(&stranger), caller(&stranger), node.state.clone())
            .await
            .unwrap_err();
        assert_eq!(code_of(error), NOT_ELIGIBLE);

        // The node key and the configured operator never enrol.
        let node_key = node.state.identity.signing_key().clone();
        for refused in [&node_key, node.operator.signing_key()] {
            let error = handle(request(refused), caller(refused), node.state.clone())
                .await
                .unwrap_err();
            assert_eq!(code_of(error), NOT_ELIGIBLE);
        }

        // A key of the record signing a request that names another key.
        let member_key = key(83);
        add_to_record(&mut node, &member_key);
        let error = handle(request(&stranger), caller(&member_key), node.state.clone())
            .await
            .unwrap_err();
        assert_eq!(code_of(error), NOT_ELIGIBLE);
        assert!(grant_of(&node, &stranger).is_none());
    }

    #[tokio::test]
    async fn self_enrol_refuses_an_authoring_key_and_a_retired_key() {
        let mut node = node();
        let authoring = key(84);
        let retired = key(85);
        add_to_record(&mut node, &authoring);
        add_to_record(&mut node, &retired);
        let pins = pinned_records(&node);
        {
            let state = Arc::get_mut(&mut node.state).unwrap();
            let engine = Arc::make_mut(&mut state.engine);
            let records = vec![
                ryeos_engine::trust::SignerRecord::new(
                    &authoring.public_key(),
                    "authoring",
                    ryeos_engine::trust::SignerRole::Authoring,
                    ryeos_engine::trust::SignerScope::authoring_default(),
                    ryeos_engine::trust::SignerStatus::Active,
                ),
                ryeos_engine::trust::SignerRecord::new(
                    &retired.public_key(),
                    "retired",
                    ryeos_engine::trust::SignerRole::Operator,
                    ryeos_engine::trust::SignerScope::operator_default(),
                    ryeos_engine::trust::SignerStatus::Retired,
                ),
            ];
            engine.trust_store = ryeos_engine::trust::TrustStore::from_registry(
                state.identity.verifying_key().clone(),
                records,
            )
            .unwrap()
            .with_succession_chain(&[])
            .with_principal_records(pins);
        }
        for refused in [&authoring, &retired] {
            let error = handle(request(refused), caller(refused), node.state.clone())
                .await
                .unwrap_err();
            assert_eq!(code_of(error), NOT_ELIGIBLE);
            assert!(grant_of(&node, refused).is_none());
        }
    }

    #[tokio::test]
    async fn self_enrol_refuses_when_the_operators_grant_is_gone() {
        let mut node = node();
        let laptop = key(86);
        add_to_record(&mut node, &laptop);
        std::fs::remove_file(
            node.state
                .config
                .authorized_keys_dir
                .join(format!("{}.toml", node.operator.fingerprint())),
        )
        .unwrap();
        let error = handle(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .unwrap_err();
        assert_eq!(code_of(error), NOT_ELIGIBLE);
    }

    #[tokio::test]
    async fn self_enrol_is_off_when_the_policy_was_never_admitted() {
        let mut node = node();
        let laptop = key(87);
        add_to_record(&mut node, &laptop);
        let state = Arc::get_mut(&mut node.state).unwrap();
        state.extensions = Arc::new(ryeos_app::extension_state::ExtensionState::new());
        let error = handle(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .unwrap_err();
        assert_eq!(code_of(error), NOT_ELIGIBLE);
    }

    #[tokio::test]
    async fn self_enrol_renew_rechecks_eligibility_and_waits_for_the_window() {
        let mut node = node();
        let laptop = key(88);
        add_to_record(&mut node, &laptop);
        handle(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .unwrap();

        // A fresh grant is not yet near its end.
        let early = handle_renew(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .unwrap_err();
        assert_eq!(code_of(early), NOT_ELIGIBLE);

        // Bring the grant inside the renewal window by re-dating it.
        let existing = grant_of(&node, &laptop).unwrap();
        let near_end = GrantTerms {
            expires_at: GrantExpiry::At(lillux::time::unix_secs_now() + RENEW_BEFORE / 2),
            authorized_by: existing.authorized_by.clone(),
            issued: existing.issued.clone(),
        };
        ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
            &node.state.config.authorized_keys_dir,
            &fingerprint(&laptop),
            &public_key_text(&laptop)["ed25519:".len()..],
            &existing.content,
            &existing.created_at,
            &near_end,
            &node.state.identity,
            WildcardPolicy::Reject,
            false,
            None,
            false,
        )
        .unwrap();

        let before = lillux::time::unix_secs_now();
        let renewed = handle_renew(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .expect("a grant inside the window renews");
        assert_eq!(renewed["scopes"], serde_json::json!([SCOPE]));
        let GrantExpiry::At(expires) = grant_of(&node, &laptop).unwrap().expires_at else {
            panic!("a renewed grant expires");
        };
        assert!(expires >= before + LIFETIME && expires <= before + LIFETIME + 60);

        // The renewal judges eligibility again: once the key's record is gone
        // from the owner graph the same request is refused.
        {
            let state = Arc::get_mut(&mut node.state).unwrap();
            let engine = Arc::make_mut(&mut state.engine);
            engine.trust_store = engine
                .trust_store
                .clone()
                .with_principal_records(Vec::new());
        }
        let existing = grant_of(&node, &laptop).unwrap();
        let near_end = GrantTerms {
            expires_at: GrantExpiry::At(lillux::time::unix_secs_now() + RENEW_BEFORE / 2),
            authorized_by: existing.authorized_by.clone(),
            issued: existing.issued.clone(),
        };
        ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
            &node.state.config.authorized_keys_dir,
            &fingerprint(&laptop),
            &public_key_text(&laptop)["ed25519:".len()..],
            &existing.content,
            &existing.created_at,
            &near_end,
            &node.state.identity,
            WildcardPolicy::Reject,
            false,
            None,
            false,
        )
        .unwrap();
        let refused = handle_renew(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .unwrap_err();
        assert_eq!(code_of(refused), NOT_ELIGIBLE);
    }

    #[tokio::test]
    async fn self_enrol_an_enrolled_key_cannot_enrol_another_key() {
        let mut node = node();
        let laptop = key(89);
        let phone = key(90);
        add_to_record(&mut node, &laptop);
        add_to_record(&mut node, &phone);
        handle(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .unwrap();
        // The enrolled laptop signs a request naming the phone's key.
        let error = handle(request(&phone), caller(&laptop), node.state.clone())
            .await
            .unwrap_err();
        assert_eq!(code_of(error), NOT_ELIGIBLE);
        assert!(grant_of(&node, &phone).is_none());
        // And its grant holds none of the scopes that would let it authorize.
        let grant = grant_of(&node, &laptop).unwrap();
        assert!(
            !grant
                .content
                .capability_names()
                .iter()
                .any(|scope| scope.contains("identity/authorize-key"))
        );
    }

    #[test]
    fn self_enrol_attempts_are_bounded_per_key_and_the_table_is_bounded() {
        let mut guard = AttemptGuard::default();
        let now = Instant::now();
        for _ in 0..ATTEMPTS_PER_WINDOW {
            assert!(guard.admit("fp:a", now));
        }
        assert!(
            !guard.admit("fp:a", now),
            "a key over its bound is refused, whatever its outcomes were"
        );
        assert!(guard.admit("fp:b", now), "another key is counted apart");
        assert!(
            guard.admit("fp:a", now + ATTEMPT_WINDOW + Duration::from_secs(1)),
            "the count lapses with the window"
        );
        let mut full = AttemptGuard::default();
        for index in 0..MAX_TRACKED_KEYS {
            assert!(full.admit(&format!("fp:{index}"), now));
        }
        assert!(!full.admit("fp:one-more", now));
    }

    #[tokio::test]
    async fn self_enrol_over_the_attempt_bound_is_refused_with_its_own_code() {
        let node = node();
        let spammer = key(91);
        let mut last = None;
        for _ in 0..=ATTEMPTS_PER_WINDOW {
            last = Some(
                handle(request(&spammer), caller(&spammer), node.state.clone())
                    .await
                    .unwrap_err(),
            );
        }
        assert_eq!(code_of(last.unwrap()), ATTEMPTS_EXCEEDED);
    }

    /// The node's own admission of the listed role turns away every
    /// capability the caps refuse, each with its typed code, naming the field
    /// and the role.
    #[test]
    fn self_enrol_the_node_admits_no_listed_capability_the_caps_refuse() {
        use ryeos_node_runtime::node_policy::sections::self_enrolment::{
            RoleRefusal, SELF_ENROLMENT_SCOPE_NOT_ENROLLABLE, SELF_ENROLMENT_SCOPE_UNKNOWN,
        };
        let node = node();
        let operator_scopes = vec!["*".to_owned()];
        let record = SelfEnrolmentRecord::Configured(SelfEnrolmentPolicy {
            schema: 1,
            principals: vec![node.owner.clone()],
            grant_lifetime_secs: LIFETIME,
            renew_before_secs: RENEW_BEFORE,
        });
        fn listed(capabilities: &[String]) -> PathRole<'_> {
            PathRole {
                field: "unknown_key.listed",
                role: LISTED_ROLE,
                capabilities,
            }
        }
        for (scope, code) in [
            // A service the test node does not install, and a capability of a
            // family that names no item at all.
            (
                "ryeos.execute.service.vault/list",
                SELF_ENROLMENT_SCOPE_UNKNOWN,
            ),
            ("ryeos.execute.tool.example", SELF_ENROLMENT_SCOPE_UNKNOWN),
        ] {
            let capabilities = vec![scope.to_owned()];
            let error = admit_policy(
                &node.state,
                &record,
                Some(&listed(&capabilities)),
                &operator_scopes,
            )
            .unwrap_err();
            let refusal = error
                .downcast_ref::<RoleRefusal>()
                .expect("a typed refusal");
            assert_eq!(refusal.code(), code, "{scope}");
            let text = format!("{error:#}");
            assert!(text.contains("`unknown_key.listed`"), "{text}");
            assert!(text.contains(LISTED_ROLE), "{text}");
        }
        // A service the node does install is refused as a service capability.
        let capabilities = vec!["ryeos.execute.service.vault/list".to_owned()];
        let facts = AdmissionFacts {
            operator_scopes: &operator_scopes,
            host_class: "local",
        };
        let refusal = record
            .admit(Some(&listed(&capabilities)), &facts, &|_| {
                ScopeSubject::Service
            })
            .unwrap_err();
        assert_eq!(refusal.code(), SELF_ENROLMENT_SCOPE_NOT_ENROLLABLE);
        // With no listed role named, the listed path is closed.
        assert!(!admit_policy(&node.state, &record, None, &operator_scopes).unwrap());
    }
}
