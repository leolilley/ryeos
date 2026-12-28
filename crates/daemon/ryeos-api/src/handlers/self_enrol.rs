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
use ryeos_node_runtime::identity::{AuthorizedBy, GrantExpiry, GrantTerms, WildcardPolicy};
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
    owner: ryeos_node_runtime::grant_body::PrincipalId,
    /// When the grant of the owner's key that bounds the enrolment stops
    /// authenticating; none: it does not.
    owner_expires: Option<u64>,
    /// The listed role's own lifetime, in seconds, read now.
    lifetime_secs: u64,
    /// The listed role's renewal lead, in seconds, read now.
    renew_before_secs: u64,
}

/// What the listed role says about an enrolled grant, read live now: its
/// lifetime and its renewal lead. A role with no lifetime in seconds, or no
/// renewal lead, enrols nobody: there is no default.
pub(super) fn role_enrolment_terms(
    state: &AppState,
    role: &str,
) -> Result<(u64, u64), HandlerError> {
    let live = ryeos_node_runtime::role::Role::read_live(
        &state.engine,
        role,
        state.identity.fingerprint(),
    )
    .map_err(|refusal| {
        tracing::warn!(%refusal, "the listed role cannot be read");
        refuse("the listed role cannot be read")
    })?;
    let lifetime = super::grant_terms::role_lifetime_limit(&live)?;
    let lead = live
        .limits
        .get(ryeos_node_runtime::node_policy::sections::self_enrolment::RENEW_BEFORE_LIMIT)
        .copied()
        .ok_or_else(|| HandlerError::Structured {
            code: "self_enrolment_renew_before_missing".to_owned(),
            status: 400,
            body: serde_json::json!({
                "error": format!(
                    "role `{role}` sets no `{}`; the node's owner sets it in the role",
                    ryeos_node_runtime::node_policy::sections::self_enrolment::RENEW_BEFORE_LIMIT
                ),
                "error_code": "self_enrolment_renew_before_missing",
                "role": role,
            }),
        })?;
    Ok((lifetime.secs, lead))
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
    // Never grant what the owner's own grants do not hold, with leave to pass
    // it on: the check a request by the enrolled key is judged by, so the
    // grant given now is one the chain still finds held.
    let bound_by = ryeos_app::launch_authority::enrolment_bound_by(
        state,
        &owner.principal,
        admitted.role().capabilities(),
        Some(&fingerprint),
    )
    .map_err(|_| refuse("the owner's grants cannot be read"))?
    .ok_or_else(|| refuse("a role capability is beyond the owner's own grants"))?;
    let owner_expires = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        &bound_by,
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .ok()
    .flatten()
    .and_then(|grant| match grant.expires_at {
        GrantExpiry::At(at) => Some(at),
        GrantExpiry::None => None,
    });

    let (lifetime_secs, renew_before_secs) = role_enrolment_terms(state, admitted.role().role())?;
    Ok(Eligible {
        lifetime_secs,
        renew_before_secs,
        owner_expires,
        owner: owner.principal.clone(),
        fingerprint,
        public_key_b64,
        evidence: EnrolmentEvidence {
            owner: principal,
            policy_generation: state.node_policy.generation_digest().to_owned(),
            via: via_text(&owner.via),
            bound_by,
        },
        admitted,
    })
}

/// The node admits an enrolled key under its own identity, recording the
/// enrolment evidence.
fn terms(eligible: &Eligible, ctx: &HandlerContext, now: u64) -> Result<GrantTerms, HandlerError> {
    Ok(GrantTerms {
        // Never later than the owner's own grant, which bounds it.
        expires_at: GrantExpiry::At({
            let lifetime = now + eligible.lifetime_secs;
            eligible
                .owner_expires
                .map_or(lifetime, |bound| lifetime.min(bound))
        }),
        authorized_by: AuthorizedBy::principal_request(
            &ctx.fingerprint,
            ctx.signed_request_digest.clone(),
        ),
        // Bounded by the owner's holdings now, at every request.
        issued: ryeos_node_runtime::identity::Issuance::enrolled(
            eligible.owner.clone(),
            &eligible.evidence.bound_by,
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

/// Write the enrolled grant with its authority log entry, admitted as the
/// key's own signed request.
#[allow(clippy::too_many_arguments)]
async fn apply_enrolment(
    state: &Arc<AppState>,
    ctx: &HandlerContext,
    eligible: &Eligible,
    terms: &GrantTerms,
    kind: &'static str,
    service: &'static str,
    bytes: Vec<u8>,
    replaces: Option<String>,
) -> Result<(), HandlerError> {
    let GrantExpiry::At(expires_at) = terms.expires_at else {
        return Err(HandlerError::Internal(
            "an enrolled grant always expires".to_owned(),
        ));
    };
    super::self_enrol_act::apply(
        state,
        ctx,
        super::self_enrol_act::Enrolled {
            kind,
            owner: eligible.owner.clone(),
            scopes: eligible.admitted.role().capabilities().to_vec(),
            expires_at,
            bound_by: eligible.evidence.bound_by.clone(),
            fingerprint: eligible.fingerprint.clone(),
            service,
        },
        super::grant_acts::GrantWrite {
            fingerprint: eligible.fingerprint.clone(),
            bytes,
            replaces,
        },
    )
    .await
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
        // The grant is an authority act, which takes the node's blocking
        // act lock, so it runs on a blocking thread.
        let state = Arc::clone(&state);
        return tokio::task::spawn_blocking(move || {
            super::self_enrol_open::grant(&state, &ctx, presented, &open)
        })
        .await
        .map_err(|error| {
            HandlerError::Internal(format!("the open grant task panicked: {error}"))
        })?;
    }
    let eligible = listed_eligibility(&state, presented)?;
    let now = lillux::time::unix_secs_now();
    let terms = terms(&eligible, &ctx, now)?;
    // A key that already holds a grant renews; saying so would tell a
    // caller which keys hold one. The one grant it replaces is an old
    // self-enrolment the node refuses to load: it holds nothing, and the new
    // enrolment takes its place.
    let path = state
        .config
        .authorized_keys_dir
        .join(format!("{}.toml", eligible.fingerprint));
    let replaces = if std::fs::symlink_metadata(&path).is_ok() {
        let refused =
            ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
                &eligible.fingerprint,
                &state.config.authorized_keys_dir,
                &state.identity,
            )
            .err()
            .is_some_and(|error| {
                matches!(
                error.downcast_ref::<ryeos_node_runtime::identity::AuthorizedKeyError>(),
                Some(
                    ryeos_node_runtime::identity::AuthorizedKeyError::EnrolmentPredatesOwnerBound {
                        ..
                    }
                )
            )
            });
        if !refused {
            return Err(not_eligible());
        }
        let bytes = std::fs::read(&path)
            .map_err(|error| HandlerError::Internal(format!("read the old grant: {error}")))?;
        Some(lillux::sha256_hex(&bytes))
    } else {
        None
    };
    let signed = ryeos_node_runtime::identity::render_new_authorized_key_toml(
        &eligible.fingerprint,
        &eligible.public_key_b64,
        &enrolled_content(&eligible)?,
        &lillux::time::iso8601_from_unix_secs(now),
        &terms,
        state.identity.signing_key(),
        ryeos_node_runtime::identity::AuthorizedKeySubject::LocalClient,
    )
    .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    apply_enrolment(
        &state,
        &ctx,
        &eligible,
        &terms,
        ryeos_node_runtime::act_applier::GRANT_ISSUE_KIND,
        "identity/self-enrol",
        signed.into_bytes(),
        replaces,
    )
    .await?;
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
    if now.saturating_add(eligible.renew_before_secs) < expires {
        return Err(not_eligible());
    }

    let terms = terms(&eligible, &ctx, now)?;
    let plan = ryeos_node_runtime::identity::plan_authorized_key_reconcile_for_subject(
        &state.config.authorized_keys_dir,
        &eligible.fingerprint,
        &eligible.public_key_b64,
        &enrolled_content(&eligible)?,
        &lillux::time::iso8601_from_unix_secs(now),
        &terms,
        &state.identity,
        WildcardPolicy::Reject,
        false,
        ryeos_node_runtime::identity::AuthorizedKeySubject::LocalClient,
        false,
    )
    .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    apply_enrolment(
        &state,
        &ctx,
        &eligible,
        &terms,
        ryeos_node_runtime::act_applier::GRANT_RENEW_KIND,
        "identity/self-enrol-renew",
        plan.signed,
        plan.expected_hash,
    )
    .await?;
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
            &facts(&operator_scopes),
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

fn facts(operator_scopes: &[String]) -> AdmissionFacts<'_> {
    AdmissionFacts { operator_scopes }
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
        .admit(listed, &facts(operator_scopes), &|scope| {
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
#[path = "self_enrol_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "self_enrol_bound_tests.rs"]
mod bound_tests;
