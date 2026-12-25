//! `identity/self-enrol` and `identity/self-enrol-renew`: a key that holds no
//! grant enrols itself, under the operator's signed `self_enrolment` policy.
//!
//! The request is signed by the key being enrolled and reaches the node
//! through the one route verifier that admits a key with no grant (see
//! `routes::invokers::self_certified_invocation`). Eligibility is judged here,
//! once, when the grant is written or renewed; every later request runs under
//! the grant's scopes like any key's.
//!
//! A key is eligible when all of these hold, and every failure of any of them
//! returns the same code, [`NOT_ELIGIBLE`], so the entry reveals nothing about
//! who is listed, retired or already holds a grant:
//! - the policy is on, and the key's owner (a pinned record or a lineage) is a
//!   principal the policy lists;
//! - the configured operator's own grant is current and still covers every
//!   policy scope, and the scopes are within the node's host-class floor;
//! - the key is not the node key, an authoring key or the configured operator;
//! - the key is not retired or revoked (it then has no owner).
//!
//! The grant carries exactly the policy's scopes and expires after the policy's
//! lifetime. It records the owner the key resolved to and the policy generation
//! as evidence, so that a later move of the owner ends it.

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
    AdmissionFacts, AdmittedSelfEnrolment, EnrolmentEvidence, ScopeSubject, SelfEnrolmentRecord,
};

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

fn not_eligible() -> HandlerError {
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
    /// The identity the key resolved to, as the act's actor.
    owner: ryeos_node_runtime::identity::PrincipalId,
    /// When the owner's bounding grant ends; none: it does not.
    owner_expires: Option<u64>,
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

/// Judge the key named by the request. Every refusal is [`not_eligible`]; the
/// reason is logged, never returned.
fn eligibility(
    state: &AppState,
    ctx: &HandlerContext,
    request: &Request,
) -> Result<Eligible, HandlerError> {
    let refuse = |reason: &str| {
        tracing::info!(reason, "self-enrolment refused");
        not_eligible()
    };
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

    let Some(admitted) = state.extensions.get::<AdmittedSelfEnrolment>() else {
        return Err(refuse("self-enrolment is off on this node"));
    };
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

    let now = lillux::time::unix_secs_now();
    let owner = trust
        .owner_for(&fingerprint)
        .map_err(|error| refuse(error.code()))?;
    let principal = owner.principal.to_string();
    if !admitted.policy().lists_principal(&principal) {
        return Err(refuse("the key's owner is not a listed principal"));
    }

    let operator_scopes =
        operator_scopes(state, now).ok_or_else(|| refuse("the operator's grant is not current"))?;
    let facts = AdmissionFacts {
        operator_scopes: &operator_scopes,
        host_class: &state.isolation.inspection().host_class,
    };
    admitted
        .recheck(&facts)
        .map_err(|refusal| refuse(refusal.code()))?;
    // Never grant what the owner's own grants do not hold.
    let bound_by = ryeos_app::launch_authority::identity_holding_grant(
        state,
        &owner.principal,
        &admitted.policy().scopes,
        Some(&fingerprint),
        true,
    )
    .map_err(|_| refuse("the owner's grants cannot be read"))?
    .ok_or_else(|| refuse("a policy scope is beyond the owner's own grants"))?;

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
    Ok(Eligible {
        owner_expires,
        fingerprint,
        public_key_b64: base64::engine::general_purpose::STANDARD.encode(public_key.raw_bytes()),
        evidence: EnrolmentEvidence {
            owner: principal,
            policy_generation: state.node_policy.generation_digest().to_owned(),
            via: via_text(&owner.via),
            bound_by,
        },
        owner: owner.principal,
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
        // Never later than the owner's own grant, which bounds it.
        expires_at: GrantExpiry::At({
            let lifetime = now + eligible.admitted.policy().grant_lifetime_secs;
            eligible
                .owner_expires
                .map_or(lifetime, |bound| lifetime.min(bound))
        }),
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

/// The enrolled grant: held by the owner the evidence names, giving the
/// policy's scopes.
fn enrolled_content(
    eligible: &Eligible,
) -> Result<ryeos_node_runtime::identity::GrantContent, HandlerError> {
    let holder = eligible
        .evidence
        .owner
        .parse()
        .map_err(|error| HandlerError::Internal(format!("enrolment owner: {error:#}")))?;
    Ok(ryeos_node_runtime::identity::GrantContent::direct_any(
        holder,
        ENROLLED_LABEL,
        &eligible.admitted.policy().scopes,
    ))
}

fn response(eligible: Eligible, terms: &GrantTerms) -> Result<Value, HandlerError> {
    serde_json::to_value(Response {
        fingerprint: eligible.fingerprint,
        scopes: eligible.admitted.policy().scopes.clone(),
        expires_at: terms.expires_at.to_grant_text(),
        owner: eligible.evidence.owner,
        policy_generation: eligible.evidence.policy_generation,
    })
    .map_err(|error| HandlerError::Internal(error.to_string()))
}

/// Write the enrolled grant with its authority log entry, admitted as the
/// key's own signed request.
#[allow(clippy::too_many_arguments)]
fn apply_enrolment(
    state: &AppState,
    ctx: &HandlerContext,
    eligible: &Eligible,
    terms: &GrantTerms,
    kind: &str,
    service: &str,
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
            scopes: &eligible.admitted.policy().scopes,
            expires_at,
            bound_by: &eligible.evidence.bound_by,
            fingerprint: &eligible.fingerprint,
            service,
        },
        super::grant_acts::GrantWrite {
            fingerprint: eligible.fingerprint.clone(),
            bytes,
            replaces,
        },
    )
}

// ── identity/self-enrol ─────────────────────────────────────────────────

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    admit_attempt(&ctx.fingerprint)?;
    let eligible = eligibility(&state, &ctx, &req)?;
    let now = lillux::time::unix_secs_now();
    let terms = terms(&state, &eligible, &ctx, now)?;
    // A key that already holds a grant renews; saying so would tell a
    // caller which keys hold one.
    if state
        .config
        .authorized_keys_dir
        .join(format!("{}.toml", eligible.fingerprint))
        .exists()
    {
        return Err(not_eligible());
    }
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
        None,
    )?;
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
    )?;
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

/// Load the node's `self_enrolment` policy against the installed services, the
/// offline-operation table, the operator's own grant and the node's host
/// class. A policy with a scope that is not enrollable refuses the node's
/// start, naming the scope. Returns whether self-enrolment is on; when it is,
/// the admitted policy is kept in the state's extensions for the service to
/// judge again at every issue.
pub fn admit_policy_at_startup(state: &AppState) -> anyhow::Result<bool> {
    use anyhow::Context as _;
    let record = SelfEnrolmentRecord::of(&state.node_policy);
    if record.enabled_policy().is_none() {
        return Ok(false);
    }
    let now = lillux::time::unix_secs_now();
    let operator_scopes = operator_scopes(state, now).context(
        "self_enrolment names principals but the configured operator holds no current grant",
    )?;
    admit_policy(state, &record, &operator_scopes)
}

/// Judge the record against the node's facts, keeping the admitted policy
/// when self-enrolment is on.
fn admit_policy(
    state: &AppState,
    record: &SelfEnrolmentRecord,
    operator_scopes: &[String],
) -> anyhow::Result<bool> {
    let facts = AdmissionFacts {
        operator_scopes,
        host_class: &state.isolation.inspection().host_class,
    };
    let admitted = record
        .admit(&facts, &|scope| classify_scope(state, scope))
        .map_err(|refusal| anyhow::Error::new(refusal).context("load the self_enrolment policy"))?;
    match admitted {
        Some(admitted) => {
            state.extensions.insert(Arc::new(admitted));
            Ok(true)
        }
        None => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_node_runtime::node_policy::sections::self_enrolment::SelfEnrolmentPolicy;

    fn key(byte: u8) -> lillux::crypto::Ed25519SigningKey {
        lillux::crypto::Ed25519SigningKey::from_seed(&[byte; 32])
    }

    fn fingerprint(key: &lillux::crypto::Ed25519SigningKey) -> String {
        lillux::signature::compute_fingerprint(&key.public_key())
    }

    fn public_key_text(key: &lillux::crypto::Ed25519SigningKey) -> String {
        format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())
        )
    }

    const SCOPE: &str = "ryeos.execute.service.vault/list";
    const LIFETIME: u64 = 3_600;
    const RENEW_BEFORE: u64 = 600;

    /// A test node whose configured operator holds a wildcard grant, whose
    /// owner principal the policy lists, and whose policy is admitted.
    // Fields drop in declaration order: the state lets go of the store before
    // the store is released, and the directory goes last.
    struct Node {
        state: Arc<AppState>,
        operator: ryeos_node_runtime::identity::NodeIdentity,
        owner: String,
        /// Keys added to the operator's pinned principal record, in order.
        added: Vec<lillux::crypto::Ed25519SigningKey>,
        /// Keys the record then retired, in order.
        retired: Vec<lillux::crypto::Ed25519SigningKey>,
        _store: ryeos_app::test_support::TestStateStore,
        _tmp: tempfile::TempDir,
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
            scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            grant_lifetime_secs: LIFETIME,
            renew_before_secs: RENEW_BEFORE,
        });
        state.node_policy = Arc::new(
            (*state.node_policy)
                .clone()
                .with_test_record(Arc::new(record.clone())),
        );
        state
            .extensions
            .insert(Arc::new(AdmittedSelfEnrolment::unchecked_for_tests(
                match &record {
                    SelfEnrolmentRecord::Configured(policy) => policy.clone(),
                    _ => unreachable!("the record was built configured"),
                },
            )));
        crate::test_support::start_authority_log(&state);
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

    fn node() -> Node {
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

    fn caller(key: &lillux::crypto::Ed25519SigningKey) -> HandlerContext {
        HandlerContext::new(format!("fp:{}", fingerprint(key)), Vec::new(), true)
            .with_signed_request_digest(Some("b".repeat(64)))
            .with_fresh_act(true)
    }

    fn request(key: &lillux::crypto::Ed25519SigningKey) -> Request {
        Request {
            public_key: public_key_text(key),
        }
    }

    fn code_of(error: HandlerError) -> String {
        match error {
            HandlerError::Structured { code, .. } => code,
            other => panic!("expected a typed refusal, got {other:?}"),
        }
    }

    fn grant_of(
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
    async fn self_enrol_writes_exactly_the_policy_scopes_and_expiry_for_a_key_added_to_the_owners_record()
     {
        let mut node = node();
        let laptop = key(81);
        add_to_record(&mut node, &laptop);
        let before = lillux::time::unix_secs_now();

        let response = handle(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .expect("a key joined to the operator's owner enrols");
        assert_eq!(response["scopes"], serde_json::json!([SCOPE]));
        assert_eq!(response["owner"], node.owner.as_str());

        let grant = grant_of(&node, &laptop).expect("the grant was written");
        assert_eq!(grant.gate_scopes(), vec![SCOPE.to_owned()]);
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
    /// refuses it, and request authentication gives it exactly the scopes its
    /// enrolment names, with no operator standing. The configured operator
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

        // Request authentication gives it exactly its enrolment's scopes: the
        // policy's scope, not the operator's wildcard.
        let grant = grant_of(&node, &laptop).expect("the grant was written");
        let effective = grant.gate_scopes();
        assert_eq!(effective, vec![SCOPE.to_owned()]);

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

    /// Until a role says what an enrolled key may do, the node's own admission
    /// of the policy turns every scope away, each with its typed code.
    #[test]
    fn self_enrol_the_node_admits_no_scope_until_roles_say_what_an_enrolled_key_may_do() {
        use ryeos_node_runtime::node_policy::sections::self_enrolment::{
            SELF_ENROLMENT_SCOPE_NOT_ENROLLABLE, SELF_ENROLMENT_SCOPE_UNKNOWN,
        };
        let node = node();
        let operator_scopes = vec!["*".to_owned()];
        for (scope, code) in [
            // A service the test node does not install, and a scope of a
            // family that names no item at all.
            (
                "ryeos.execute.service.vault/list",
                SELF_ENROLMENT_SCOPE_UNKNOWN,
            ),
            ("ryeos.execute.tool.example", SELF_ENROLMENT_SCOPE_UNKNOWN),
        ] {
            let record = SelfEnrolmentRecord::Configured(SelfEnrolmentPolicy {
                schema: 1,
                principals: vec![node.owner.clone()],
                scopes: vec![scope.to_owned()],
                grant_lifetime_secs: LIFETIME,
                renew_before_secs: RENEW_BEFORE,
            });
            let error = admit_policy(&node.state, &record, &operator_scopes).unwrap_err();
            let refusal = error
                .downcast_ref::<ryeos_node_runtime::node_policy::sections::self_enrolment::SelfEnrolmentRefusal>()
                .expect("a typed refusal");
            assert_eq!(refusal.code(), code, "{scope}");
        }
        // A service the node does install is refused as a service scope.
        let record = SelfEnrolmentRecord::Configured(SelfEnrolmentPolicy {
            schema: 1,
            principals: vec![node.owner.clone()],
            scopes: vec!["ryeos.execute.service.vault/list".to_owned()],
            grant_lifetime_secs: LIFETIME,
            renew_before_secs: RENEW_BEFORE,
        });
        let facts = AdmissionFacts {
            operator_scopes: &operator_scopes,
            host_class: "local",
        };
        let refusal = record
            .admit(&facts, &|_| ScopeSubject::Service)
            .unwrap_err();
        assert_eq!(refusal.code(), SELF_ENROLMENT_SCOPE_NOT_ENROLLABLE);
    }

    fn log_entries(node: &Node) -> Vec<ryeos_node_runtime::authority_log::Entry> {
        ryeos_node_runtime::act_applier::Applier {
            app_root: &node.state.config.app_root,
            held: node.state.controller_lifetime.as_ref(),
            node_key: node.state.identity.signing_key(),
            retention: None,
            now: lillux::time::unix_secs_now(),
        }
        .entries()
        .unwrap()
    }

    fn enrolled_node(seed: u8) -> (Node, lillux::crypto::Ed25519SigningKey) {
        let mut node = node();
        let laptop = key(seed);
        add_to_record(&mut node, &laptop);
        (node, laptop)
    }

    #[tokio::test]
    async fn an_enrolment_entry_records_the_request_the_policy_and_the_owner_grant_that_bounds_it()
    {
        let (node, laptop) = enrolled_node(82);
        let before = log_entries(&node).len();
        handle(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .unwrap();
        let entries = log_entries(&node);
        assert_eq!(entries.len(), before + 1, "one entry for the enrolment");
        let entry = entries.last().unwrap();
        assert_eq!(entry.envelope.kind, "grant_issue");
        let body = entry.body.as_ref().expect("the body is held");
        assert_eq!(body.actor.to_string(), node.owner, "the owner is the actor");
        let act = &body.act;
        assert_eq!(act["via"], "self_enrolment");
        assert_eq!(act["request_digest"], "b".repeat(64));
        assert_eq!(act["signer"], format!("fp:{}", fingerprint(&laptop)));
        assert_eq!(act["scopes"], serde_json::json!([SCOPE]));
        assert_eq!(
            act["policy"]["generation"],
            node.state.node_policy.generation_digest()
        );
        assert_eq!(
            act["bound_by"]["key"],
            format!("fp:{}", node.operator.fingerprint())
        );
        let operator_grant = std::fs::read(
            node.state
                .config
                .authorized_keys_dir
                .join(format!("{}.toml", node.operator.fingerprint())),
        )
        .unwrap();
        assert_eq!(
            act["bound_by"]["grant_digest"],
            lillux::cas::sha256_hex(&operator_grant)
        );
    }

    #[tokio::test]
    async fn a_call_that_is_not_a_fresh_act_enrols_nothing() {
        let (node, laptop) = enrolled_node(83);
        let before = log_entries(&node).len();
        let error = handle(
            request(&laptop),
            caller(&laptop).with_fresh_act(false),
            node.state.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(code_of(error), "fresh_request_required");
        assert!(grant_of(&node, &laptop).is_none());
        assert_eq!(log_entries(&node).len(), before);
    }

    /// What the applier is asked to write for `laptop`, as the handler
    /// worked it out, so a test can change one thing in it.
    fn enrolled<'a>(
        node: &'a Node,
        laptop: &'a lillux::crypto::Ed25519SigningKey,
        scopes: &'a [String],
        kind: &'a str,
    ) -> crate::handlers::self_enrol_act::Enrolled<'a> {
        crate::handlers::self_enrol_act::Enrolled {
            kind,
            owner: node
                .state
                .engine
                .trust_store
                .owner_for(&fingerprint(laptop))
                .unwrap()
                .principal,
            scopes,
            expires_at: lillux::time::unix_secs_now() + LIFETIME,
            bound_by: node.operator.fingerprint(),
            fingerprint: fingerprint_leak(laptop),
            service: "identity/self-enrol",
        }
    }

    fn fingerprint_leak(key: &lillux::crypto::Ed25519SigningKey) -> &'static str {
        Box::leak(fingerprint(key).into_boxed_str())
    }

    fn write_of(
        node: &Node,
        laptop: &lillux::crypto::Ed25519SigningKey,
        replaces: Option<String>,
    ) -> super::super::grant_acts::GrantWrite {
        super::super::grant_acts::GrantWrite {
            fingerprint: fingerprint(laptop),
            bytes: format!("{}-{}", fingerprint(laptop), node.owner).into_bytes(),
            replaces,
        }
    }

    #[tokio::test]
    async fn a_scope_the_policy_does_not_list_or_the_owner_no_longer_holds_is_refused_with_the_log_unchanged()
     {
        let (node, laptop) = enrolled_node(84);
        let before = log_entries(&node).len();

        let unlisted = vec!["ryeos.execute.service.other/thing".to_owned()];
        let error = super::super::self_enrol_act::apply(
            &node.state,
            &caller(&laptop),
            enrolled(&node, &laptop, &unlisted, "grant_issue"),
            write_of(&node, &laptop, None),
        )
        .unwrap_err();
        assert_eq!(code_of(error), "scope_not_enrollable");

        // The owner's grant gone between the handler's read and the apply.
        std::fs::remove_file(
            node.state
                .config
                .authorized_keys_dir
                .join(format!("{}.toml", node.operator.fingerprint())),
        )
        .unwrap();
        let listed = vec![SCOPE.to_owned()];
        let error = super::super::self_enrol_act::apply(
            &node.state,
            &caller(&laptop),
            enrolled(&node, &laptop, &listed, "grant_issue"),
            write_of(&node, &laptop, None),
        )
        .unwrap_err();
        assert_eq!(code_of(error), "issuer_not_holding");

        // An expiry past the policy's lifetime.
        let mut long = enrolled(&node, &laptop, &listed, "grant_issue");
        long.expires_at += 10 * LIFETIME;
        let error = super::super::self_enrol_act::apply(
            &node.state,
            &caller(&laptop),
            long,
            write_of(&node, &laptop, None),
        )
        .unwrap_err();
        assert!(matches!(
            code_of(error).as_str(),
            "enrolment_expiry_too_long" | "issuer_not_holding"
        ),);
        assert_eq!(log_entries(&node).len(), before);
        assert!(grant_of(&node, &laptop).is_none());
    }

    #[tokio::test]
    async fn a_renewal_that_read_a_grant_that_has_changed_is_refused() {
        let (node, laptop) = enrolled_node(85);
        handle(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .unwrap();
        let before = log_entries(&node).len();
        let listed = vec![SCOPE.to_owned()];
        let error = super::super::self_enrol_act::apply(
            &node.state,
            &caller(&laptop),
            enrolled(&node, &laptop, &listed, "grant_renew"),
            write_of(&node, &laptop, Some("0".repeat(64))),
        )
        .unwrap_err();
        assert!(
            matches!(error, HandlerError::Conflict(_)),
            "a stale digest is a conflict: {error:?}"
        );
        assert_eq!(log_entries(&node).len(), before);
    }

    #[tokio::test]
    async fn revoking_the_owners_grant_withdraws_the_enrolled_key_naming_what_it_cascaded_from() {
        let (node, laptop) = enrolled_node(86);
        handle(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .unwrap();
        let planned = ryeos_node_runtime::identity::plan_revocation_cascade(
            &node.state.config.authorized_keys_dir,
            node.operator.fingerprint(),
            false,
            &[],
            &node.state.identity,
        )
        .unwrap();
        let enrolled_step = planned
            .iter()
            .find(|step| step.fingerprint == fingerprint(&laptop))
            .expect("the enrolled grant is withdrawn with the grant that bounds it");
        assert_eq!(
            enrolled_step.cascaded_from.as_deref(),
            Some(node.operator.fingerprint())
        );
    }

    /// A real enrolled grant of `key` bounded by the owner's key `bound_by`,
    /// admitted through the applier as the key's own request.
    fn enrol_under(
        node: &Node,
        key: &lillux::crypto::Ed25519SigningKey,
        bound_by: &str,
    ) -> Result<(), HandlerError> {
        let owner = node
            .state
            .engine
            .trust_store
            .owner_for(&fingerprint(key))
            .unwrap()
            .principal;
        let scopes = vec![SCOPE.to_owned()];
        let expires_at = lillux::time::unix_secs_now() + LIFETIME;
        let evidence = EnrolmentEvidence {
            owner: owner.to_string(),
            policy_generation: node.state.node_policy.generation_digest().to_owned(),
            via: "solo".to_owned(),
            bound_by: bound_by.to_owned(),
        };
        let signed = ryeos_node_runtime::identity::render_new_authorized_key_toml(
            &fingerprint(key),
            &base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes()),
            &ryeos_node_runtime::identity::GrantContent::direct_any(
                owner.clone(),
                ENROLLED_LABEL,
                &scopes,
            ),
            "2026-01-01T00:00:00Z",
            &GrantTerms {
                expires_at: GrantExpiry::At(expires_at),
                authorized_by: AuthorizedBy::principal_request(&fingerprint(key), None),
                issued: ryeos_node_runtime::identity::Issuance::admission(
                    owner.clone(),
                    evidence.to_granted_by(),
                ),
            },
            node.state.identity.signing_key(),
            ryeos_node_runtime::identity::AuthorizedKeySubject::LocalClient,
        )
        .unwrap();
        super::super::self_enrol_act::apply(
            &node.state,
            &caller(key),
            crate::handlers::self_enrol_act::Enrolled {
                kind: "grant_issue",
                owner,
                scopes: &scopes,
                expires_at,
                bound_by,
                fingerprint: &fingerprint(key),
                service: "identity/self-enrol",
            },
            super::super::grant_acts::GrantWrite {
                fingerprint: fingerprint(key),
                bytes: signed.into_bytes(),
                replaces: None,
            },
        )
    }

    #[tokio::test]
    async fn an_enrolled_key_bounds_no_further_enrolment() {
        let mut node = node();
        let (first, second) = (key(87), key(88));
        add_to_record(&mut node, &first);
        add_to_record(&mut node, &second);
        handle(request(&first), caller(&first), node.state.clone())
            .await
            .unwrap();
        let before = log_entries(&node).len();
        let error = enrol_under(&node, &second, &fingerprint(&first)).unwrap_err();
        assert_eq!(code_of(error), "issuer_not_holding");
        assert!(grant_of(&node, &second).is_none());
        assert_eq!(log_entries(&node).len(), before);
    }

    #[tokio::test]
    async fn a_grant_and_an_enrolment_landing_between_the_plan_and_the_apply_are_withdrawn_too() {
        let mut node = node();
        let (bounding, enrolled_key, passed_on) = (key(90), key(91), key(92));
        add_to_record(&mut node, &bounding);
        add_to_record(&mut node, &enrolled_key);
        add_to_record(&mut node, &passed_on);
        crate::test_support::grant_key(&node.state, &bounding, &[SCOPE]);
        let bounding_fp = fingerprint(&bounding);
        let operator_fp = node.operator.fingerprint().to_owned();
        let call = crate::test_support::gated(
            &node.state,
            HandlerContext::new_with_authority(
                format!("fp:{operator_fp}"),
                vec!["*".to_owned()],
                true,
                Some(ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::LocalClient),
                None,
            )
            .with_signed_request_digest(Some("c".repeat(64))),
            "ryeos.execute.service.identity/revoke-key",
        );
        let protected = [operator_fp.clone()];
        let mut landed = false;
        let revoked = super::super::revoke_pass::withdraw_all(
            &node.state,
            &call,
            &super::super::revoke_pass::Revocation {
                fingerprint: &bounding_fp,
                reason: "key compromised",
                revoked_by: &operator_fp,
                keep_delegates: false,
                protected: &protected,
            },
            |pass| {
                if pass != 0 || landed {
                    return;
                }
                landed = true;
                // A grant the bounding key passes on, and an enrolment under
                // it, both after the plan and before its apply.
                let owner = node
                    .state
                    .engine
                    .trust_store
                    .owner_for(&fingerprint(&passed_on))
                    .unwrap()
                    .principal;
                ryeos_node_runtime::identity::create_authorized_key_toml(
                    &node.state.config.authorized_keys_dir,
                    &fingerprint(&passed_on),
                    &base64::engine::general_purpose::STANDARD
                        .encode(passed_on.public_key().raw_bytes()),
                    &ryeos_node_runtime::identity::GrantContent::for_tests(
                        "passed-on",
                        &[SCOPE.to_owned()],
                    ),
                    "2026-01-01T00:00:00Z",
                    &GrantTerms {
                        expires_at: GrantExpiry::At(4_000_000_000),
                        authorized_by: AuthorizedBy::principal_request(&bounding_fp, None),
                        issued: ryeos_node_runtime::identity::Issuance::passed_on(
                            owner,
                            &bounding_fp,
                        ),
                    },
                    node.state.identity.signing_key(),
                )
                .unwrap();
                enrol_under(&node, &enrolled_key, &bounding_fp).unwrap();
            },
        )
        .unwrap();
        for late in [&passed_on, &enrolled_key] {
            assert!(
                grant_of(&node, late).is_none(),
                "the grant that landed in the gap is withdrawn"
            );
            let receipt = revoked
                .iter()
                .find(|receipt| receipt.fingerprint == fingerprint(late))
                .expect("its withdrawal is reported");
            assert_eq!(receipt.cascaded_from.as_deref(), Some(bounding_fp.as_str()));
            assert!(!receipt.already_revoked);
        }
        assert!(grant_of(&node, &bounding).is_none());
    }
}
