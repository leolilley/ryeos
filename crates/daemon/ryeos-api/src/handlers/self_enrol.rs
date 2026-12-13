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
use ryeos_node_runtime::identity::{
    AuthorizedBy, AuthorizedKeyCreateError, GrantExpiry, GrantTerms, WildcardPolicy,
};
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

/// The membership classes `principal` holds or ever held: the class of every
/// key an admission token admitted for `principal` (the principal recorded at
/// admission), and of every admitted key whose owner is now `principal`, read
/// from the durable admitted-member records, never from the key's current
/// grant. A grant that was revoked, removed or can no longer be read leaves
/// the class in force, and so does retiring the admitted key from the
/// principal's record: the class stays with the principal. `Err` when the
/// records cannot be judged, or a member key's owner is ambiguous; either
/// refuses the enrolment.
fn member_classes_of(state: &AppState, principal: &str) -> Result<Vec<String>, String> {
    use ryeos_engine::trust::OwnerRefusal;
    let members = ryeos_node_runtime::admission_token::admitted_members(
        &state.config.app_root,
        &state.identity,
    )?;
    let mut classes = Vec::new();
    for (fingerprint, class, admitted_for) in members {
        if admitted_for == principal && !classes.contains(&class) {
            classes.push(class.clone());
        }
        match state.engine.trust_store.owner_for(&fingerprint) {
            Ok(owner) if owner.principal.to_string() == principal => {
                if !classes.contains(&class) {
                    classes.push(class);
                }
            }
            Ok(_) => {}
            // A stopped key owns nothing now; the principal it was admitted
            // for, recorded above, keeps its class.
            Err(OwnerRefusal::KeyNotActive { .. }) => {}
            Err(other) => return Err(other.code().to_owned()),
        }
    }
    Ok(classes)
}

/// When the owner `principal` holds a membership class, every enrolled scope
/// must sit inside that class's scope ceiling; otherwise the key is not
/// eligible. The scope list is never narrowed to fit.
fn member_ceilings_hold(
    state: &AppState,
    principal: &str,
    scopes: &[String],
) -> Result<(), &'static str> {
    use ryeos_node_runtime::node_policy::sections::membership::MembershipPolicy;
    // A snapshot with no membership policy cannot say what a member may hold:
    // refuse, never pass.
    let Ok(policy) = state.node_policy.require::<MembershipPolicy>() else {
        return Err("the node's membership policy is missing");
    };
    let classes = member_classes_of(state, principal)
        .map_err(|_| "the owner's membership class cannot be established")?;
    let authorizer = ryeos_runtime::authorizer::Authorizer::new();
    for class in classes {
        let Some(class) = policy.classes.get(&class) else {
            return Err("the owner's membership class is not in the membership policy");
        };
        for scope in scopes {
            let inside = authorizer
                .authorize(
                    &class.scope_ceiling,
                    &ryeos_runtime::authorizer::AuthorizationPolicy::require(scope),
                )
                .is_ok();
            if !inside {
                return Err("a policy scope is beyond the owner's membership class ceiling");
            }
        }
    }
    Ok(())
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
    let key_b64 = request
        .public_key
        .strip_prefix("ed25519:")
        .ok_or_else(|| HandlerError::BadRequest("public_key must be `ed25519:<base64>`".into()))?;
    let key_bytes = base64::engine::general_purpose::STANDARD
        .decode(key_b64)
        .map_err(|error| {
            HandlerError::BadRequest(format!("invalid base64 in public_key: {error}"))
        })?;
    let key_bytes: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| HandlerError::BadRequest("an ed25519 public key is 32 bytes".into()))?;
    let public_key = lillux::crypto::VerifyingKey::from_bytes(&key_bytes)
        .map_err(|_| HandlerError::BadRequest("public_key is not an ed25519 key".into()))?;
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
        // The admitted policy re-checks with the gap list it was admitted
        // under.
        gaps: None,
    };
    admitted
        .recheck(&facts)
        .map_err(|refusal| refuse(refusal.code()))?;
    // Never grant what an admitted member of the owner's class could not hold.
    member_ceilings_hold(state, &principal, &admitted.policy().scopes).map_err(&refuse)?;

    Ok(Eligible {
        fingerprint,
        public_key_b64: key_b64.to_owned(),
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
    required_caps: &[],
    handler: |params, ctx, state| {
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
    required_caps: &[],
    handler: |params, ctx, state| {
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
    let Ok(verified) = ryeos_executor::executor::resolve_and_verify(
        &state.engine,
        &plan_ctx,
        &format!("service:{subject}"),
        Some("service"),
    ) else {
        return ScopeSubject::Unresolved;
    };
    let extra = &verified.resolved.metadata.extra;
    match (
        ryeos_app::service_registry::extract_service_class(extra),
        ryeos_app::service_registry::extract_issues_authority(extra),
    ) {
        (Ok(class), Ok(issues_authority)) => ScopeSubject::Service {
            operator_only: class == ryeos_app::service_registry::ServiceClass::OperatorOnly,
            issues_authority,
        },
        _ => ScopeSubject::Unresolved,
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
    let gaps = match load_gap_list(state) {
        Ok(gaps) => Some(gaps),
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "the signed service-class gap list is unavailable");
            None
        }
    };
    admit_policy(state, &record, &operator_scopes, gaps.as_ref())
}

/// Path of the signed service-class gap item, relative to the config root.
const GAP_ITEM_PATH: &str = "ryeos/core/service-class-gaps.yaml";

/// Read the signed service-class gap item from the installed core bundle,
/// verifying its signature against the node's trust store. Absent, unreadable
/// or unverified is an error, never an empty list.
pub fn load_gap_list(
    state: &AppState,
) -> anyhow::Result<ryeos_node_runtime::node_policy::sections::self_enrolment::ServiceGapList> {
    use ryeos_engine::config_loading::ConfigLoadContext;
    let engine = &state.engine;
    let roots = engine.resolution_roots(
        None,
        ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
        ),
    );
    let load_context = ConfigLoadContext {
        roots: &roots,
        parsers: &engine.parser_dispatcher,
        kinds: &engine.kinds,
        trust_store: &engine.trust_store,
        project_authority: None,
    };
    let candidates = roots
        .ordered
        .iter()
        .map(|root| {
            let path = root.ai_root.join("config").join(GAP_ITEM_PATH);
            let bundle = root
                .content_root
                .as_ref()
                .and_then(|content| content.canonicalize().ok())
                .and_then(|content| {
                    engine
                        .registered_bundle_name_at(&content)
                        .map(str::to_owned)
                });
            (path, bundle)
        })
        .collect::<Vec<_>>();
    let path = select_gap_item(&candidates)?;
    // The item must be signed by the key that signs the core bundle itself.
    let core_ai_root = roots
        .ordered
        .iter()
        .find(|root| root.ai_root.join("config").join(GAP_ITEM_PATH) == path)
        .map(|root| root.ai_root.clone())
        .ok_or_else(|| anyhow::anyhow!("the gap item's root is not a resolution root"))?;
    let manifest = ryeos_bundle::manifest::load_verified_manifest(
        &core_ai_root,
        GAP_ITEM_BUNDLE,
        &engine.node_trust_store,
    )
    .map_err(|error| anyhow::anyhow!("the core bundle's manifest is not verified: {error:#}"))?;
    let raw = std::fs::read_to_string(&path)
        .map_err(|error| anyhow::anyhow!("read the gap item: {error}"))?;
    require_publisher(&raw, &manifest.signer_fingerprint)?;
    let value =
        ryeos_engine::config_loading::load_and_verify_trusted_config_file(&path, &load_context)
            .map_err(|error| anyhow::anyhow!("the gap item is untrusted: {error}"))?;
    ryeos_node_runtime::node_policy::sections::self_enrolment::ServiceGapList::from_value(&value)
}

/// Refuse a gap item whose signer is not `publisher`, the key that signs the
/// core bundle's manifest. Trust in the signer is judged separately when the
/// item is loaded; this pins whose signature the list must carry.
fn require_publisher(raw: &str, publisher: &str) -> anyhow::Result<()> {
    let (_, header) =
        lillux::signature::strip_canonical_signature_with_envelope(raw, "#", None, false)
            .map_err(|error| anyhow::anyhow!("the gap item's signature is unreadable: {error}"))?;
    let header = header.ok_or_else(|| anyhow::anyhow!("the gap item is unsigned"))?;
    if header.signer_fingerprint != publisher {
        anyhow::bail!(
            "the gap item is signed by {}, not by the core bundle's publisher {publisher}",
            header.signer_fingerprint
        );
    }
    Ok(())
}

/// The bundle that owns the service-class gap item.
const GAP_ITEM_BUNDLE: &str = "core";

/// Pick the gap item from the roots that could supply it: each candidate is
/// the item's path under one root, with the name of the registered bundle that
/// root is, if it is one. The item is accepted only from the core bundle, and
/// only when no other root provides the same path, so no other bundle,
/// project or user root can shadow or stand in for core's list.
fn select_gap_item(
    candidates: &[(std::path::PathBuf, Option<String>)],
) -> anyhow::Result<std::path::PathBuf> {
    let present: Vec<_> = candidates
        .iter()
        .filter(|(path, _)| std::fs::symlink_metadata(path).is_ok())
        .collect();
    match present.as_slice() {
        [] => anyhow::bail!("the gap item is not installed"),
        [(path, Some(bundle))] if bundle == GAP_ITEM_BUNDLE => Ok(path.clone()),
        [(path, _)] => anyhow::bail!(
            "the gap item at {} is not from the {GAP_ITEM_BUNDLE} bundle",
            path.display()
        ),
        several => anyhow::bail!(
            "{} roots provide the gap item; only the {GAP_ITEM_BUNDLE} bundle may",
            several.len()
        ),
    }
}

/// Judge the record against the node's facts and the gap list (`None` when it
/// could not be read), keeping the admitted policy when self-enrolment is on.
fn admit_policy(
    state: &AppState,
    record: &SelfEnrolmentRecord,
    operator_scopes: &[String],
    gaps: Option<&ryeos_node_runtime::node_policy::sections::self_enrolment::ServiceGapList>,
) -> anyhow::Result<bool> {
    let facts = AdmissionFacts {
        operator_scopes,
        host_class: &state.isolation.inspection().host_class,
        gaps,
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
    use ryeos_node_runtime::node_policy::sections::self_enrolment::{
        SELF_ENROLMENT_GAP_LIST_UNAVAILABLE, SelfEnrolmentPolicy, ServiceGapList,
    };

    fn key(byte: u8) -> lillux::crypto::SigningKey {
        lillux::crypto::SigningKey::from_bytes(&[byte; 32])
    }

    fn fingerprint(key: &lillux::crypto::SigningKey) -> String {
        lillux::signature::compute_fingerprint(&key.verifying_key())
    }

    fn public_key_text(key: &lillux::crypto::SigningKey) -> String {
        format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes())
        )
    }

    const SCOPE: &str = "ryeos.execute.service.vault/list";
    const LIFETIME: u64 = 3_600;
    const RENEW_BEFORE: u64 = 600;

    fn plain_service(_: &str) -> ScopeSubject {
        ScopeSubject::Service {
            operator_only: false,
            issues_authority: false,
        }
    }

    /// A test node whose configured operator holds a wildcard grant, whose
    /// owner principal the policy lists, and whose policy is admitted.
    // Fields drop in declaration order: the state lets go of the store before
    // the store is released, and the directory goes last.
    struct Node {
        state: Arc<AppState>,
        operator: ryeos_node_runtime::identity::NodeIdentity,
        owner: String,
        /// Keys added to the operator's pinned principal record, in order.
        added: Vec<lillux::crypto::SigningKey>,
        /// Keys the record then retired, in order.
        retired: Vec<lillux::crypto::SigningKey>,
        _store: ryeos_app::test_support::TestStateStore,
        _tmp: tempfile::TempDir,
    }

    fn node_with(
        scopes: &[&str],
        host_class_hosted: bool,
    ) -> Result<Node, ryeos_node_runtime::node_policy::sections::self_enrolment::SelfEnrolmentRefusal>
    {
        let (tmp, store, mut state) = crate::test_support::build_test_state();
        let operator = ryeos_node_runtime::operator_identity::test_support::load_operator(
            &state.config.app_root,
        )
        .unwrap();
        let operator_b64 =
            base64::engine::general_purpose::STANDARD.encode(operator.verifying_key().as_bytes());
        ryeos_node_runtime::identity::write_authorized_key_toml(
            &state.config.authorized_keys_dir,
            operator.fingerprint(),
            &operator_b64,
            &ryeos_node_runtime::identity::GrantContent::for_tests("operator", &["*".to_owned()]),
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
        let owner = state
            .engine
            .trust_store
            .owner_for(operator.fingerprint())
            .unwrap()
            .principal
            .to_string();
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
                .with_test_record(Arc::new(record.clone()))
                .with_test_record(crate::test_support::empty_membership_record()),
        );
        let operator_scopes = vec!["*".to_owned()];
        let gaps = ServiceGapList::default();
        let host_class = if host_class_hosted { "hosted" } else { "local" };
        let admitted = record.admit(
            &AdmissionFacts {
                operator_scopes: &operator_scopes,
                host_class,
                gaps: Some(&gaps),
            },
            &|scope| {
                if scope.starts_with("ryeos.execute.service.") {
                    plain_service(scope)
                } else {
                    ScopeSubject::Other
                }
            },
        )?;
        state
            .extensions
            .insert(Arc::new(admitted.expect("a policy that lists a principal")));
        Ok(Node {
            _tmp: tmp,
            _store: store,
            state: Arc::new(state),
            operator,
            owner,
            added: Vec::new(),
            retired: Vec::new(),
        })
    }

    fn node() -> Node {
        node_with(&[SCOPE], false).expect("the policy is admitted")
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
    fn add_to_record(node: &mut Node, added: &lillux::crypto::SigningKey) {
        node.added.push(added.clone());
        pin_record(node);
    }

    /// Retire `retired` in the operator's record and pin it again.
    fn retire_in_record(node: &mut Node, retired: &lillux::crypto::SigningKey) {
        node.retired.push(retired.clone());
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

    fn caller(key: &lillux::crypto::SigningKey) -> HandlerContext {
        HandlerContext::new(format!("fp:{}", fingerprint(key)), Vec::new(), true)
            .with_signed_request_digest(Some("b".repeat(64)))
    }

    fn request(key: &lillux::crypto::SigningKey) -> Request {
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
        key: &lillux::crypto::SigningKey,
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
        let (_class, effective) = ryeos_app::membership_judgement::judge_membership(
            &node.state,
            &grant,
            &fingerprint(&laptop),
            grant.gate_scopes(),
        )
        .expect("an enrolled grant is judged");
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
                    &authoring.verifying_key(),
                    "authoring",
                    ryeos_engine::trust::SignerRole::Authoring,
                    ryeos_engine::trust::SignerScope::authoring_default(),
                    ryeos_engine::trust::SignerStatus::Active,
                ),
                ryeos_engine::trust::SignerRecord::new(
                    &retired.verifying_key(),
                    "retired",
                    ryeos_engine::trust::SignerRole::Operator,
                    ryeos_engine::trust::SignerScope::operator_default(),
                    ryeos_engine::trust::SignerStatus::Retired,
                ),
            ];
            engine.trust_store = ryeos_engine::trust::TrustStore::from_registry(
                *state.identity.verifying_key(),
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

    #[test]
    fn self_enrol_an_unavailable_gap_list_refuses_the_nodes_start() {
        use ryeos_node_runtime::node_policy::sections::self_enrolment::SelfEnrolmentRefusal;
        // The test node installs no core bundle, so the signed gap item is
        // absent: the policy must not load, and the code says why.
        let node = node();
        let error = admit_policy_at_startup(&node.state).unwrap_err();
        let refusal = error
            .downcast_ref::<SelfEnrolmentRefusal>()
            .expect("a typed refusal");
        assert_eq!(refusal.code(), SELF_ENROLMENT_GAP_LIST_UNAVAILABLE);
    }

    /// Make the operator's owner a member of class `guest` whose ceiling is
    /// `ceiling`, by an admitted key added to that owner's record.
    fn make_member_owner(node: &mut Node, ceiling: &[&str]) {
        let member = key(110);
        add_to_record(node, &member);
        set_member_ceiling(node, ceiling);
        crate::test_support::admit_key_into_class(&node.state, &member, "guest", &[SCOPE]);
    }

    fn set_member_ceiling(node: &mut Node, ceiling: &[&str]) {
        let state = Arc::get_mut(&mut node.state).expect("the state is not shared");
        crate::test_support::set_membership_classes(state, &[("guest", ceiling)]);
    }

    #[tokio::test]
    async fn self_enrol_refuses_when_the_owners_member_class_ceiling_is_below_the_scopes() {
        let mut node = node();
        let laptop = key(111);
        add_to_record(&mut node, &laptop);
        make_member_owner(&mut node, &["ryeos.fetch.item.*"]);
        let error = handle(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .unwrap_err();
        assert_eq!(code_of(error), NOT_ELIGIBLE);
        assert!(grant_of(&node, &laptop).is_none());
    }

    #[tokio::test]
    async fn self_enrol_refuses_when_the_membership_policy_is_missing_from_the_snapshot() {
        let mut node = node();
        let laptop = key(114);
        add_to_record(&mut node, &laptop);
        {
            let state = Arc::get_mut(&mut node.state).unwrap();
            state.node_policy = Arc::new(
                ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![
                    Arc::new(SelfEnrolmentRecord::Absent),
                ]),
            );
        }
        let error = handle(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .unwrap_err();
        assert_eq!(code_of(error), NOT_ELIGIBLE);
    }

    #[tokio::test]
    async fn self_enrol_a_former_member_keeps_its_class_ceiling_after_its_admission_is_revoked() {
        let mut node = node();
        let laptop = key(115);
        add_to_record(&mut node, &laptop);
        make_member_owner(&mut node, &["ryeos.fetch.item.*"]);
        // The member's admission grant is revoked and removed.
        let member = key(110);
        ryeos_node_runtime::identity::revoke_authorized_key(
            &node.state.config.authorized_keys_dir,
            &fingerprint(&member),
            "membership ended",
            node.operator.fingerprint(),
            &node.state.identity,
        )
        .unwrap();
        assert!(grant_of(&node, &member).is_none());
        // The durable admission record still names the class.
        let error = handle(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .unwrap_err();
        assert_eq!(code_of(error), NOT_ELIGIBLE);
        assert!(grant_of(&node, &laptop).is_none());
    }

    /// The member's admitted key is retired from the owner's record and a new
    /// key joins it. The class stays with the principal: the new key enrols
    /// only within the class ceiling.
    #[tokio::test]
    async fn self_enrol_a_rotated_member_keeps_its_class_ceiling_for_the_new_key() {
        let mut node = node();
        // The admitted key (110) is added to the record and admitted into
        // `guest`, whose ceiling is below the policy's scope.
        make_member_owner(&mut node, &["ryeos.fetch.item.*"]);
        let admitted = key(110);
        let rotated = key(121);
        add_to_record(&mut node, &rotated);
        retire_in_record(&mut node, &admitted);

        let refused = handle(request(&rotated), caller(&rotated), node.state.clone())
            .await
            .unwrap_err();
        assert_eq!(code_of(refused), NOT_ELIGIBLE);
        assert!(grant_of(&node, &rotated).is_none());

        // Within the ceiling the same key enrols.
        set_member_ceiling(&mut node, &[SCOPE]);
        handle(request(&rotated), caller(&rotated), node.state.clone())
            .await
            .expect("the scopes are within the member class ceiling");
        assert!(grant_of(&node, &rotated).is_some());
    }

    #[tokio::test]
    async fn self_enrol_renew_after_a_rotation_keeps_the_member_class_ceiling() {
        let mut node = node();
        make_member_owner(&mut node, &[SCOPE]);
        let admitted = key(110);
        let rotated = key(122);
        add_to_record(&mut node, &rotated);
        handle(request(&rotated), caller(&rotated), node.state.clone())
            .await
            .expect("within the ceiling");
        // The admitted key is retired, the class is narrowed, and the grant is
        // brought into its renewal window.
        retire_in_record(&mut node, &admitted);
        set_member_ceiling(&mut node, &["ryeos.fetch.item.*"]);
        let existing = grant_of(&node, &rotated).unwrap();
        let near_end = GrantTerms {
            expires_at: GrantExpiry::At(lillux::time::unix_secs_now() + RENEW_BEFORE / 2),
            authorized_by: existing.authorized_by.clone(),
            issued: existing.issued.clone(),
        };
        ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
            &node.state.config.authorized_keys_dir,
            &fingerprint(&rotated),
            &public_key_text(&rotated)["ed25519:".len()..],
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
        let refused = handle_renew(request(&rotated), caller(&rotated), node.state.clone())
            .await
            .unwrap_err();
        assert_eq!(code_of(refused), NOT_ELIGIBLE);
    }

    #[tokio::test]
    async fn self_enrol_an_unreadable_admission_record_refuses_eligibility() {
        let mut node = node();
        let laptop = key(116);
        add_to_record(&mut node, &laptop);
        let dir =
            ryeos_node_runtime::admission_token::admission_members_dir(&node.state.config.app_root);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{}.toml", "a".repeat(64))), "garbage").unwrap();
        let error = handle(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .unwrap_err();
        assert_eq!(code_of(error), NOT_ELIGIBLE);
    }

    #[test]
    fn self_enrol_gap_item_signed_by_another_signer_than_the_core_publisher_is_refused() {
        let core = lillux::crypto::SigningKey::from_bytes(&[120u8; 32]);
        let other = lillux::crypto::SigningKey::from_bytes(&[121u8; 32]);
        let core_fp = lillux::signature::compute_fingerprint(&core.verifying_key());
        let sign = |key: &lillux::crypto::SigningKey| {
            lillux::signature::sign_content_at("gaps: []\n", key, "#", None, "2026-01-01T00:00:00Z")
        };
        require_publisher(&sign(&core), &core_fp).expect("core's own signature");
        assert!(require_publisher(&sign(&other), &core_fp).is_err());
        assert!(require_publisher("gaps: []\n", &core_fp).is_err());
    }

    #[test]
    fn self_enrol_gap_item_is_accepted_only_from_the_core_bundle_alone() {
        let tmp = tempfile::TempDir::new().unwrap();
        let item = |name: &str| {
            let path = tmp.path().join(name).join("service-class-gaps.yaml");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "gaps: []\n").unwrap();
            path
        };
        let core = item("core");
        let other = item("other");
        let absent = tmp.path().join("absent").join("service-class-gaps.yaml");

        // Core alone governs.
        let picked = select_gap_item(&[
            (core.clone(), Some("core".to_owned())),
            (absent.clone(), Some("other".to_owned())),
        ])
        .unwrap();
        assert_eq!(picked, core);

        // A second bundle carrying its own (empty) list is refused, whichever
        // root resolves first.
        for order in [
            vec![
                (other.clone(), Some("other".to_owned())),
                (core.clone(), Some("core".to_owned())),
            ],
            vec![
                (core.clone(), Some("core".to_owned())),
                (other.clone(), Some("other".to_owned())),
            ],
        ] {
            assert!(select_gap_item(&order).is_err());
        }
        // A list from a non-core root alone, or from a root that is no
        // registered bundle, or no list at all, is refused.
        assert!(select_gap_item(&[(other.clone(), Some("other".to_owned()))]).is_err());
        assert!(select_gap_item(&[(core.clone(), None)]).is_err());
        assert!(select_gap_item(&[(absent, Some("core".to_owned()))]).is_err());
    }

    #[tokio::test]
    async fn self_enrol_enrols_a_member_owners_key_when_the_scopes_are_within_the_ceiling() {
        let mut node = node();
        let laptop = key(112);
        add_to_record(&mut node, &laptop);
        make_member_owner(&mut node, &[SCOPE]);
        handle(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .expect("every scope is within the class ceiling");
        assert_eq!(grant_of(&node, &laptop).unwrap().gate_scopes(), vec![SCOPE]);
    }

    #[tokio::test]
    async fn self_enrol_renew_refuses_when_the_member_class_ceiling_no_longer_covers_the_scopes() {
        let mut node = node();
        let laptop = key(113);
        add_to_record(&mut node, &laptop);
        make_member_owner(&mut node, &[SCOPE]);
        handle(request(&laptop), caller(&laptop), node.state.clone())
            .await
            .unwrap();
        // The class is narrowed, and the grant is brought into its window.
        set_member_ceiling(&mut node, &["ryeos.fetch.item.*"]);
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

    #[test]
    fn self_enrol_a_hosted_class_node_refuses_a_launch_scope_at_load() {
        let refusal = node_with(&["ryeos.execute.tool.example"], true)
            .err()
            .expect("a launch scope is refused on a hosted-class node");
        assert_eq!(
            refusal.code(),
            ryeos_node_runtime::node_policy::sections::self_enrolment::SELF_ENROLMENT_SCOPE_BEYOND_HOST_FLOOR
        );
        assert_eq!(
            node_with(&["ryeos.execute.tool.example"], false)
                .err()
                .expect("a launch-family scope names no service or offline operation")
                .code(),
            ryeos_node_runtime::node_policy::sections::self_enrolment::SELF_ENROLMENT_SCOPE_UNKNOWN
        );
    }

    /// The authority gate table's probe of the membership ceiling scope test:
    /// each case is an owner and the policy scopes judged against it; the
    /// answers must equal the check's `today` cells in the gate table. The
    /// caller refuses every failed case with [`NOT_ELIGIBLE`].
    #[tokio::test]
    async fn the_member_ceiling_scope_test_answers_as_the_gate_table_records() {
        const GATE_TABLE: &str = "crates/daemon/ryeos-ui/tests/authority_gate_table.yaml";
        const CALLEE: &str = "self_enrol::member_ceilings_hold";
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .join(GATE_TABLE);
        let table: serde_yaml::Value =
            serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let recorded: std::collections::BTreeMap<String, String> = table["probes"]
            .as_sequence()
            .into_iter()
            .flatten()
            .find(|probe| probe["callee"].as_str() == Some(CALLEE))
            .map(|probe| serde_yaml::from_value(probe["today"].clone()).unwrap())
            .unwrap_or_default();
        let cell = |result: Result<(), &'static str>| match result {
            Ok(()) => "admit".to_owned(),
            Err(_) => format!("refuse:{NOT_ELIGIBLE}"),
        };
        let scopes = [SCOPE.to_owned()];
        let mut live = std::collections::BTreeMap::new();
        let fixture = node();
        live.insert(
            "owner_in_no_class".to_owned(),
            cell(member_ceilings_hold(
                &fixture.state,
                &fixture.owner,
                &scopes,
            )),
        );
        drop(fixture);
        let mut fixture = node();
        make_member_owner(&mut fixture, &[SCOPE]);
        live.insert(
            "owner_class_ceiling_holds_the_scopes".to_owned(),
            cell(member_ceilings_hold(
                &fixture.state,
                &fixture.owner,
                &scopes,
            )),
        );
        drop(fixture);
        let mut fixture = node();
        make_member_owner(&mut fixture, &["ryeos.fetch.item.*"]);
        live.insert(
            "owner_class_ceiling_below_the_scopes".to_owned(),
            cell(member_ceilings_hold(
                &fixture.state,
                &fixture.owner,
                &scopes,
            )),
        );
        drop(fixture);
        assert_eq!(
            recorded,
            live,
            "the gate table's cells for {CALLEE} differ; live cells:\n{}",
            serde_yaml::to_string(&live).unwrap()
        );
    }
}
