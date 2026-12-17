use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use lillux::crypto::PublicKey;

use ryeos_app::state::AppState;
use ryeos_node_runtime::condition::{
    ConditionUnmet, CustodyProof, KeyCustody, RequestFacts, judge_all, names_custody,
};
use ryeos_node_runtime::identity::{
    AuthorizedKeyError, AuthorizedKeyPrincipalClass, GrantExpiry, NodeIdentity,
};
use ryeos_node_runtime::operator_identity::OperatorPublicIdentity;
use ryeos_node_runtime::remote_delegation::DelegationError;
use ryeos_node_runtime::role::Role;
use ryeos_state::principal_id::PrincipalId;

const TIMESTAMP_MAX_AGE_SECS: u64 = 300;

/// Refusal of a signed request whose timestamp is earlier than this daemon's
/// start: the in-memory nonce record cannot rule out its replay.
pub const REQUEST_PREDATES_NODE_START: &str = "request_predates_node_start";

// ---------------------------------------------------------------------------
// Principal
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Principal {
    pub fingerprint: String,
    pub scopes: Vec<String>,
    pub principal_class: AuthorizedKeyPrincipalClass,
    pub authenticated_site_id: Option<String>,
    pub grant_authority: ryeos_engine::principal_contract::AuthenticatedGrantAuthority,
    /// `ryeos-request-v1` content hash of the signed request this principal
    /// was verified from.
    pub request_digest: String,
    /// Site of the node that forwarded this request under the principal's
    /// delegation, when it did. The principal is then the delegator.
    pub delegated_via: Option<String>,
    /// Membership class of a key admitted through an admission token, when
    /// the key is not the operator by key. `scopes` is then already narrowed
    /// by the class ceiling.
    pub member_class: Option<String>,
    /// Scopes the forwarding node's own grant holds, when it forwarded this
    /// request. `None` for a request that was not forwarded.
    pub forwarding_scopes: Option<Vec<String>>,
    /// The identity the key speaks for on this node
    /// (`TrustStore::owner_for`); `None` only where the node holds no key
    /// registry to resolve against.
    pub identity: Option<PrincipalId>,
    /// The verified facts about how the request arrived and how its key is
    /// held.
    pub facts: RequestFacts,
    /// The caller's grant as the one authority check reads it: every direct
    /// and role capability with its scope and judged conditions. `None`
    /// where a membership ceiling or a forwarding node narrows the request,
    /// which the gate then judges by `scopes` alone.
    pub caller_grant: Option<ryeos_runtime::grant_check::CallerGrant>,
}

/// How a request reached admission. Only the node's operator socket
/// transport sets [`Arrival::LocalSocket`]; every other caller, the HTTP
/// listener and in-process calls included, is [`Arrival::Network`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arrival {
    Network,
    LocalSocket,
}

/// The arrival a route carries to admission. It can be read from a request's
/// extensions or defaulted to the network, never stated as the local socket
/// by a caller outside this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestArrival(Arrival);

impl Default for RequestArrival {
    fn default() -> Self {
        Self(Arrival::Network)
    }
}

impl RequestArrival {
    /// The arrival a request's extensions record; none recorded is the
    /// network.
    pub fn of(extensions: &axum::http::Extensions) -> Self {
        Self(
            extensions
                .get::<Arrival>()
                .copied()
                .unwrap_or(Arrival::Network),
        )
    }

    pub(crate) fn get(self) -> Arrival {
        self.0
    }
}

// ---------------------------------------------------------------------------
// Replay guard
// ---------------------------------------------------------------------------

/// Ceiling on remembered nonces per fingerprint. Legitimate callers sit
/// far below this within the replay window; hitting it means abuse or a
/// runaway client, and requests are rejected (fail closed) rather than
/// evicting older nonces, which would re-open the replay window.
const MAX_NONCES_PER_FINGERPRINT: usize = 4096;

struct ReplayGuard {
    seen: HashMap<String, Vec<(String, Instant)>>,
    max_age: Duration,
}

impl ReplayGuard {
    fn new() -> Self {
        Self {
            seen: HashMap::new(),
            max_age: Duration::from_secs(TIMESTAMP_MAX_AGE_SECS + 60),
        }
    }

    fn check_and_record(&mut self, fingerprint: &str, nonce: &str) -> bool {
        let now = Instant::now();
        // Drop fingerprints whose nonces have all expired so the map
        // doesn't grow with every principal ever seen.
        self.seen.retain(|_, entries| {
            entries.retain(|(_, ts)| now.duration_since(*ts) < self.max_age);
            !entries.is_empty()
        });

        let entries = self.seen.entry(fingerprint.to_string()).or_default();

        // Check for replay
        if entries.iter().any(|(n, _)| n == nonce) {
            return false;
        }

        if entries.len() >= MAX_NONCES_PER_FINGERPRINT {
            tracing::warn!(
                fingerprint = %fingerprint,
                "replay guard nonce ceiling reached; rejecting request"
            );
            return false;
        }

        entries.push((nonce.to_string(), now));
        true
    }
}

static REPLAY_GUARD: LazyLock<Mutex<ReplayGuard>> =
    LazyLock::new(|| Mutex::new(ReplayGuard::new()));

// ---------------------------------------------------------------------------
// Authorized key file loading
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct AuthorizedKey {
    public_key: PublicKey,
    scopes: Vec<String>,
    principal_class: AuthorizedKeyPrincipalClass,
    configured_origin_site_id: Option<String>,
    source_file_hash: String,
    /// The verified grant, kept so its expiry can be judged once the caller's
    /// signature has proved it holds the key.
    grant: ryeos_node_runtime::identity::VerifiedAuthorizedKeyGrant,
}

/// Why `verify_request` refused a request.
#[derive(Debug)]
pub(crate) enum RequestAuthError {
    /// A plain refusal that tells the caller nothing beyond "unauthorized".
    Refused(String),
    /// The caller proved it holds the grant's key, and the grant is refused for
    /// a reason the holder is entitled to be told, with its cure.
    Grant(AuthorizedKeyError),
    /// The forwarding node proved it holds its key, and the delegation it
    /// presented is refused for a reason the node is entitled to be told, with
    /// its cure.
    Delegation(ryeos_node_runtime::remote_delegation::DelegationError),
    /// The caller proved it holds the key, and the node's membership policy
    /// refuses the grant; the holder is entitled to be told why, with its cure.
    Membership(MembershipRefusal),
    /// The caller proved it holds the key, and a role its grant names cannot
    /// be read; the holder is entitled to be told which role and why.
    Role(ryeos_node_runtime::role_gate::RoleRefusal),
    /// The caller proved it holds the key, and its grant requires a fact the
    /// request does not carry; the holder is told which.
    Condition(ConditionUnmet),
    /// The caller proved it holds the key, and the key no longer acts for an
    /// identity on this node (retired, revoked, or its records conflict).
    Owner(ryeos_engine::trust::OwnerRefusal),
    /// The caller proved it holds the key, and the node could not read what
    /// it needed to tell (an issuer's grants, a role): the node's cause, not
    /// the grant's.
    Machine(String),
}

// The membership judgement lives in `ryeos_app::membership_judgement`, shared
// with every launch path.
pub(crate) use ryeos_app::membership_judgement::MembershipRefusal;
#[cfg(test)]
use ryeos_app::membership_judgement::{
    refuse_member_launch_capability, running_class_enforces_member_tools,
};

impl std::fmt::Display for RequestAuthError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(reason) => formatter.write_str(reason),
            Self::Grant(error) => write!(formatter, "{error}"),
            Self::Delegation(error) => write!(formatter, "{error}"),
            Self::Membership(refusal) => write!(formatter, "{refusal}"),
            Self::Role(refusal) => write!(formatter, "{refusal}"),
            Self::Condition(unmet) => write!(formatter, "{unmet}"),
            Self::Owner(refusal) => write!(formatter, "{}: {refusal}", refusal.code()),
            Self::Machine(cause) => write!(formatter, "authority unavailable: {cause}"),
        }
    }
}

impl From<String> for RequestAuthError {
    fn from(reason: String) -> Self {
        Self::Refused(reason)
    }
}

impl From<&str> for RequestAuthError {
    fn from(reason: &str) -> Self {
        Self::Refused(reason.to_owned())
    }
}

/// Load a grant without judging its expiry. Request verification judges it
/// only after the signature check.
fn load_authorized_key_unjudged(
    fingerprint: &str,
    auth_dir: &Path,
    node_identity: &NodeIdentity,
) -> Result<AuthorizedKey> {
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        fingerprint,
        auth_dir,
        node_identity,
    )?
    .ok_or_else(|| anyhow::anyhow!("unknown principal"))?;
    Ok(AuthorizedKey {
        public_key: grant.public_key,
        scopes: grant.gate_scopes(),
        principal_class: grant.principal_class,
        configured_origin_site_id: grant.configured_origin_site_id.clone(),
        source_file_hash: grant.source_file_hash.clone(),
        grant,
    })
}

/// Load a grant that must not have lapsed.
fn load_authorized_key(
    fingerprint: &str,
    auth_dir: &Path,
    node_identity: &NodeIdentity,
) -> Result<AuthorizedKey> {
    let key = load_authorized_key_unjudged(fingerprint, auth_dir, node_identity)?;
    key.grant.ensure_unexpired(lillux::time::unix_secs_now())?;
    Ok(key)
}

/// Validate the complete authorized-key namespace during daemon startup.
/// Authentication is a boot invariant: accepting the node and discovering an
/// unusable stale grant only on the first request would leave an apparently
/// healthy daemon that rejects its operator. A grant that has merely lapsed is
/// not a boot failure: the invariant is integrity, not freshness.
pub fn validate_authorized_key_directory(
    auth_dir: &Path,
    node_identity: &NodeIdentity,
) -> Result<()> {
    let metadata = fs::symlink_metadata(auth_dir)?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
        bail!(
            "authorized-key namespace is not a regular directory: {}",
            auth_dir.display()
        );
    }
    let mut entries = fs::read_dir(auth_dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            bail!(
                "authorized-key namespace contains a non-regular entry: {}",
                path.display()
            );
        }
        let fingerprint = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".toml"))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "authorized-key namespace contains an unexpected entry: {}",
                    path.display()
                )
            })?;
        load_authorized_key_unjudged(fingerprint, auth_dir, node_identity).map_err(|error| {
            anyhow::anyhow!("invalid authorized-key grant {}: {error:#}", path.display())
        })?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Request verification
// ---------------------------------------------------------------------------

fn canonical_path(uri: &axum::http::Uri) -> String {
    ryeos_request_signing::canonical_path(uri.path(), uri.query())
}

/// Content hash of a `ryeos-request-v1` signed request: the bytes the caller
/// signs. It names one exact request (method, canonical path, body hash,
/// timestamp, nonce, audience), so it is also the request digest a remote
/// result attestation binds.
pub(crate) fn request_content_hash(
    method: &str,
    canonical_path: &str,
    body_hash: &str,
    timestamp: &str,
    nonce: &str,
    audience: &str,
) -> String {
    ryeos_request_signing::content_hash(
        method,
        canonical_path,
        body_hash,
        timestamp,
        nonce,
        audience,
    )
}

/// Recompute the request digest of a signed request this node has already
/// verified (`verify_request`). `None` when the signing headers are absent.
pub(crate) fn signed_request_digest(
    audience: &str,
    method: &str,
    uri: &axum::http::Uri,
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> Option<String> {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty())
    };
    let timestamp = header("x-ryeos-timestamp")?;
    let nonce = header("x-ryeos-nonce")?;
    Some(request_content_hash(
        method,
        &canonical_path(uri),
        &lillux::cas::sha256_hex(body),
        timestamp,
        nonce,
        audience,
    ))
}

/// Signing domain a source node's forwarding co-signature is framed with.
const FORWARDED_REQUEST_DOMAIN: &str = "ryeos-forwarded-request-v1";

/// Hash the exact request facts authenticated by a source-node forwarding
/// co-signature. The primary signature is included so the source node attests
/// to this operator authorization, not merely to a coincident request body.
pub(crate) fn forwarding_request_content_hash(
    method: &str,
    canonical_path: &str,
    body_hash: &str,
    timestamp: &str,
    nonce: &str,
    audience: &str,
    primary_key_id: &str,
    primary_signature: &str,
    forwarding_key_id: &str,
    forwarding_site_id: &str,
) -> String {
    let string_to_sign = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        FORWARDED_REQUEST_DOMAIN,
        method.to_uppercase(),
        canonical_path,
        body_hash,
        timestamp,
        nonce,
        audience,
        primary_key_id,
        primary_signature,
        forwarding_key_id,
        forwarding_site_id,
    );
    lillux::cas::sha256_hex(string_to_sign.as_bytes())
}

/// Check that `forwarding_signature` over `content_hash` was made by an
/// admitted `remote_node` key for `forwarding_site_id` that holds the
/// forwarded-operator attestation scope. Returns the forwarding node's
/// fingerprint and its grant. The caller builds `content_hash` for its own
/// subject, so request authentication and admission claims share one rule.
pub(crate) fn verify_source_node_cosignature(
    state: &AppState,
    forwarding_key_id: &str,
    forwarding_site_id: &str,
    forwarding_signature: &str,
    content_hash: &str,
) -> Result<(String, AuthorizedKey), String> {
    let forwarding_fingerprint = forwarding_key_id
        .strip_prefix("fp:")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "invalid forwarding key ID format".to_string())?;
    let forwarding_key = load_authorized_key(
        forwarding_fingerprint,
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .map_err(|error| format!("untrusted forwarding node: {error:#}"))?;
    if forwarding_key.principal_class != AuthorizedKeyPrincipalClass::RemoteNode {
        return Err("forwarding proof must be signed by an admitted remote_node".into());
    }
    if !forwarding_key
        .scopes
        .iter()
        .any(|scope| scope == ryeos_node_runtime::identity::FORWARDED_OPERATOR_ATTESTATION_SCOPE)
    {
        return Err("forwarding-node grant lacks forwarded-operator attestation authority".into());
    }
    if forwarding_key.configured_origin_site_id.as_deref() != Some(forwarding_site_id) {
        return Err("forwarding-node grant does not match the asserted source site".into());
    }
    crate::signature_check::verify_ed25519_base64(
        &forwarding_key.public_key,
        content_hash.as_bytes(),
        forwarding_signature,
    )
    .map_err(|refusal| {
        refusal.text(
            "invalid forwarding signature encoding",
            "invalid forwarding signature",
        )
    })?;
    Ok((forwarding_fingerprint.to_owned(), forwarding_key))
}

/// Judge a grant against the node's membership policy at request
/// authentication: the member class and the effective scopes (the grant
/// narrowed by the class scope ceiling). Keys membership does not judge keep
/// their scopes exactly.
fn judge_membership(
    state: &AppState,
    grant: &ryeos_node_runtime::identity::VerifiedAuthorizedKeyGrant,
    fingerprint: &str,
    scopes: Vec<String>,
) -> Result<(Option<String>, Vec<String>), RequestAuthError> {
    ryeos_app::membership_judgement::judge_membership(state, grant, fingerprint, scopes).map_err(
        |error| match error {
            ryeos_app::membership_judgement::MembershipJudgementError::Refused(refusal) => {
                RequestAuthError::Membership(refusal)
            }
            ryeos_app::membership_judgement::MembershipJudgementError::Unavailable(reason) => {
                RequestAuthError::Refused(reason)
            }
        },
    )
}

/// The membership class of the key `key` (a fingerprint, with or without
/// `fp:`), by the judgement request authentication applies to the same key:
/// `None` for a key no class judges (the admitted operator, a peer node, a
/// grant not admitted by token). An unknown or lapsed key, or a retained class
/// the membership section no longer declares, refuses.
pub fn membership_class_for_key(state: &AppState, key: &str) -> anyhow::Result<Option<String>> {
    let fingerprint = key.strip_prefix("fp:").unwrap_or(key);
    let auth_key = load_authorized_key(
        fingerprint,
        &state.config.authorized_keys_dir,
        &state.identity,
    )?;
    let (class, _) = judge_membership(state, &auth_key.grant, fingerprint, auth_key.scopes.clone())
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    Ok(class)
}

/// Refuse a request whose timestamp is outside the freshness window, or
/// earlier than this daemon's start. Every signed-request verifier applies it.
fn check_request_freshness(state: &AppState, timestamp: &str) -> Result<(), RequestAuthError> {
    let req_time: u64 = timestamp
        .parse()
        .map_err(|_| "invalid timestamp".to_string())?;
    let now_exact = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = now_exact.as_secs();
    if now.abs_diff(req_time) > TIMESTAMP_MAX_AGE_SECS {
        return Err("request expired".into());
    }
    // The remembered nonces live in memory and are gone after a restart, so
    // a request signed before this daemon started could be replayed inside
    // the freshness window. Any such request is refused: the client signs
    // again. The start is taken in whole seconds from the exact instant, so a
    // request signed in the same second the daemon started still verifies.
    let started_at = now_exact
        .saturating_sub(state.started_at.elapsed())
        .as_secs();
    if req_time < started_at {
        return Err(format!(
            "{REQUEST_PREDATES_NODE_START}: the request was signed before this node started; sign it again"
        )
        .into());
    }
    Ok(())
}

/// Remember `nonce` for `fingerprint`, refusing a request that repeats one.
fn record_request_nonce(fingerprint: &str, nonce: &str) -> Result<(), RequestAuthError> {
    let mut guard = match REPLAY_GUARD.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            tracing::warn!("replay guard mutex was poisoned, recovering");
            poisoned.into_inner()
        }
    };
    if !guard.check_and_record(fingerprint, nonce) {
        return Err("replayed request".into());
    }
    Ok(())
}

/// A request signed by a key that holds no grant, which proved it holds the
/// key the request's own body names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SelfCertifiedRequest {
    /// Bare fingerprint of the signing key.
    pub fingerprint: String,
    /// `ryeos-request-v1` content hash of the signed request.
    pub request_digest: String,
}

/// Verify a request signed by a key that may hold no grant. This is the one
/// narrow exception to "a key with no grant is refused": the key is not read
/// from a grant but from the `public_key` field of the request body, and the
/// request must name that key's own fingerprint in `x-ryeos-key-id`. Every
/// other check is the ordinary signed-request check: the same timestamp
/// freshness, the same start-of-node bound, the same full signature over the
/// same content hash, and the same nonce guard. It decides nothing but who
/// signed; the service the route serves judges eligibility, and a route may
/// use this verifier only for the two self-enrolment services.
pub(crate) fn verify_self_certified_request(
    state: &AppState,
    method: &str,
    uri: &axum::http::Uri,
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> Result<SelfCertifiedRequest, RequestAuthError> {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    };
    let key_id = header("x-ryeos-key-id");
    let timestamp = header("x-ryeos-timestamp");
    let nonce = header("x-ryeos-nonce");
    let signature = header("x-ryeos-signature");
    if key_id.is_empty() || timestamp.is_empty() || nonce.is_empty() || signature.is_empty() {
        return Err("missing auth headers".into());
    }
    let fingerprint = key_id
        .strip_prefix("fp:")
        .ok_or_else(|| RequestAuthError::from("invalid key ID format"))?;
    check_request_freshness(state, timestamp)?;

    let public_key = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("public_key")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .and_then(|text| {
            crate::signature_check::role_key(&text, lillux::crypto::role::AUTHORIZED_KEY).ok()
        })
        .ok_or_else(|| RequestAuthError::from("the request names no usable public key"))?;
    if public_key.fingerprint().to_hex() != fingerprint {
        return Err("the request's public key is not the key it is signed as".into());
    }

    let audience = state.identity.principal_id();
    let content_hash = request_content_hash(
        method,
        &canonical_path(uri),
        &lillux::cas::sha256_hex(body),
        timestamp,
        nonce,
        &audience,
    );
    crate::signature_check::verify_base64(&public_key, content_hash.as_bytes(), signature)
        .map_err(|refusal| refusal.text("invalid signature encoding", "invalid signature"))?;

    record_request_nonce(fingerprint, nonce)?;
    Ok(SelfCertifiedRequest {
        fingerprint: fingerprint.to_owned(),
        request_digest: content_hash,
    })
}

/// [`verify_request_arriving`] for a request from the network.
#[cfg(test)]
pub(crate) fn verify_request(
    state: &AppState,
    method: &str,
    uri: &axum::http::Uri,
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> Result<Principal, RequestAuthError> {
    verify_request_arriving(state, Arrival::Network, method, uri, headers, body)
}

/// [`verify_request`] for a request that arrived as `arrival` says.
pub(crate) fn verify_request_arriving(
    state: &AppState,
    arrival: Arrival,
    method: &str,
    uri: &axum::http::Uri,
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> Result<Principal, RequestAuthError> {
    let key_id = headers
        .get("x-ryeos-key-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let timestamp = headers
        .get("x-ryeos-timestamp")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let nonce = headers
        .get("x-ryeos-nonce")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let signature = headers
        .get("x-ryeos-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let forwarding_key_id = headers
        .get("x-ryeos-forwarding-key-id")
        .and_then(|v| v.to_str().ok());
    let forwarding_site_id = headers
        .get("x-ryeos-forwarding-site-id")
        .and_then(|v| v.to_str().ok());
    let forwarding_signature = headers
        .get("x-ryeos-forwarding-signature")
        .and_then(|v| v.to_str().ok());
    let delegation_header = headers
        .get(ryeos_node_runtime::remote_delegation::DELEGATION_HEADER)
        .and_then(|v| v.to_str().ok());

    if key_id.is_empty() || timestamp.is_empty() || nonce.is_empty() || signature.is_empty() {
        return Err("missing auth headers".into());
    }

    // Extract fingerprint
    if !key_id.starts_with("fp:") {
        return Err("invalid key ID format".into());
    }
    let fingerprint = &key_id[3..];

    check_request_freshness(state, timestamp)?;

    // Load authorized key file. Expiry is judged only after the signature
    // check below, so a caller that does not hold the key learns nothing about
    // the grant.
    let auth_key = load_authorized_key_unjudged(
        fingerprint,
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .map_err(|e| format!("{e:#}"))?;
    if auth_key.principal_class == AuthorizedKeyPrincipalClass::RemoteNode {
        let configured_operator = OperatorPublicIdentity::load(&state.config.app_root)
            .map_err(|error| format!("load configured operator identity: {error:#}"))?;
        if configured_operator.fingerprint() == fingerprint {
            return Err(
                "configured operator key cannot authenticate through a remote_node grant".into(),
            );
        }
    }

    // Compute audience (this node's identity)
    let audience = state.identity.principal_id();

    // Build string-to-sign
    let body_hash = lillux::cas::sha256_hex(body);
    let canon = canonical_path(uri);
    let content_hash =
        request_content_hash(method, &canon, &body_hash, timestamp, nonce, &audience);

    // Verify signature
    crate::signature_check::verify_ed25519_base64(
        &auth_key.public_key,
        content_hash.as_bytes(),
        signature,
    )
    .map_err(|refusal| refusal.text("invalid signature encoding", "invalid signature"))?;

    // The caller holds the key. A lapsed grant is refused with its cure, and a
    // grant without an end is honoured only for the configured operator or a
    // first holder the node admitted at genesis.
    auth_key
        .grant
        .ensure_unexpired(lillux::time::unix_secs_now())
        .map_err(RequestAuthError::Grant)?;
    let admitted_at_genesis = || {
        ryeos_node_runtime::identity::identity_of_key(
            &state.engine.trust_store,
            state.identity.fingerprint(),
        )
        .is_ok_and(|node| auth_key.grant.issued.is_genesis_by(&node))
    };
    if auth_key.grant.expires_at == GrantExpiry::None && !admitted_at_genesis() {
        let configured_operator = OperatorPublicIdentity::load(&state.config.app_root)
            .map_err(|error| format!("load configured operator identity: {error:#}"))?;
        if configured_operator.fingerprint() != fingerprint {
            return Err(RequestAuthError::Grant(
                AuthorizedKeyError::NeverExpiresNotOperator {
                    fingerprint: fingerprint.to_owned(),
                },
            ));
        }
    }

    let forwarding_headers_present = forwarding_key_id.is_some()
        || forwarding_site_id.is_some()
        || forwarding_signature.is_some();
    let (authenticated_site_id, forwarding_authority) = match auth_key.principal_class {
        AuthorizedKeyPrincipalClass::LocalClient => {
            if forwarding_headers_present || delegation_header.is_some() {
                return Err("local_client request cannot carry forwarding proof".into());
            }
            (None, None)
        }
        AuthorizedKeyPrincipalClass::RemoteNode if delegation_header.is_some() => {
            return verify_delegated(
                state,
                arrival,
                &DelegatedRequest {
                    method,
                    canonical_path: &canon,
                    body_hash: &body_hash,
                    timestamp,
                    nonce,
                    audience: &audience,
                    key_id,
                    signature,
                    forwarding_key_id,
                    forwarding_site_id,
                    forwarding_signature,
                    delegation: delegation_header.unwrap_or_default(),
                    request_digest: content_hash,
                },
                &auth_key,
            );
        }
        AuthorizedKeyPrincipalClass::RemoteNode => {
            if forwarding_headers_present {
                return Err("remote_node request cannot carry operator forwarding proof".into());
            }
            (auth_key.configured_origin_site_id.clone(), None)
        }
        AuthorizedKeyPrincipalClass::RemotePrincipal => {
            if delegation_header.is_some() {
                return Err(RequestAuthError::Delegation(DelegationError::NotTransitive));
            }
            let (forwarding_key_id, forwarding_site_id, forwarding_signature) =
                match (forwarding_key_id, forwarding_site_id, forwarding_signature) {
                    (Some(key_id), Some(site_id), Some(signature))
                        if !key_id.is_empty() && !site_id.is_empty() && !signature.is_empty() =>
                    {
                        (key_id, site_id, signature)
                    }
                    _ => {
                        return Err(
                        "remote_principal request requires a complete source-node forwarding proof"
                            .into(),
                    );
                    }
                };
            ryeos_node_runtime::identity::validate_canonical_site_id(forwarding_site_id)
                .map_err(|error| format!("{error:#}"))?;
            if auth_key.configured_origin_site_id.as_deref() != Some(forwarding_site_id) {
                return Err(
                    "source-node forwarding site does not match the remote_principal grant".into(),
                );
            }
            let forwarding_content_hash = forwarding_request_content_hash(
                method,
                &canon,
                &body_hash,
                timestamp,
                nonce,
                &audience,
                key_id,
                signature,
                forwarding_key_id,
                forwarding_site_id,
            );
            let (forwarding_fingerprint, forwarding_key) = verify_source_node_cosignature(
                state,
                forwarding_key_id,
                forwarding_site_id,
                forwarding_signature,
                &forwarding_content_hash,
            )?;
            (
                Some(forwarding_site_id.to_string()),
                Some(
                    ryeos_engine::principal_contract::ForwardingAuthorityEvidence {
                        source_node_fingerprint: forwarding_fingerprint,
                        source_node_grant_hash: forwarding_key.source_file_hash,
                        delegation_digest: None,
                        delegation_not_after: None,
                    },
                ),
            )
        }
    };

    // Conditions and named roles are judged after the signature, so only the
    // key's holder learns why either refuses.
    let identity = identity_of(state, fingerprint)?;
    let content = &auth_key.grant.content;
    ryeos_node_runtime::identity::refuse_moved_genesis_holder(
        fingerprint,
        content,
        &auth_key.grant.issued,
        identity.as_ref(),
    )
    .map_err(RequestAuthError::Grant)?;
    let roles = content
        .roles
        .iter()
        .map(|name| Role::read_live(&state.engine, name, state.identity.fingerprint()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(RequestAuthError::Role)?;
    let facts = request_facts(
        state,
        arrival,
        fingerprint,
        authenticated_site_id.as_deref(),
        forwarding_authority
            .as_ref()
            .map(|forwarding| forwarding.source_node_fingerprint.as_str()),
        false,
        names_custody(&content.conditions) || roles.iter().any(Role::names_custody),
        auth_key.grant.issued.custody,
    );
    judge_all(&content.conditions, &facts).map_err(RequestAuthError::Condition)?;
    let caller_grant = ryeos_node_runtime::role_gate::caller_grant_from(
        content,
        identity.clone(),
        &facts,
        |name| {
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
        },
    )
    .map_err(RequestAuthError::Role)?;
    let caller_grant = judge_issuer_chain(state, &auth_key.grant, caller_grant)?;
    let (member_class, scopes) = judge_membership(
        state,
        &auth_key.grant,
        fingerprint,
        caller_grant.unnarrowed_names(),
    )?;
    // Only a key acting on this node in its own right carries its whole
    // grant to the gate. A member's ceiling and a forwarding node's grant
    // narrow `scopes`, and the gate then judges those names alone.
    let caller_grant =
        (member_class.is_none() && facts.origin_site.is_none() && facts.forwarded_by.is_none())
            .then_some(caller_grant);

    record_request_nonce(fingerprint, nonce)?;

    Ok(Principal {
        request_digest: content_hash,
        fingerprint: fingerprint.to_string(),
        scopes,
        member_class,
        principal_class: auth_key.principal_class,
        authenticated_site_id,
        grant_authority: ryeos_engine::principal_contract::AuthenticatedGrantAuthority {
            principal_grant_hash: auth_key.source_file_hash,
            forwarding: forwarding_authority,
        },
        delegated_via: None,
        forwarding_scopes: None,
        identity,
        facts,
        caller_grant,
    })
}

/// A grant passed on holds only what its issuer still holds: judge the
/// presented grant's entries against the issuer chain now, and mark each
/// entry whose link broke so the check refuses it naming the link. A grant
/// that stands on its own is returned as it is.
fn judge_issuer_chain(
    state: &AppState,
    grant: &ryeos_node_runtime::identity::VerifiedAuthorizedKeyGrant,
    mut caller_grant: ryeos_runtime::grant_check::CallerGrant,
) -> Result<ryeos_runtime::grant_check::CallerGrant, RequestAuthError> {
    use ryeos_node_runtime::grant_body::IssueKind;
    use ryeos_node_runtime::issuer_chain::{IssuerRefusal, judge_grant, mark_broken};
    use ryeos_node_runtime::issuer_chain_source::{DirectoryIssuerGrants, held_grant};
    if grant.issued.kind != IssueKind::PassedOn {
        return Ok(caller_grant);
    }
    let node_fingerprint = state.identity.fingerprint().to_owned();
    let read_role = |name: &str| {
        ryeos_node_runtime::role::Role::read_live(&state.engine, name, &node_fingerprint)
            .map_err(|refusal| refusal.to_string())
    };
    let presented = held_grant(grant, read_role).map_err(RequestAuthError::Machine)?;
    let mut source = DirectoryIssuerGrants::new(
        &state.config.authorized_keys_dir,
        &state.identity,
        lillux::time::unix_secs_now(),
        |key| issuer_key_identity(state.engine.trust_store.owner_for(key)),
        read_role,
    )
    .map_err(RequestAuthError::Machine)?;
    match judge_grant(&presented, &mut source) {
        Ok((_, dead)) => mark_broken(&mut caller_grant.entries, &dead),
        Err(refusal @ IssuerRefusal::Store(_)) => {
            return Err(RequestAuthError::Machine(format!(
                "{}: {refusal:?}",
                refusal.code()
            )));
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
pub(crate) fn issuer_key_identity(
    answer: Result<ryeos_engine::trust::ResolvedOwner, ryeos_engine::trust::OwnerRefusal>,
) -> Result<Option<PrincipalId>, String> {
    use ryeos_engine::trust::OwnerRefusal;
    match answer {
        Ok(owner) => Ok(Some(owner.principal)),
        Err(refusal @ (OwnerRefusal::Unavailable | OwnerRefusal::ChainCorrupt { .. })) => {
            Err(format!("{}: {refusal}", refusal.code()))
        }
        Err(_) => Ok(None),
    }
}

/// The identity the key `fingerprint` (bare hex) acts for, through the
/// node's one ownership resolver. A key that no longer acts is refused,
/// typed; a store with no key registry (built in memory) resolves none.
fn identity_of(
    state: &AppState,
    fingerprint: &str,
) -> Result<Option<PrincipalId>, RequestAuthError> {
    match state.engine.trust_store.owner_for(fingerprint) {
        Ok(owner) => Ok(Some(owner.principal)),
        Err(ryeos_engine::trust::OwnerRefusal::Unavailable) => Ok(None),
        Err(refusal) => Err(RequestAuthError::Owner(refusal)),
    }
}

/// The facts of a request this admission verified: each is set only from
/// what was checked above it, never from what the request says of itself.
fn request_facts(
    state: &AppState,
    arrival: Arrival,
    fingerprint: &str,
    origin_site: Option<&str>,
    forwarded_by: Option<&str>,
    delegation: bool,
    needs_custody: bool,
    authorized: Option<KeyCustody>,
) -> RequestFacts {
    RequestFacts {
        local_socket: arrival == Arrival::LocalSocket,
        origin_site: origin_site.map(str::to_owned),
        // A browser session is admitted by its own path, never here.
        browser_session: false,
        forwarded_by: forwarded_by.map(|node| node.strip_prefix("fp:").unwrap_or(node).to_owned()),
        delegation,
        // Worked out only when a condition will judge it.
        custody: needs_custody
            .then(|| key_custody(state, fingerprint, authorized))
            .flatten(),
        // Signed requests verify only Ed25519 keys today.
        algorithm: Some(lillux::crypto::KeyAlgorithm::Ed25519.tag().to_owned()),
    }
}

/// Where the key `fingerprint` (bare hex) is held, worked out by the one
/// custody rule ([`ryeos_node_runtime::condition::key_custody`]).
fn key_custody(
    state: &AppState,
    fingerprint: &str,
    authorized: Option<KeyCustody>,
) -> Option<(KeyCustody, CustodyProof)> {
    ryeos_node_runtime::condition::key_custody(
        &state.config.app_root,
        state.identity.fingerprint(),
        &state.engine.trust_store,
        fingerprint,
        authorized,
    )
}

/// The facts of a request whose primary signer is a forwarding node acting
/// under a principal's delegation.
struct DelegatedRequest<'a> {
    method: &'a str,
    canonical_path: &'a str,
    body_hash: &'a str,
    timestamp: &'a str,
    nonce: &'a str,
    audience: &'a str,
    key_id: &'a str,
    signature: &'a str,
    forwarding_key_id: Option<&'a str>,
    forwarding_site_id: Option<&'a str>,
    forwarding_signature: Option<&'a str>,
    delegation: &'a str,
    request_digest: String,
}

/// Authenticate a request that a remote node forwarded for one of its
/// principals. The node's own signature has already verified. This admits the
/// principal from this node's grants, checks the node's co-signature and the
/// principal's signed delegation, and returns the principal with the authority
/// both its grant and its delegation allow.
fn verify_delegated(
    state: &AppState,
    arrival: Arrival,
    request: &DelegatedRequest<'_>,
    node_key: &AuthorizedKey,
) -> Result<Principal, RequestAuthError> {
    use ryeos_node_runtime::remote_delegation as delegation_lib;
    let refuse = RequestAuthError::Delegation;

    let (Some(forwarding_key_id), Some(forwarding_site_id), Some(forwarding_signature)) = (
        request.forwarding_key_id,
        request.forwarding_site_id,
        request.forwarding_signature,
    ) else {
        return Err("delegated request requires a complete source-node forwarding proof".into());
    };
    if forwarding_key_id != request.key_id {
        return Err("a delegated request is signed and co-signed by the same node key".into());
    }
    ryeos_node_runtime::identity::validate_canonical_site_id(forwarding_site_id)
        .map_err(|error| format!("{error:#}"))?;
    if node_key.configured_origin_site_id.as_deref() != Some(forwarding_site_id) {
        return Err("forwarding site does not match the remote_node grant".into());
    }
    if !node_key
        .scopes
        .iter()
        .any(|scope| scope == ryeos_node_runtime::identity::FORWARDED_OPERATOR_ATTESTATION_SCOPE)
    {
        return Err("forwarding-node grant lacks forwarded-operator attestation authority".into());
    }
    let forwarding_content_hash = forwarding_request_content_hash(
        request.method,
        request.canonical_path,
        request.body_hash,
        request.timestamp,
        request.nonce,
        request.audience,
        request.key_id,
        request.signature,
        forwarding_key_id,
        forwarding_site_id,
    );
    crate::signature_check::verify_ed25519_base64(
        &node_key.public_key,
        forwarding_content_hash.as_bytes(),
        forwarding_signature,
    )
    .map_err(|refusal| {
        refusal.text(
            "invalid forwarding signature encoding",
            "invalid forwarding signature",
        )
    })?;

    // From here the forwarding node has proved itself, so refusals name their
    // cure.
    let signed =
        delegation_lib::SignedDelegation::from_header_value(request.delegation).map_err(refuse)?;
    let own_site = state.threads.site_id();
    let own_node = state.identity.principal_id();
    signed
        .validate_at(
            lillux::time::unix_secs_now(),
            delegation_lib::DelegationParties {
                delegate_site: forwarding_site_id,
                delegate_node: request.key_id,
                audience_site: own_site,
                audience_node: &own_node,
            },
        )
        .map_err(refuse)?;

    let delegator = signed.body.delegator.clone();
    let delegator_fingerprint = signed.body.delegator_fingerprint().map_err(refuse)?;
    let principal_grant = load_authorized_key(
        delegator_fingerprint,
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .map_err(|error| match error.downcast::<AuthorizedKeyError>() {
        Ok(grant_error) => RequestAuthError::Grant(grant_error),
        Err(_) => refuse(DelegationError::PrincipalNotAdmitted {
            delegator: delegator.clone(),
        }),
    })?;
    if principal_grant.principal_class != AuthorizedKeyPrincipalClass::RemotePrincipal
        || principal_grant.configured_origin_site_id.as_deref() != Some(forwarding_site_id)
    {
        return Err(refuse(DelegationError::PrincipalNotAdmitted { delegator }));
    }
    signed.verify(&principal_grant.public_key).map_err(refuse)?;

    let digest = signed
        .digest()
        .map_err(|error| format!("delegation digest: {error:#}"))?;
    let revocations = ryeos_engine::roots::RuntimeRoot::new(state.config.app_root.clone())
        .delegation_revocations_dir();
    if delegation_lib::is_revoked(&revocations, &digest, &state.identity)
        .map_err(|error| format!("delegation revocation ledger: {error:#}"))?
    {
        return Err(refuse(DelegationError::Revoked { digest }));
    }

    let node_fingerprint = request.key_id.strip_prefix("fp:").unwrap_or(request.key_id);
    let identity = identity_of(state, delegator_fingerprint)?;
    let facts = request_facts(
        state,
        arrival,
        delegator_fingerprint,
        Some(forwarding_site_id),
        Some(node_fingerprint),
        true,
        names_custody(&principal_grant.grant.content.conditions),
        principal_grant.grant.issued.custody,
    );
    judge_all(&principal_grant.grant.content.conditions, &facts)
        .map_err(RequestAuthError::Condition)?;
    let scopes = delegation_lib::intersect_scopes(&principal_grant.scopes, &signed.body.scopes);
    let (member_class, scopes) =
        judge_membership(state, &principal_grant.grant, delegator_fingerprint, scopes)?;

    {
        let mut guard = match REPLAY_GUARD.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                tracing::warn!("replay guard mutex was poisoned, recovering");
                poisoned.into_inner()
            }
        };
        let node_fingerprint = request.key_id.strip_prefix("fp:").unwrap_or(request.key_id);
        if !guard.check_and_record(node_fingerprint, request.nonce) {
            return Err("replayed request".into());
        }
    }

    Ok(Principal {
        request_digest: request.request_digest.clone(),
        fingerprint: delegator_fingerprint.to_owned(),
        scopes,
        member_class,
        principal_class: AuthorizedKeyPrincipalClass::RemotePrincipal,
        authenticated_site_id: Some(forwarding_site_id.to_owned()),
        grant_authority: ryeos_engine::principal_contract::AuthenticatedGrantAuthority {
            principal_grant_hash: principal_grant.source_file_hash,
            forwarding: Some(
                ryeos_engine::principal_contract::ForwardingAuthorityEvidence {
                    source_node_fingerprint: request
                        .key_id
                        .strip_prefix("fp:")
                        .unwrap_or(request.key_id)
                        .to_owned(),
                    source_node_grant_hash: node_key.source_file_hash.clone(),
                    delegation_digest: Some(digest),
                    delegation_not_after: Some(signed.body.not_after),
                },
            ),
        },
        delegated_via: Some(forwarding_site_id.to_owned()),
        forwarding_scopes: Some(node_key.scopes.clone()),
        identity,
        facts,
        caller_grant: None,
    })
}

// ---------------------------------------------------------------------------
// Auth middleware was deleted in v0.4.0.
// All auth now happens per-route inside the dispatcher's auth_invoker chain.
// verify_request() is still used by CompiledRyeosSignedVerifier.
// ---------------------------------------------------------------------------

#[cfg(test)]
#[path = "auth_condition_tests.rs"]
mod condition_tests;

#[cfg(test)]
#[path = "auth_issuer_tests.rs"]
mod issuer_tests;

#[cfg(test)]
mod tests {
    #[test]
    fn verifier_matches_shared_request_signing_vectors() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../support/ryeos-request-signing/tests/vectors/request_signing.json"
        ))
        .unwrap();
        let key = Ed25519SigningKey::from_seed(&[7u8; 32]);
        for v in vectors["vectors"].as_array().unwrap() {
            let s = |k: &str| v[k].as_str().unwrap();
            let uri: axum::http::Uri = s("path_and_query").parse().unwrap();
            assert_eq!(canonical_path(&uri), s("canonical_path"), "{}", s("name"));
            assert_eq!(
                lillux::cas::sha256_hex(s("body").as_bytes()),
                s("body_digest")
            );
            let hash = request_content_hash(
                s("method"),
                &canonical_path(&uri),
                &lillux::cas::sha256_hex(s("body").as_bytes()),
                &v["timestamp"].as_u64().unwrap().to_string(),
                s("nonce"),
                s("audience"),
            );
            assert_eq!(hash, s("content_hash"), "{}", s("name"));
            let sig = lillux::crypto::Signer::sign(&key, hash.as_bytes());
            assert_eq!(
                base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
                s("signature"),
                "{}",
                s("name")
            );
        }
    }

    use base64::Engine;
    use lillux::crypto::{Ed25519SigningKey, EncodePrivateKey};
    use tempfile::TempDir;

    use super::*;
    use lillux::crypto::Signature;
    use ryeos_node_runtime::identity::NodeIdentity;

    fn make_node_identity(sk: &Ed25519SigningKey, dir: &std::path::Path) -> NodeIdentity {
        let pem = sk.to_pkcs8_pem(Default::default()).unwrap();
        let key_path = dir.join("node_key.pem");
        std::fs::write(&key_path, pem.as_bytes()).unwrap();
        NodeIdentity::load(&key_path).unwrap()
    }

    #[test]
    fn load_authorized_key_rejects_fingerprint_public_key_mismatch() {
        let real_subject = Ed25519SigningKey::from_seed(&[1u8; 32]);
        let attacker_subject = Ed25519SigningKey::from_seed(&[2u8; 32]);
        let node_signer = Ed25519SigningKey::from_seed(&[3u8; 32]);

        let tmp = TempDir::new().unwrap();
        let node_identity = make_node_identity(&node_signer, tmp.path());
        let auth_dir = tmp.path().join("auth");
        std::fs::create_dir_all(&auth_dir).unwrap();

        let real_fp = lillux::signature::compute_fingerprint(&real_subject.verifying_key());
        let attacker_vk = attacker_subject.verifying_key();
        let attacker_key_b64 =
            base64::engine::general_purpose::STANDARD.encode(attacker_vk.as_bytes());

        let toml_body = format!(
            "schema_version = 4\nprincipal_class = \"local_client\"\nfingerprint = \"{real_fp}\"\npublic_key = \"ed25519:{attacker_key_b64}\"\nidentity = \"pid:v1:7777777777777777777777777777777777777777777777777777777777777777\"\nroles = []\nconditions = []\nlabel = \"evil\"\ncreated_at = \"2026-01-01T00:00:00Z\"\nexpires_at = \"2100-01-01T00:00:00Z\"\n[[capabilities]]\nname = \"*\"\nscope = \"any\"\n[issued]\nkind = \"passed_on\"\nissuer = \"pid:v1:7777777777777777777777777777777777777777777777777777777777777777\"\nkey = \"fp:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n[authorized_by]\nprincipal = \"fp:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n"
        );

        let signed = lillux::signature::sign_content_at(
            &toml_body,
            &node_signer,
            "#",
            None,
            "2026-01-01T00:00:00Z",
        );

        let file_path = auth_dir.join(format!("{real_fp}.toml"));
        std::fs::write(&file_path, signed).unwrap();

        let result = load_authorized_key(&real_fp, &auth_dir, &node_identity);
        let err = result.expect_err("should reject mismatched fingerprint/public_key");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("fingerprint"),
            "error message should mention 'fingerprint', got: {msg}"
        );
    }

    #[test]
    fn load_authorized_key_rejects_unversioned_grant() {
        let subject = Ed25519SigningKey::from_seed(&[4u8; 32]);
        let node_signer = Ed25519SigningKey::from_seed(&[5u8; 32]);
        let tmp = TempDir::new().unwrap();
        let node_identity = make_node_identity(&node_signer, tmp.path());
        let auth_dir = tmp.path().join("auth");
        std::fs::create_dir_all(&auth_dir).unwrap();
        let vk = subject.verifying_key();
        let fp = lillux::signature::compute_fingerprint(&vk);
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.as_bytes());
        let body = format!(
            "fingerprint = \"{fp}\"\npublic_key = \"ed25519:{key_b64}\"\nscopes = [\"ryeos.execute.service.vault/list\"]\nlabel = \"old\"\n"
        );
        let signed = lillux::signature::sign_content_at(
            &body,
            &node_signer,
            "#",
            None,
            "2026-01-01T00:00:00Z",
        );
        std::fs::write(auth_dir.join(format!("{fp}.toml")), signed).unwrap();

        let error = load_authorized_key(&fp, &auth_dir, &node_identity).unwrap_err();
        assert!(format!("{error:#}").contains("schema_version"));
    }

    /// Round-trip: write via canonical writer → load via auth loader → verify.
    #[test]
    fn canonical_writer_auth_loader_round_trip() {
        let client_key = Ed25519SigningKey::from_seed(&[42u8; 32]);
        let node_signer = Ed25519SigningKey::from_seed(&[99u8; 32]);

        let tmp = TempDir::new().unwrap();
        let node_identity = make_node_identity(&node_signer, tmp.path());
        let auth_dir = tmp.path().join("auth");
        std::fs::create_dir_all(&auth_dir).unwrap();

        let client_vk = client_key.verifying_key();
        let client_fp = lillux::signature::compute_fingerprint(&client_vk);
        let client_key_b64 = base64::engine::general_purpose::STANDARD.encode(client_vk.as_bytes());

        // Write via canonical writer using REAL handler-required caps
        // (long-form `ryeos.execute.service.<subject>`). Short-form
        // scopes like "remote.admin" would load fine but never
        // authorize a real handler — see authorizer.rs.
        let scopes = vec![
            "ryeos.execute.service.remote/admin".to_string(),
            "ryeos.execute.service.bundle/install".to_string(),
        ];
        let _path = ryeos_node_runtime::identity::write_authorized_key_toml(
            &auth_dir,
            &client_fp,
            &client_key_b64,
            &ryeos_node_runtime::identity::GrantContent::for_tests("test-round-trip", &scopes),
            "2026-01-01T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
            &node_signer,
            ryeos_node_runtime::identity::WildcardPolicy::Reject,
        )
        .unwrap();

        // Load via auth loader
        let loaded = load_authorized_key(&client_fp, &auth_dir, &node_identity)
            .expect("auth loader should accept canonical writer output");

        // Verify contents
        assert_eq!(
            lillux::signature::compute_fingerprint(&loaded.public_key),
            client_fp,
            "loaded public key fingerprint must match"
        );
        assert_eq!(loaded.scopes, scopes, "loaded scopes must match");
        assert_eq!(loaded.grant.label(), "test-round-trip");

        // Defense in depth: loaded scopes must actually satisfy a real
        // handler's required cap when fed to the authorizer.
        let authorizer = ryeos_runtime::authorizer::Authorizer::new();
        let policy = ryeos_runtime::authorizer::AuthorizationPolicy::require(
            "ryeos.execute.service.bundle/install",
        );
        authorizer
            .authorize(&loaded.scopes, &policy)
            .expect("real handler cap must be satisfied by loaded scopes");
    }

    #[test]
    fn remote_node_grant_round_trip_carries_authenticated_site() {
        let client_key = Ed25519SigningKey::from_seed(&[43u8; 32]);
        let node_signer = Ed25519SigningKey::from_seed(&[98u8; 32]);
        let tmp = TempDir::new().unwrap();
        let node_identity = make_node_identity(&node_signer, tmp.path());
        let auth_dir = tmp.path().join("auth");
        let client_vk = client_key.verifying_key();
        let client_fp = lillux::signature::compute_fingerprint(&client_vk);
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(client_vk.as_bytes());

        ryeos_node_runtime::identity::write_authorized_remote_node_key_toml(
            &auth_dir,
            &client_fp,
            &key_b64,
            &ryeos_node_runtime::identity::GrantContent::for_tests(
                "remote",
                &["ryeos.execute.graph.arc/noop".to_string()],
            ),
            "2026-01-01T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
            "site:origin",
            &node_signer,
        )
        .unwrap();

        let loaded = load_authorized_key(&client_fp, &auth_dir, &node_identity).unwrap();
        assert_eq!(
            loaded.principal_class,
            AuthorizedKeyPrincipalClass::RemoteNode
        );
        assert_eq!(
            loaded.configured_origin_site_id.as_deref(),
            Some("site:origin")
        );
    }

    #[test]
    fn remote_principal_grant_rejects_missing_or_noncanonical_origin() {
        let client_key = Ed25519SigningKey::from_seed(&[44u8; 32]);
        let node_signer = Ed25519SigningKey::from_seed(&[99u8; 32]);
        let tmp = TempDir::new().unwrap();
        let node_identity = make_node_identity(&node_signer, tmp.path());
        let auth_dir = tmp.path().join("auth");
        std::fs::create_dir_all(&auth_dir).unwrap();
        let client_vk = client_key.verifying_key();
        let client_fp = lillux::signature::compute_fingerprint(&client_vk);
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(client_vk.as_bytes());
        let path = auth_dir.join(format!("{client_fp}.toml"));

        for origin_line in ["", "origin_site_id = \"source\"\n"] {
            let body = format!(
                "schema_version = 4\nprincipal_class = \"remote_principal\"\n{origin_line}fingerprint = \"{client_fp}\"\npublic_key = \"ed25519:{key_b64}\"\nidentity = \"pid:v1:7777777777777777777777777777777777777777777777777777777777777777\"\nroles = []\nconditions = []\nlabel = \"remote operator\"\ncreated_at = \"2026-01-01T00:00:00Z\"\nexpires_at = \"2100-01-01T00:00:00Z\"\n[[capabilities]]\nname = \"ryeos.execute.service.remote/run\"\nscope = \"any\"\n[issued]\nkind = \"passed_on\"\nissuer = \"pid:v1:7777777777777777777777777777777777777777777777777777777777777777\"\nkey = \"fp:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n[authorized_by]\nprincipal = \"fp:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n"
            );
            let signed = lillux::signature::sign_content_at(
                &body,
                &node_signer,
                "#",
                None,
                "2026-01-01T00:00:00Z",
            );
            std::fs::write(&path, signed).unwrap();
            assert!(load_authorized_key(&client_fp, &auth_dir, &node_identity).is_err());
        }
    }

    #[test]
    fn directory_validation_rejects_unexpected_entries() {
        let node_signer = Ed25519SigningKey::from_seed(&[97u8; 32]);
        let tmp = TempDir::new().unwrap();
        let node_identity = make_node_identity(&node_signer, tmp.path());
        let auth_dir = tmp.path().join("auth");
        std::fs::create_dir_all(&auth_dir).unwrap();
        std::fs::write(auth_dir.join("README"), "not a grant").unwrap();

        let error = validate_authorized_key_directory(&auth_dir, &node_identity).unwrap_err();
        assert!(error.to_string().contains("unexpected entry"));
    }

    #[cfg(unix)]
    #[test]
    fn directory_validation_rejects_symlinked_grants() {
        use std::os::unix::fs::symlink;

        let node_signer = Ed25519SigningKey::from_seed(&[96u8; 32]);
        let tmp = TempDir::new().unwrap();
        let node_identity = make_node_identity(&node_signer, tmp.path());
        let auth_dir = tmp.path().join("auth");
        std::fs::create_dir_all(&auth_dir).unwrap();
        let outside = tmp.path().join("outside.toml");
        std::fs::write(&outside, "not trusted").unwrap();
        symlink(&outside, auth_dir.join("fp:linked.toml")).unwrap();

        let error = validate_authorized_key_directory(&auth_dir, &node_identity).unwrap_err();
        assert!(error.to_string().contains("non-regular entry"));
    }

    /// Regression: a legitimately node-signed TOML that uses
    /// short-form scopes (`bundle.install` instead of
    /// `ryeos.execute.service.bundle/install`) must be REJECTED at
    /// load time, not silently loaded with useless scopes.
    ///
    /// Without this guard the request authenticates, then every
    /// handler 403s with a misleading "missing capability" message —
    /// the operator never sees that their TOML is broken.
    #[test]
    fn load_authorized_key_rejects_short_form_scopes() {
        let subject = Ed25519SigningKey::from_seed(&[7u8; 32]);
        let node_signer = Ed25519SigningKey::from_seed(&[8u8; 32]);

        let tmp = TempDir::new().unwrap();
        let node_identity = make_node_identity(&node_signer, tmp.path());
        let auth_dir = tmp.path().join("auth");
        std::fs::create_dir_all(&auth_dir).unwrap();

        let vk = subject.verifying_key();
        let fp = lillux::signature::compute_fingerprint(&vk);
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.as_bytes());

        // Hand-craft a TOML with short-form scopes that bypass the
        // canonical writer (which would reject them at write time).
        let body = format!(
            "schema_version = 4\nprincipal_class = \"local_client\"\nfingerprint = \"{fp}\"\npublic_key = \"ed25519:{key_b64}\"\nidentity = \"pid:v1:7777777777777777777777777777777777777777777777777777777777777777\"\nroles = []\nconditions = []\nlabel = \"old-short-form\"\ncreated_at = \"2026-01-01T00:00:00Z\"\nexpires_at = \"2100-01-01T00:00:00Z\"\n[[capabilities]]\nname = \"bundle.install\"\nscope = \"any\"\n[[capabilities]]\nname = \"remote.admin\"\nscope = \"any\"\n[issued]\nkind = \"passed_on\"\nissuer = \"pid:v1:7777777777777777777777777777777777777777777777777777777777777777\"\nkey = \"fp:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n[authorized_by]\nprincipal = \"fp:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n"
        );
        let signed = lillux::signature::sign_content_at(
            &body,
            &node_signer,
            "#",
            None,
            "2026-01-01T00:00:00Z",
        );
        let file_path = auth_dir.join(format!("{fp}.toml"));
        std::fs::write(&file_path, signed).unwrap();

        // Loader must REFUSE to load this file — not load with empty
        // or short-form scopes and silently fail every authorization.
        let err = load_authorized_key(&fp, &auth_dir, &node_identity)
            .expect_err("short-form scope must be rejected at load");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("canonical") || msg.contains("ryeos."),
            "rejection message must mention canonical form, got: {msg}"
        );
        assert!(
            msg.contains("bundle.install") || msg.contains("not canonical"),
            "rejection message must point at the offending scope, got: {msg}"
        );
    }

    /// Canonical-form scopes load fine (positive control for the
    /// short-form regression above).
    #[test]
    fn load_authorized_key_accepts_canonical_scopes() {
        let subject = Ed25519SigningKey::from_seed(&[9u8; 32]);
        let node_signer = Ed25519SigningKey::from_seed(&[10u8; 32]);

        let tmp = TempDir::new().unwrap();
        let node_identity = make_node_identity(&node_signer, tmp.path());
        let auth_dir = tmp.path().join("auth");
        std::fs::create_dir_all(&auth_dir).unwrap();

        let vk = subject.verifying_key();
        let fp = lillux::signature::compute_fingerprint(&vk);
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.as_bytes());

        let body = format!(
            "schema_version = 4\nprincipal_class = \"local_client\"\nfingerprint = \"{fp}\"\npublic_key = \"ed25519:{key_b64}\"\nidentity = \"pid:v1:7777777777777777777777777777777777777777777777777777777777777777\"\nroles = []\nconditions = []\nlabel = \"ok\"\ncreated_at = \"2026-01-01T00:00:00Z\"\nexpires_at = \"2100-01-01T00:00:00Z\"\n[[capabilities]]\nname = \"ryeos.execute.service.vault/list\"\nscope = \"any\"\n[issued]\nkind = \"passed_on\"\nissuer = \"pid:v1:7777777777777777777777777777777777777777777777777777777777777777\"\nkey = \"fp:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n[authorized_by]\nprincipal = \"fp:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n"
        );
        let signed = lillux::signature::sign_content_at(
            &body,
            &node_signer,
            "#",
            None,
            "2026-01-01T00:00:00Z",
        );
        std::fs::write(auth_dir.join(format!("{fp}.toml")), signed).unwrap();

        let loaded = load_authorized_key(&fp, &auth_dir, &node_identity)
            .expect("canonical scopes must load");
        assert_eq!(
            loaded.scopes,
            vec!["ryeos.execute.service.vault/list".to_string()]
        );
    }

    /// A legitimately node-signed key file whose BODY is modified after
    /// signing (here: an extra scope spliced into the array) must be
    /// rejected by the content-hash check — the original signature
    /// header no longer matches the body.
    #[test]
    fn authorized_key_rejects_tampered_body() {
        let subject = Ed25519SigningKey::from_seed(&[11u8; 32]);
        let node_signer = Ed25519SigningKey::from_seed(&[12u8; 32]);

        let tmp = TempDir::new().unwrap();
        let node_identity = make_node_identity(&node_signer, tmp.path());
        let auth_dir = tmp.path().join("auth");
        std::fs::create_dir_all(&auth_dir).unwrap();

        let vk = subject.verifying_key();
        let fp = lillux::signature::compute_fingerprint(&vk);
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.as_bytes());

        // Write a valid node-signed key file via the canonical writer.
        let file_path = ryeos_node_runtime::identity::write_authorized_key_toml(
            &auth_dir,
            &fp,
            &key_b64,
            &ryeos_node_runtime::identity::GrantContent::for_tests(
                "victim",
                &["ryeos.execute.service.vault/list".to_string()],
            ),
            "2026-01-01T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
            &node_signer,
            ryeos_node_runtime::identity::WildcardPolicy::Reject,
        )
        .unwrap();

        // Sanity: the untampered file loads.
        load_authorized_key(&fp, &auth_dir, &node_identity)
            .expect("untampered canonical file must load");

        // Tamper: keep the original signature header, but escalate the
        // scopes in the body.
        let raw = std::fs::read_to_string(&file_path).unwrap();
        let (sig_line, body) = raw.split_once('\n').unwrap();
        let tampered_body = body.replace(
            "\"ryeos.execute.service.vault/list\"",
            "\"ryeos.execute.service.vault/list\", \"ryeos.execute.service.bundle/install\"",
        );
        assert_ne!(body, tampered_body, "tamper must actually change the body");
        std::fs::write(&file_path, format!("{sig_line}\n{tampered_body}")).unwrap();

        let err = load_authorized_key(&fp, &auth_dir, &node_identity)
            .expect_err("body tampered after signing must be rejected");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("tampered"),
            "error message should mention tampering, got: {msg}"
        );
    }

    // ------------------------------------------------------------------
    // verify_request: full request-verification path
    // ------------------------------------------------------------------

    /// Build a minimal AppState for verify_request tests. Mirrors the
    /// build_test_state helper in routes/invokers/none_invocation.rs.
    /// The Store owner sits between the directory and the application so
    /// destructuring drops the application before the Store closes.
    fn build_test_state() -> (
        TempDir,
        ryeos_app::test_support::TestStateStore,
        ryeos_app::state::AppState,
    ) {
        use std::sync::Arc;

        let tmpdir = TempDir::new().unwrap();
        let runtime_db_path =
            ryeos_app::test_support::TestStateStore::runtime_state_dir(tmpdir.path())
                .join("runtime.sqlite3");
        let key_path = tmpdir.path().join("identity").join("node-key.pem");
        let config = ryeos_node_runtime::config::Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            db_path: runtime_db_path.clone(),
            uds_path: tmpdir.path().join("test.sock"),
            app_root: tmpdir.path().to_path_buf(),
            node_signing_key_path: key_path.clone(),
            authorized_keys_dir: tmpdir.path().join("auth"),
        };
        let identity = ryeos_node_runtime::identity::NodeIdentity::create(&key_path).unwrap();
        // The daemon learns the configured operator from public records only:
        // a node public identity, the operator genesis and the signer record.
        identity
            .write_public_identity(&ryeos_engine::trust::node_public_identity_path(
                tmpdir.path(),
            ))
            .unwrap();
        ryeos_node_runtime::operator_identity::test_support::install_operator(
            tmpdir.path(),
            &identity,
        );
        let signer = Arc::new(ryeos_app::state_store::NodeIdentitySigner::from_identity(
            &identity,
        ));
        let mut head_trust = ryeos_state::refs::TrustStore::new();
        head_trust.insert(
            identity.fingerprint().to_string(),
            *identity.verifying_key(),
        );
        let write_barrier = ryeos_app::write_barrier::WriteBarrier::new();
        let store_owner = ryeos_app::test_support::TestStateStore::open_with_barrier(
            tmpdir.path(),
            signer,
            write_barrier.clone(),
            Arc::new(head_trust),
        )
        .unwrap();
        let state_store = std::sync::Arc::clone(store_owner.store());
        let engine = Arc::new(ryeos_engine::engine::Engine::new(
            ryeos_engine::kind_registry::KindRegistry::empty(),
            ryeos_engine::parsers::ParserDispatcher::new(
                ryeos_engine::parsers::ParserRegistry::empty(),
                std::sync::Arc::new(ryeos_engine::handlers::HandlerRegistry::empty()),
            ),
            Vec::new(),
        ));
        let kind_profiles = Arc::new(ryeos_app::kind_profiles::KindProfileRegistry::build(None));
        let events = Arc::new(ryeos_app::event_store_service::EventStoreService::new(
            state_store.clone(),
        ));
        let event_streams = Arc::new(ryeos_app::event_stream::ThreadEventHub::new(16));
        let threads = Arc::new(
            ryeos_app::thread_lifecycle::ThreadLifecycleService::new_for_test_with_site_id(
                state_store.clone(),
                engine.clone(),
                kind_profiles.clone(),
                events.clone(),
                event_streams.clone(),
                "site:testhost",
            )
            .expect("valid test site identity"),
        );
        let commands = Arc::new(ryeos_app::command_service::CommandService::new(
            state_store.clone(),
            kind_profiles,
            events.clone(),
        ));
        let snapshot = ryeos_app::node_config::NodeConfigSnapshot {
            stale_bindings: Vec::new(),
            external_execution: Vec::new(),
            guest_runtime_materialization: Vec::new(),
            runtime_snapshot_production: Vec::new(),
            runtime_snapshot_qualification: Vec::new(),
            bundles: vec![],
            routes: vec![],
            commands: vec![],
        };
        let test_command_registry = Arc::new(
            ryeos_runtime::CommandRegistry::from_records(&[], &Default::default()).unwrap(),
        );
        let test_auth = Arc::new(ryeos_runtime::authorizer::Authorizer::new());
        let controller_lifetime = store_owner.controller_lifetime();
        let state = ryeos_app::state::AppState {
            config: Arc::new(config),
            daemon_build: ryeos_app::build_info::get(),
            isolation: Arc::new(
                ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
            ),
            state_store,
            engine,
            resolution_cache: std::sync::Arc::new(
                ryeos_app::resolution_cache::ResolutionCache::new(128),
            ),
            engine_cache: ryeos_app::engine_cache::EngineCache::new(
                ryeos_app::engine_cache::EngineCacheConfig::default(),
            ),
            identity: Arc::new(identity),
            threads,
            live_input: Arc::new(ryeos_app::live_input_queue::LiveInputQueue::new()),
            events,
            event_streams,
            commands,
            callback_tokens: Arc::new(ryeos_app::callback_token::CallbackCapabilityStore::new()),
            thread_auth: Arc::new(ryeos_app::callback_token::ThreadAuthStore::new()),
            controller_lifetime,
            extensions: Arc::new(ryeos_app::extension_state::ExtensionState::new()),
            write_barrier: Arc::new(write_barrier),
            state_tasks: Default::default(),
            started_at: std::time::Instant::now(),
            started_at_iso: String::new(),
            catalog_health: ryeos_app::state::CatalogHealth {
                status: "ok".into(),
                missing_services: vec![],
            },
            services: Arc::new(crate::registry::build_service_registry()),
            service_descriptors: crate::handlers::ALL,
            node_config: Arc::new(snapshot.clone()),
            external_placement_backends: Arc::new(Default::default()),
            external_candidate_connectors: Arc::new(Default::default()),
            external_provider_configurations: Arc::new(Default::default()),
            external_candidate_imports: Arc::new(Default::default()),
            node_policy: Arc::new(
                ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![
                    ryeos_node_runtime::node_policy::default_launch_trust_record(),
                    ryeos_node_runtime::node_policy::default_authorization_record(),
                    ryeos_node_runtime::node_policy::shipped_event_storage_record(),
                    ryeos_node_runtime::node_policy::shipped_thread_attachments_record(),
                    ryeos_node_runtime::node_policy::shipped_approval_ceiling_record(),
                    ryeos_node_runtime::node_policy::shipped_candidate_integration_record(),
                    Arc::new(
                        ryeos_engine::history_policy::ResolvedNodeThreadHistoryPolicy::test_policy(
                        ),
                    ),
                ]),
            ),
            vault: Arc::new(ryeos_app::vault::EmptyVault),
            provider_env: std::sync::Arc::new(ryeos_app::vault::ProviderEnvironment::none()),
            route_handlers: Default::default(),
            vault_ceilings: std::sync::Arc::new(ryeos_app::vault::VaultCeilings::operator_only(
                "fp:test-operator",
            )),
            command_registry: test_command_registry,
            authorizer: test_auth,
            ignore_matcher: Arc::new(
                ryeos_app::ignore::IgnoreMatcher::from_config(&ryeos_app::ignore::IgnoreConfig {
                    patterns: Vec::new(),
                })
                .unwrap(),
            ),
            sync_include: std::sync::Arc::new(ryeos_state::project_sync::SyncInclude::for_tests()),
            vault_fingerprint: None,
            accounting: None,
            persistent_sessions: Arc::new(
                ryeos_app::persistent_session::PersistentSessionPool::new(),
            ),
            execution_resources: Arc::new(
                ryeos_app::execution_resources::ExecutionResourcePool::deny_all(),
            ),
            scoped_producer_authorities: Arc::new(Default::default()),
            scoped_producer_processes: Arc::new(Default::default()),
            qualification_workspace_custody: Arc::new(Default::default()),
        };
        (tmpdir, store_owner, state)
    }

    /// Register `client_key` as an authorized principal via the
    /// canonical writer (signed by the node's own identity). Returns the
    /// client fingerprint.
    fn register_client_key(
        state: &ryeos_app::state::AppState,
        client_key: &Ed25519SigningKey,
    ) -> String {
        let vk = client_key.verifying_key();
        let fp = lillux::signature::compute_fingerprint(&vk);
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.as_bytes());
        ryeos_node_runtime::identity::write_authorized_key_toml(
            &state.config.authorized_keys_dir,
            &fp,
            &key_b64,
            &ryeos_node_runtime::identity::GrantContent::for_tests(
                "test-client",
                &["ryeos.execute.service.vault/list".to_string()],
            ),
            "2026-01-01T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
            state.identity.signing_key(),
            ryeos_node_runtime::identity::WildcardPolicy::Reject,
        )
        .unwrap();
        fp
    }

    fn register_remote_principal_key(
        state: &ryeos_app::state::AppState,
        operator_key: &Ed25519SigningKey,
        site_id: &str,
    ) -> String {
        register_remote_principal_key_with_scopes(
            state,
            operator_key,
            site_id,
            &["ryeos.execute.service.vault/list".to_string()],
        )
    }

    fn register_remote_principal_key_with_scopes(
        state: &ryeos_app::state::AppState,
        operator_key: &Ed25519SigningKey,
        site_id: &str,
        scopes: &[String],
    ) -> String {
        let vk = operator_key.verifying_key();
        let fp = lillux::signature::compute_fingerprint(&vk);
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.as_bytes());
        ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
            &state.config.authorized_keys_dir,
            &fp,
            &key_b64,
            &ryeos_node_runtime::identity::GrantContent::for_tests("test-remote-principal", scopes),
            "2026-01-01T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
            &state.identity,
            ryeos_node_runtime::identity::WildcardPolicy::Reject,
            false,
            Some(site_id),
            false,
        )
        .unwrap();
        fp
    }

    fn register_remote_node_key(
        state: &ryeos_app::state::AppState,
        node_key: &Ed25519SigningKey,
        site_id: &str,
    ) -> String {
        let vk = node_key.verifying_key();
        let fp = lillux::signature::compute_fingerprint(&vk);
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.as_bytes());
        ryeos_node_runtime::identity::write_authorized_remote_node_key_toml(
            &state.config.authorized_keys_dir,
            &fp,
            &key_b64,
            &ryeos_node_runtime::identity::GrantContent::for_tests(
                "test-forwarding-node",
                &[ryeos_node_runtime::identity::FORWARDED_OPERATOR_ATTESTATION_SCOPE.to_string()],
            ),
            "2026-01-01T00:00:00Z",
            // An admission stands on its own; a grant passed on stands only
            // while its issuer holds what it gives.
            &ryeos_node_runtime::identity::GrantTerms {
                issued: ryeos_node_runtime::identity::Issuance::admission(
                    ryeos_node_runtime::grant_body::test_identity(),
                    "remote-node-test",
                ),
                ..ryeos_node_runtime::identity::GrantTerms::for_tests()
            },
            site_id,
            state.identity.signing_key(),
        )
        .unwrap();
        fp
    }

    /// Client-side signing mirroring remote/client.rs `sign_request`:
    /// Signature = Ed25519(sk, sha256(canonical_string).as_bytes()).
    /// The canonical string is computed over `signed_uri`, which may
    /// differ from the URI later presented to verify_request.
    fn signed_headers(
        client_key: &Ed25519SigningKey,
        fingerprint: &str,
        method: &str,
        signed_uri: &axum::http::Uri,
        body: &[u8],
        timestamp: u64,
        nonce: &str,
        audience: &str,
    ) -> axum::http::HeaderMap {
        let body_hash = lillux::cas::sha256_hex(body);
        let canon = canonical_path(signed_uri);
        let content_hash = request_content_hash(
            method,
            &canon,
            &body_hash,
            &timestamp.to_string(),
            nonce,
            audience,
        );
        let sig = lillux::crypto::Signer::sign(client_key, content_hash.as_bytes());
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "x-ryeos-key-id",
            format!("fp:{fingerprint}").parse().unwrap(),
        );
        headers.insert("x-ryeos-timestamp", timestamp.to_string().parse().unwrap());
        headers.insert("x-ryeos-nonce", nonce.parse().unwrap());
        headers.insert("x-ryeos-signature", sig_b64.parse().unwrap());
        headers
    }

    fn self_certified_body(key: &Ed25519SigningKey) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "public_key": format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes())
            ),
        }))
        .unwrap()
    }

    #[test]
    fn self_enrol_verifier_admits_a_grantless_key_and_the_ordinary_verifier_refuses_it() {
        let (_tmp, _store_owner, state) = build_test_state();
        let key = Ed25519SigningKey::from_seed(&[61u8; 32]);
        let fp = lillux::signature::compute_fingerprint(&key.verifying_key());
        let audience = state.identity.principal_id();
        let uri: axum::http::Uri = "/identity/self-enrol".parse().unwrap();
        let body = self_certified_body(&key);
        let headers = signed_headers(
            &key,
            &fp,
            "POST",
            &uri,
            &body,
            unix_now(),
            "nonce-self-cert-admit",
            &audience,
        );

        // A key with no grant is refused by the ordinary verifier, which
        // every other route uses.
        assert!(verify_request(&state, "POST", &uri, &headers, &body).is_err());

        let admitted = verify_self_certified_request(&state, "POST", &uri, &headers, &body)
            .expect("the key signed its own named public key");
        assert_eq!(admitted.fingerprint, fp);

        // The same signed request is a replay the second time.
        let replay = verify_self_certified_request(&state, "POST", &uri, &headers, &body)
            .expect_err("a repeated nonce is refused");
        assert!(replay.to_string().contains("replayed"));
    }

    #[test]
    fn self_enrol_verifier_binds_the_signature_to_the_key_the_body_names() {
        let (_tmp, _store_owner, state) = build_test_state();
        let signer = Ed25519SigningKey::from_seed(&[62u8; 32]);
        let named = Ed25519SigningKey::from_seed(&[63u8; 32]);
        let signer_fp = lillux::signature::compute_fingerprint(&signer.verifying_key());
        let named_fp = lillux::signature::compute_fingerprint(&named.verifying_key());
        let audience = state.identity.principal_id();
        let uri: axum::http::Uri = "/identity/self-enrol".parse().unwrap();

        // The body names another key than the one signing: refused.
        let body = self_certified_body(&named);
        let headers = signed_headers(
            &signer,
            &signer_fp,
            "POST",
            &uri,
            &body,
            unix_now(),
            "nonce-self-cert-other-key",
            &audience,
        );
        assert!(verify_self_certified_request(&state, "POST", &uri, &headers, &body).is_err());

        // The key id names the other key, signed by someone else: refused.
        let body = self_certified_body(&named);
        let headers = signed_headers(
            &signer,
            &named_fp,
            "POST",
            &uri,
            &body,
            unix_now(),
            "nonce-self-cert-forged",
            &audience,
        );
        assert!(verify_self_certified_request(&state, "POST", &uri, &headers, &body).is_err());

        // A body with no public key names nothing to verify against.
        let headers = signed_headers(
            &signer,
            &signer_fp,
            "POST",
            &uri,
            b"{}",
            unix_now(),
            "nonce-self-cert-no-key",
            &audience,
        );
        assert!(verify_self_certified_request(&state, "POST", &uri, &headers, b"{}").is_err());
    }

    #[test]
    fn signed_request_digest_is_the_signed_content_hash() {
        let client_key = Ed25519SigningKey::from_seed(&[31u8; 32]);
        let uri: axum::http::Uri = "/execute?b=2&a=1".parse().unwrap();
        let body = br#"{"item_ref":"tool:example/run"}"#;
        let headers = signed_headers(
            &client_key,
            "client",
            "POST",
            &uri,
            body,
            1_700_000_000,
            "nonce-request-digest",
            "fp:audience",
        );
        let digest = signed_request_digest("fp:audience", "POST", &uri, &headers, body)
            .expect("signed headers present");
        let signature = base64::engine::general_purpose::STANDARD
            .decode(headers.get("x-ryeos-signature").unwrap().to_str().unwrap())
            .unwrap();
        client_key
            .verifying_key()
            .verify(
                digest.as_bytes(),
                &Signature::from_slice(&signature).unwrap(),
            )
            .expect("the request digest is exactly what the caller signed");
        assert_ne!(
            signed_request_digest("fp:audience", "POST", &uri, &headers, b"{}"),
            Some(digest),
            "a different body is a different request"
        );
        assert!(
            signed_request_digest(
                "fp:audience",
                "POST",
                &uri,
                &axum::http::HeaderMap::new(),
                body
            )
            .is_none()
        );
    }

    fn add_forwarding_proof(
        headers: &mut axum::http::HeaderMap,
        forwarding_key: &Ed25519SigningKey,
        forwarding_fingerprint: &str,
        forwarding_site_id: &str,
        method: &str,
        uri: &axum::http::Uri,
        body: &[u8],
        audience: &str,
    ) {
        let header = |name: &str| headers.get(name).unwrap().to_str().unwrap().to_string();
        let primary_key_id = header("x-ryeos-key-id");
        let timestamp = header("x-ryeos-timestamp");
        let nonce = header("x-ryeos-nonce");
        let primary_signature = header("x-ryeos-signature");
        let forwarding_key_id = format!("fp:{forwarding_fingerprint}");
        let content_hash = forwarding_request_content_hash(
            method,
            &canonical_path(uri),
            &lillux::cas::sha256_hex(body),
            &timestamp,
            &nonce,
            audience,
            &primary_key_id,
            &primary_signature,
            &forwarding_key_id,
            forwarding_site_id,
        );
        let signature = lillux::crypto::Signer::sign(forwarding_key, content_hash.as_bytes());
        headers.insert(
            "x-ryeos-forwarding-key-id",
            forwarding_key_id.parse().unwrap(),
        );
        headers.insert(
            "x-ryeos-forwarding-site-id",
            forwarding_site_id.parse().unwrap(),
        );
        headers.insert(
            "x-ryeos-forwarding-signature",
            base64::engine::general_purpose::STANDARD
                .encode(signature.to_bytes())
                .parse()
                .unwrap(),
        );
    }

    fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// A request signed before the daemon started is refused even inside the
    /// freshness window, because the nonce record did not survive the
    /// restart; one signed after the start verifies.
    #[test]
    fn a_request_signed_before_the_node_started_is_refused() {
        let (_tmp, _store_owner, mut state) = build_test_state();
        // This node started 60 seconds ago.
        state.started_at = Instant::now()
            .checked_sub(std::time::Duration::from_secs(60))
            .expect("the clock reaches back a minute");
        let client_key = Ed25519SigningKey::from_seed(&[22u8; 32]);
        let fp = register_client_key(&state, &client_key);
        let audience = state.identity.principal_id();
        let uri: axum::http::Uri = "/api/v1/status".parse().unwrap();

        let before_start = unix_now() - 90;
        let headers = signed_headers(
            &client_key,
            &fp,
            "GET",
            &uri,
            b"",
            before_start,
            "nonce-before-start-test",
            &audience,
        );
        let err = verify_request(&state, "GET", &uri, &headers, b"")
            .expect_err("a request signed before the node started must be refused");
        assert!(
            err.to_string().contains(REQUEST_PREDATES_NODE_START),
            "got: {err}"
        );

        let after_start = unix_now() - 30;
        let headers = signed_headers(
            &client_key,
            &fp,
            "GET",
            &uri,
            b"",
            after_start,
            "nonce-after-start-test",
            &audience,
        );
        let principal = verify_request(&state, "GET", &uri, &headers, b"")
            .expect("a request signed after the node started must verify");
        assert_eq!(principal.fingerprint, fp);
    }

    /// The start is judged in whole seconds from the exact start instant: a
    /// request signed in the second the node started verifies, even when that
    /// second is earlier than now's whole second minus the whole seconds since
    /// the start.
    #[test]
    fn a_request_signed_in_the_start_second_verifies() {
        let (_tmp, _store_owner, mut state) = build_test_state();
        // Start the node 1 ms before the whole second one second ago, so the
        // start second is two whole seconds back while only one whole second
        // has elapsed past the current second's start. The monotonic clock is
        // read before the wall clock: any delay between the two reads then
        // moves the derived start earlier, never across into the next second.
        let monotonic = Instant::now();
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let since_start = std::time::Duration::from_secs(1)
            + std::time::Duration::from_nanos(u64::from(wall.subsec_nanos()))
            + std::time::Duration::from_millis(1);
        state.started_at = monotonic
            .checked_sub(since_start)
            .expect("the clock reaches back two seconds");
        let start_second = (wall - since_start).as_secs();
        let client_key = Ed25519SigningKey::from_seed(&[23u8; 32]);
        let fp = register_client_key(&state, &client_key);
        let audience = state.identity.principal_id();
        let uri: axum::http::Uri = "/api/v1/status".parse().unwrap();
        let headers = signed_headers(
            &client_key,
            &fp,
            "GET",
            &uri,
            b"",
            start_second,
            "nonce-start-second-test",
            &audience,
        );
        let principal = verify_request(&state, "GET", &uri, &headers, b"")
            .expect("a request signed in the start second must verify");
        assert_eq!(principal.fingerprint, fp);
    }

    /// A request whose timestamp is older than TIMESTAMP_MAX_AGE_SECS
    /// is rejected as expired; an otherwise-identical fresh request
    /// passes (positive control).
    #[test]
    fn replay_guard_rejects_stale_timestamp() {
        let (_tmp, _store_owner, state) = build_test_state();
        let client_key = Ed25519SigningKey::from_seed(&[21u8; 32]);
        let fp = register_client_key(&state, &client_key);
        let audience = state.identity.principal_id();
        let uri: axum::http::Uri = "/api/v1/status".parse().unwrap();

        // Stale: just past the freshness window.
        let stale_ts = unix_now() - (TIMESTAMP_MAX_AGE_SECS + 5);
        let headers = signed_headers(
            &client_key,
            &fp,
            "GET",
            &uri,
            b"",
            stale_ts,
            "nonce-stale-timestamp-test",
            &audience,
        );
        let err = verify_request(&state, "GET", &uri, &headers, b"")
            .expect_err("stale timestamp must be rejected");
        assert!(
            err.to_string().contains("expired"),
            "stale-timestamp rejection should say expired, got: {err}"
        );

        // Fresh positive control: same key, same URI, current timestamp.
        let headers = signed_headers(
            &client_key,
            &fp,
            "GET",
            &uri,
            b"",
            unix_now(),
            "nonce-fresh-timestamp-test",
            &audience,
        );
        let principal =
            verify_request(&state, "GET", &uri, &headers, b"").expect("fresh request must verify");
        assert_eq!(principal.fingerprint, fp);
    }

    /// Canonicalization sorts query params, so a signature computed
    /// over the sorted form verifies a request whose params arrive in
    /// a different textual order — while changing an actual param
    /// VALUE breaks the signature.
    #[test]
    fn signature_binds_query_param_order() {
        let (_tmp, _store_owner, state) = build_test_state();
        let client_key = Ed25519SigningKey::from_seed(&[22u8; 32]);
        let fp = register_client_key(&state, &client_key);
        let audience = state.identity.principal_id();

        let signed_uri: axum::http::Uri = "/api/v1/items?alpha=1&beta=2".parse().unwrap();
        let reordered_uri: axum::http::Uri = "/api/v1/items?beta=2&alpha=1".parse().unwrap();

        // Both spellings canonicalize identically.
        assert_eq!(canonical_path(&signed_uri), canonical_path(&reordered_uri));

        // Sign over the sorted form, present the reordered form: passes.
        let headers = signed_headers(
            &client_key,
            &fp,
            "GET",
            &signed_uri,
            b"",
            unix_now(),
            "nonce-query-order-pass",
            &audience,
        );
        let principal = verify_request(&state, "GET", &reordered_uri, &headers, b"")
            .expect("reordered query params must still verify");
        assert_eq!(principal.fingerprint, fp);

        // Same signature, but an actually different param value: fails.
        let altered_uri: axum::http::Uri = "/api/v1/items?beta=3&alpha=1".parse().unwrap();
        let headers = signed_headers(
            &client_key,
            &fp,
            "GET",
            &signed_uri,
            b"",
            unix_now(),
            "nonce-query-order-fail",
            &audience,
        );
        let err = verify_request(&state, "GET", &altered_uri, &headers, b"")
            .expect_err("altered query param value must fail verification");
        assert!(
            err.to_string().contains("invalid signature"),
            "value change should break the signature, got: {err}"
        );
    }

    #[test]
    fn remote_principal_requires_and_verifies_source_node_cosignature() {
        let (_tmp, _store_owner, state) = build_test_state();
        let operator_key = Ed25519SigningKey::from_seed(&[23u8; 32]);
        let forwarding_key = Ed25519SigningKey::from_seed(&[24u8; 32]);
        let site_id = "site:source";
        let operator_fp = register_remote_principal_key(&state, &operator_key, site_id);
        let forwarding_fp = register_remote_node_key(&state, &forwarding_key, site_id);
        let audience = state.identity.principal_id();
        let uri: axum::http::Uri = "/execute".parse().unwrap();
        let body = br#"{"item_ref":"test"}"#;

        let headers = signed_headers(
            &operator_key,
            &operator_fp,
            "POST",
            &uri,
            body,
            unix_now(),
            "nonce-remote-principal-missing-proof",
            &audience,
        );
        let error = verify_request(&state, "POST", &uri, &headers, body)
            .expect_err("remote operator without a source-node proof must fail");
        assert!(error.to_string().contains("source-node forwarding proof"));

        let mut headers = signed_headers(
            &operator_key,
            &operator_fp,
            "POST",
            &uri,
            body,
            unix_now(),
            "nonce-remote-principal-valid-proof",
            &audience,
        );
        add_forwarding_proof(
            &mut headers,
            &forwarding_key,
            &forwarding_fp,
            site_id,
            "POST",
            &uri,
            body,
            &audience,
        );
        let principal = verify_request(&state, "POST", &uri, &headers, body)
            .expect("co-signed remote operator request must verify");
        assert_eq!(
            principal.principal_class,
            AuthorizedKeyPrincipalClass::RemotePrincipal
        );
        assert_eq!(principal.authenticated_site_id.as_deref(), Some(site_id));
    }

    #[test]
    fn remote_principal_rejects_forwarding_proof_from_wrong_site() {
        let (_tmp, _store_owner, state) = build_test_state();
        let operator_key = Ed25519SigningKey::from_seed(&[25u8; 32]);
        let forwarding_key = Ed25519SigningKey::from_seed(&[26u8; 32]);
        let operator_fp =
            register_remote_principal_key(&state, &operator_key, "site:expected-source");
        let forwarding_fp =
            register_remote_node_key(&state, &forwarding_key, "site:different-source");
        let audience = state.identity.principal_id();
        let uri: axum::http::Uri = "/execute".parse().unwrap();
        let body = br#"{"item_ref":"test"}"#;
        let mut headers = signed_headers(
            &operator_key,
            &operator_fp,
            "POST",
            &uri,
            body,
            unix_now(),
            "nonce-remote-principal-wrong-site",
            &audience,
        );
        add_forwarding_proof(
            &mut headers,
            &forwarding_key,
            &forwarding_fp,
            "site:different-source",
            "POST",
            &uri,
            body,
            &audience,
        );
        let error = verify_request(&state, "POST", &uri, &headers, body)
            .expect_err("a different admitted site must not satisfy the operator grant");
        assert!(
            error
                .to_string()
                .contains("does not match the remote_principal grant")
        );
    }

    #[test]
    fn configured_operator_key_is_never_accepted_as_remote_node() {
        let (_tmp, _store_owner, state) = build_test_state();
        let operator_key = Ed25519SigningKey::from_seed(&[27u8; 32]);
        let pem = operator_key.to_pkcs8_pem(Default::default()).unwrap();
        let operator_pem = _tmp.path().join("operator-27.pem");
        std::fs::write(&operator_pem, pem.as_bytes()).unwrap();
        let operator = NodeIdentity::load(&operator_pem).unwrap();
        ryeos_node_runtime::operator_identity::test_support::write_operator_records(
            &state.config.app_root,
            &state.identity,
            &operator,
        );
        let operator_fp = register_remote_node_key(&state, &operator_key, "site:source");
        let audience = state.identity.principal_id();
        let uri: axum::http::Uri = "/execute".parse().unwrap();
        let headers = signed_headers(
            &operator_key,
            &operator_fp,
            "POST",
            &uri,
            b"{}",
            unix_now(),
            "nonce-configured-operator-remote-node",
            &audience,
        );
        let error = verify_request(&state, "POST", &uri, &headers, b"{}")
            .expect_err("configured operator remote_node confusion must fail");
        assert!(
            error
                .to_string()
                .contains("cannot authenticate through a remote_node grant")
        );
    }

    /// Write a grant for `client_key` that lapsed long ago.
    fn register_expired_client_key(
        state: &ryeos_app::state::AppState,
        client_key: &Ed25519SigningKey,
    ) -> String {
        let vk = client_key.verifying_key();
        let fp = lillux::signature::compute_fingerprint(&vk);
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.as_bytes());
        ryeos_node_runtime::identity::create_authorized_key_toml(
            &state.config.authorized_keys_dir,
            &fp,
            &key_b64,
            &ryeos_node_runtime::identity::GrantContent::for_tests(
                "lapsed-client",
                &["ryeos.execute.service.vault/list".to_string()],
            ),
            "2026-01-01T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms {
                expires_at: GrantExpiry::At(1_000),
                authorized_by: ryeos_node_runtime::identity::AuthorizedBy::principal_request(
                    &"a".repeat(64),
                    None,
                ),
                issued: ryeos_node_runtime::identity::Issuance::passed_on(
                    ryeos_node_runtime::grant_body::test_identity(),
                    &"a".repeat(64),
                ),
            },
            state.identity.signing_key(),
        )
        .unwrap();
        fp
    }

    #[test]
    fn expired_grant_reveals_expiry_only_after_signature_check() {
        let (_tmp, _store_owner, state) = build_test_state();
        let client_key = Ed25519SigningKey::from_seed(&[81u8; 32]);
        let impostor_key = Ed25519SigningKey::from_seed(&[82u8; 32]);
        let fp = register_expired_client_key(&state, &client_key);
        let audience = state.identity.principal_id();
        let uri: axum::http::Uri = "/execute".parse().unwrap();

        // The key holder is told its grant lapsed.
        let headers = signed_headers(
            &client_key,
            &fp,
            "POST",
            &uri,
            b"{}",
            unix_now(),
            "nonce-expired-holder",
            &audience,
        );
        match verify_request(&state, "POST", &uri, &headers, b"{}") {
            Err(RequestAuthError::Grant(error)) => {
                assert_eq!(error.code(), "grant_expired");
                assert!(error.to_string().contains("renew"), "{error}");
            }
            other => panic!("expected a typed expiry refusal, got {other:?}"),
        }

        // Someone who names the fingerprint but cannot sign for it is told
        // nothing about the grant.
        let headers = signed_headers(
            &impostor_key,
            &fp,
            "POST",
            &uri,
            b"{}",
            unix_now(),
            "nonce-expired-impostor",
            &audience,
        );
        match verify_request(&state, "POST", &uri, &headers, b"{}") {
            Err(RequestAuthError::Refused(reason)) => {
                assert!(reason.contains("invalid signature"), "{reason}");
            }
            other => panic!("expected a plain refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_lapsed_grant_is_not_a_boot_failure_but_a_stale_one_is() {
        let (_tmp, _store_owner, state) = build_test_state();
        let client_key = Ed25519SigningKey::from_seed(&[83u8; 32]);
        register_expired_client_key(&state, &client_key);
        validate_authorized_key_directory(&state.config.authorized_keys_dir, &state.identity)
            .expect("a lapsed grant keeps its integrity");

        let stale_key = Ed25519SigningKey::from_seed(&[84u8; 32]);
        let vk = stale_key.verifying_key();
        let fp = lillux::signature::compute_fingerprint(&vk);
        let body = format!(
            "schema_version = 2\nprincipal_class = \"local_client\"\nfingerprint = \"{fp}\"\npublic_key = \"ed25519:{}\"\nscopes = [\"ryeos.execute.service.vault/list\"]\nlabel = \"old\"\ngranted_by = \"test\"\ncreated_at = \"2026-01-01T00:00:00Z\"\n",
            base64::engine::general_purpose::STANDARD.encode(vk.as_bytes())
        );
        std::fs::write(
            state.config.authorized_keys_dir.join(format!("{fp}.toml")),
            lillux::signature::sign_content(&body, state.identity.signing_key(), "#", None),
        )
        .unwrap();
        let error =
            validate_authorized_key_directory(&state.config.authorized_keys_dir, &state.identity)
                .expect_err("a stale grant keeps the daemon from starting");
        assert!(format!("{error:#}").contains("re-issue"), "{error:#}");
    }

    // ------------------------------------------------------------------
    // Delegated requests
    // ------------------------------------------------------------------

    const SITE_A: &str = "site:source";
    const GRANT_SCOPES: [&str; 3] = [
        "ryeos.execute.service.remote/run",
        "ryeos.execute.service.remote/push",
        "ryeos.execute.service.vault/list",
    ];

    /// A node B holding one forwarding node admitted as `remote_node` for
    /// site A, and one principal admitted as `remote_principal` for site A.
    struct Delegated {
        // The application drops before the store that owns its state, which
        // drops before the directory that holds both.
        state: ryeos_app::state::AppState,
        _store_owner: ryeos_app::test_support::TestStateStore,
        _tmp: TempDir,
        user_key: Ed25519SigningKey,
        node_key: Ed25519SigningKey,
        node_fp: String,
        user_fp: String,
    }

    impl Delegated {
        fn new(seed: u8) -> Self {
            let (tmp, store_owner, state) = build_test_state();
            let user_key = Ed25519SigningKey::from_seed(&[seed; 32]);
            let node_key = Ed25519SigningKey::from_seed(&[seed + 1; 32]);
            let scopes: Vec<String> = GRANT_SCOPES.iter().map(|s| (*s).to_owned()).collect();
            let user_fp =
                register_remote_principal_key_with_scopes(&state, &user_key, SITE_A, &scopes);
            let node_fp = register_remote_node_key(&state, &node_key, SITE_A);
            Self {
                state,
                _store_owner: store_owner,
                _tmp: tmp,
                user_key,
                node_key,
                node_fp,
                user_fp,
            }
        }

        fn delegation(
            &self,
            scopes: &[&str],
            not_after: u64,
        ) -> ryeos_node_runtime::remote_delegation::SignedDelegation {
            self.delegation_to(scopes, not_after, self.state.threads.site_id())
        }

        fn delegation_to(
            &self,
            scopes: &[&str],
            not_after: u64,
            audience_site: &str,
        ) -> ryeos_node_runtime::remote_delegation::SignedDelegation {
            use ryeos_node_runtime::remote_delegation::{
                DelegationBody, DelegationParties, SignedDelegation,
            };
            let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_owned()).collect();
            let body = DelegationBody::new(
                &format!("fp:{}", self.user_fp),
                DelegationParties {
                    delegate_site: SITE_A,
                    delegate_node: &format!("fp:{}", self.node_fp),
                    audience_site,
                    audience_node: &self.state.identity.principal_id(),
                },
                &scopes,
                not_after,
            );
            SignedDelegation::sign(body, &self.user_key).unwrap()
        }

        /// A request the forwarding node signs and co-signs, carrying the
        /// delegation.
        fn request(
            &self,
            nonce: &str,
            delegation: Option<&ryeos_node_runtime::remote_delegation::SignedDelegation>,
            cosign: bool,
        ) -> (axum::http::Uri, axum::http::HeaderMap, &'static [u8]) {
            let audience = self.state.identity.principal_id();
            let uri: axum::http::Uri = "/execute".parse().unwrap();
            let body: &'static [u8] = br#"{"item_ref":"test"}"#;
            let mut headers = signed_headers(
                &self.node_key,
                &self.node_fp,
                "POST",
                &uri,
                body,
                unix_now(),
                nonce,
                &audience,
            );
            if cosign {
                add_forwarding_proof(
                    &mut headers,
                    &self.node_key,
                    &self.node_fp,
                    SITE_A,
                    "POST",
                    &uri,
                    body,
                    &audience,
                );
            }
            if let Some(delegation) = delegation {
                headers.insert(
                    ryeos_node_runtime::remote_delegation::DELEGATION_HEADER,
                    delegation.to_header_value().unwrap().parse().unwrap(),
                );
            }
            (uri, headers, body)
        }

        fn verify(
            &self,
            nonce: &str,
            delegation: Option<&ryeos_node_runtime::remote_delegation::SignedDelegation>,
            cosign: bool,
        ) -> Result<Principal, RequestAuthError> {
            let (uri, headers, body) = self.request(nonce, delegation, cosign);
            verify_request(&self.state, "POST", &uri, &headers, body)
        }
    }

    fn refusal_code(error: &RequestAuthError) -> Option<&'static str> {
        match error {
            RequestAuthError::Delegation(error) => Some(error.code()),
            _ => None,
        }
    }

    #[test]
    fn delegated_request_requires_forwarding_cosignature() {
        let node = Delegated::new(40);
        let delegation = node.delegation(&["ryeos.execute.service.remote/run"], unix_now() + 600);
        let error = node
            .verify("nonce-delegated-no-cosign", Some(&delegation), false)
            .expect_err("a delegated request without the co-signature must fail");
        assert!(error.to_string().contains("forwarding proof"), "{error}");
        node.verify("nonce-delegated-cosign", Some(&delegation), true)
            .expect("the same request with the co-signature verifies");
    }

    #[test]
    fn delegated_request_principal_is_delegator() {
        let node = Delegated::new(42);
        let delegation = node.delegation(&["ryeos.execute.service.remote/run"], unix_now() + 600);
        let principal = node
            .verify("nonce-delegated-principal", Some(&delegation), true)
            .unwrap();
        assert_eq!(principal.fingerprint, node.user_fp);
        assert_eq!(
            principal.principal_class,
            AuthorizedKeyPrincipalClass::RemotePrincipal
        );
        assert_eq!(principal.authenticated_site_id.as_deref(), Some(SITE_A));
        assert_eq!(principal.delegated_via.as_deref(), Some(SITE_A));
        let forwarding = principal.grant_authority.forwarding.unwrap();
        assert_eq!(forwarding.source_node_fingerprint, node.node_fp);
        assert_eq!(
            forwarding.delegation_digest,
            Some(delegation.digest().unwrap())
        );
    }

    #[test]
    fn delegated_request_scopes_are_grant_and_delegation_intersection() {
        let node = Delegated::new(44);
        let delegation = node.delegation(
            &[
                "ryeos.execute.service.remote/run",
                "ryeos.execute.service.remote/pull",
                "ryeos.execute.tool.*",
            ],
            unix_now() + 600,
        );
        let principal = node
            .verify("nonce-delegated-scopes", Some(&delegation), true)
            .unwrap();
        assert_eq!(
            principal.scopes,
            vec!["ryeos.execute.service.remote/run".to_owned()],
            "the delegation lends tool scopes the grant never held, and withholds the rest of the grant"
        );
    }

    #[test]
    fn delegated_forwarded_request_is_not_transitive() {
        let node = Delegated::new(46);
        let delegation = node.delegation(&["ryeos.execute.service.remote/run"], unix_now() + 600);
        // The primary signer is the principal's own key (a request that was
        // already forwarded once), and it also carries a delegation.
        let audience = node.state.identity.principal_id();
        let uri: axum::http::Uri = "/execute".parse().unwrap();
        let body = br#"{"item_ref":"test"}"#;
        let mut headers = signed_headers(
            &node.user_key,
            &node.user_fp,
            "POST",
            &uri,
            body,
            unix_now(),
            "nonce-delegated-transitive",
            &audience,
        );
        add_forwarding_proof(
            &mut headers,
            &node.node_key,
            &node.node_fp,
            SITE_A,
            "POST",
            &uri,
            body,
            &audience,
        );
        headers.insert(
            ryeos_node_runtime::remote_delegation::DELEGATION_HEADER,
            delegation.to_header_value().unwrap().parse().unwrap(),
        );
        let error = verify_request(&node.state, "POST", &uri, &headers, body).unwrap_err();
        assert_eq!(
            refusal_code(&error),
            Some("remote_delegation_not_transitive")
        );
    }

    #[test]
    fn delegated_request_refuses_wrong_audience_expiry_and_tamper() {
        let node = Delegated::new(48);
        let wrong_audience = node.delegation_to(
            &["ryeos.execute.service.remote/run"],
            unix_now() + 600,
            "site:elsewhere",
        );
        let error = node
            .verify("nonce-delegated-audience", Some(&wrong_audience), true)
            .unwrap_err();
        assert_eq!(
            refusal_code(&error),
            Some("remote_delegation_wrong_audience")
        );

        let expired = node.delegation(&["ryeos.execute.service.remote/run"], 1_000);
        let error = node
            .verify("nonce-delegated-expired", Some(&expired), true)
            .unwrap_err();
        assert_eq!(refusal_code(&error), Some("remote_delegation_expired"));

        let mut tampered = node.delegation(&["ryeos.execute.service.remote/run"], unix_now() + 600);
        tampered.body.scopes = vec!["ryeos.execute.service.remote/push".to_owned()];
        let error = node
            .verify("nonce-delegated-tamper", Some(&tampered), true)
            .unwrap_err();
        assert_eq!(
            refusal_code(&error),
            Some("remote_delegation_bad_signature")
        );
    }

    #[test]
    fn remote_principal_grant_must_name_origin_site() {
        let node = Delegated::new(50);
        // The delegator is admitted for a different origin site than the
        // forwarding node's.
        let other_user = Ed25519SigningKey::from_seed(&[90u8; 32]);
        let other_fp = register_remote_principal_key_with_scopes(
            &node.state,
            &other_user,
            "site:another-source",
            &["ryeos.execute.service.remote/run".to_owned()],
        );
        use ryeos_node_runtime::remote_delegation::{
            DelegationBody, DelegationParties, SignedDelegation,
        };
        let body = DelegationBody::new(
            &format!("fp:{other_fp}"),
            DelegationParties {
                delegate_site: SITE_A,
                delegate_node: &format!("fp:{}", node.node_fp),
                audience_site: node.state.threads.site_id(),
                audience_node: &node.state.identity.principal_id(),
            },
            &["ryeos.execute.service.remote/run".to_owned()],
            unix_now() + 600,
        );
        let delegation = SignedDelegation::sign(body, &other_user).unwrap();
        let error = node
            .verify("nonce-delegated-origin", Some(&delegation), true)
            .unwrap_err();
        assert_eq!(
            refusal_code(&error),
            Some("remote_delegation_principal_not_admitted")
        );
        // A delegator with no grant at all is refused the same way.
        let stranger = Ed25519SigningKey::from_seed(&[91u8; 32]);
        let body = DelegationBody::new(
            &format!(
                "fp:{}",
                lillux::signature::compute_fingerprint(&stranger.verifying_key())
            ),
            DelegationParties {
                delegate_site: SITE_A,
                delegate_node: &format!("fp:{}", node.node_fp),
                audience_site: node.state.threads.site_id(),
                audience_node: &node.state.identity.principal_id(),
            },
            &["ryeos.execute.service.remote/run".to_owned()],
            unix_now() + 600,
        );
        let delegation = SignedDelegation::sign(body, &stranger).unwrap();
        let error = node
            .verify("nonce-delegated-stranger", Some(&delegation), true)
            .unwrap_err();
        assert_eq!(
            refusal_code(&error),
            Some("remote_delegation_principal_not_admitted")
        );
    }

    #[test]
    fn a_tombstoned_delegation_is_refused_and_others_are_not() {
        let node = Delegated::new(52);
        let revoked = node.delegation(&["ryeos.execute.service.remote/run"], unix_now() + 600);
        let kept = node.delegation(&["ryeos.execute.service.remote/run"], unix_now() + 600);
        node.verify("nonce-delegated-before-revoke", Some(&revoked), true)
            .unwrap();
        let revocations = ryeos_engine::roots::RuntimeRoot::new(node.state.config.app_root.clone())
            .delegation_revocations_dir();
        std::fs::create_dir_all(revocations.parent().unwrap()).unwrap();
        ryeos_node_runtime::remote_delegation::write_tombstone(
            &revocations,
            &revoked.digest().unwrap(),
            &revoked.body.delegator,
            &revoked.body.delegator,
            None,
            None,
            &node.state.identity,
            unix_now(),
        )
        .unwrap();
        let error = node
            .verify("nonce-delegated-after-revoke", Some(&revoked), true)
            .unwrap_err();
        assert_eq!(refusal_code(&error), Some("remote_delegation_revoked"));
        node.verify("nonce-delegated-other", Some(&kept), true)
            .expect("only the tombstoned digest is refused");
    }

    #[test]
    fn delegated_verification_does_not_depend_on_how_the_origin_is_pinned() {
        // The receiving node admits the forwarding node from its grants and the
        // delegation alone. An origin this node pinned inbound-only (a node
        // that only calls in) must still verify.
        let node = Delegated::new(54);
        let origin = Ed25519SigningKey::from_seed(&[92u8; 32]);
        let public =
            base64::engine::general_purpose::STANDARD.encode(origin.verifying_key().as_bytes());
        crate::remote::config::write_remote_pin(
            &node.state.config.app_root,
            node.state.identity.signing_key(),
            &crate::remote::config::RemoteConfig {
                name: "origin".to_owned(),
                url: None,
                reachability: crate::remote::config::Reachability::InboundOnly,
                principal_id: format!(
                    "fp:{}",
                    lillux::signature::compute_fingerprint(&origin.verifying_key())
                ),
                signing_key: format!("ed25519:{public}"),
                site_id: SITE_A.to_owned(),
                vault_fingerprint: "sha256:vault".to_owned(),
                ingest_ignore: None,
                project_bindings: Default::default(),
            },
            crate::remote::config::PinSource::DescriptorWithoutContact,
            None,
        )
        .unwrap();
        let delegation = node.delegation(&["ryeos.execute.service.remote/run"], unix_now() + 600);
        let principal = node
            .verify("nonce-delegated-inbound-only", Some(&delegation), true)
            .expect("an inbound-only pin of the origin does not stop inbound verification");
        assert_eq!(principal.fingerprint, node.user_fp);
    }

    // -----------------------------------------------------------------------
    // Membership
    // -----------------------------------------------------------------------

    const MEMBER_SCOPES: [&str; 2] = ["ryeos.execute.service.vault/list", "ryeos.fetch.item.read"];

    /// Write a grant for `key` whose issuer is `granted_by`, through the
    /// canonical writer. Returns the key's fingerprint.
    fn grant_issued_by(
        state: &ryeos_app::state::AppState,
        key: &Ed25519SigningKey,
        scopes: &[&str],
        granted_by: &str,
    ) -> String {
        // A grant the operator passes on stands only while the operator holds
        // what it gives, so the operator's own grant is written first.
        let operator = ryeos_node_runtime::operator_identity::test_support::load_operator(
            &state.config.app_root,
        )
        .unwrap();
        let issued =
            if granted_by.strip_prefix("fp:").unwrap_or(granted_by) == operator.fingerprint() {
                crate::test_support::operator_passes_on(state)
            } else {
                ryeos_node_runtime::identity::Issuance::for_tests(granted_by)
            };
        let vk = key.verifying_key();
        let fp = lillux::signature::compute_fingerprint(&vk);
        ryeos_node_runtime::identity::create_authorized_key_toml(
            &state.config.authorized_keys_dir,
            &fp,
            &base64::engine::general_purpose::STANDARD.encode(vk.as_bytes()),
            &ryeos_node_runtime::identity::GrantContent::for_tests(
                "member-test",
                &scopes
                    .iter()
                    .map(|scope| (*scope).to_owned())
                    .collect::<Vec<_>>(),
            ),
            "2026-01-01T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms {
                issued,
                ..ryeos_node_runtime::identity::GrantTerms::for_tests()
            },
            state.identity.signing_key(),
        )
        .unwrap();
        fp
    }

    use ryeos_app::membership_test_support::retain_claimed_token;

    fn token_format_version() -> u32 {
        ryeos_core_tools::actions::authorize::ADMISSION_TOKEN_FORMAT_VERSION
    }

    fn verify_as(
        state: &ryeos_app::state::AppState,
        key: &Ed25519SigningKey,
        fp: &str,
        nonce: &str,
    ) -> Result<Principal, RequestAuthError> {
        let uri: axum::http::Uri = "/execute".parse().unwrap();
        let headers = signed_headers(
            key,
            fp,
            "POST",
            &uri,
            b"{}",
            unix_now(),
            nonce,
            &state.identity.principal_id(),
        );
        verify_request(state, "POST", &uri, &headers, b"{}")
    }

    fn membership_code(error: &RequestAuthError) -> Option<&'static str> {
        match error {
            RequestAuthError::Membership(refusal) => Some(refusal.code()),
            _ => None,
        }
    }

    #[test]
    fn with_no_class_an_operator_issued_grant_and_a_remote_node_keep_their_scopes() {
        let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
        crate::test_support::set_membership_classes(&mut state, &[]);
        let operator = ryeos_node_runtime::operator_identity::test_support::load_operator(
            &state.config.app_root,
        )
        .unwrap();

        // A worker-style grant authorize-key writes: issued by the operator.
        let worker = Ed25519SigningKey::from_seed(&[101u8; 32]);
        let worker_fp = grant_issued_by(&state, &worker, &MEMBER_SCOPES, &operator.principal_id());
        let principal = verify_as(&state, &worker, &worker_fp, "nonce-member-worker")
            .expect("an operator-issued grant is never judged by membership");
        assert_eq!(principal.member_class, None);
        assert_eq!(principal.scopes, MEMBER_SCOPES);

        // The operator's own bootstrap grant form: the bare fingerprint.
        let bare = Ed25519SigningKey::from_seed(&[102u8; 32]);
        let bare_fp = grant_issued_by(&state, &bare, &MEMBER_SCOPES, operator.fingerprint());
        let principal = verify_as(&state, &bare, &bare_fp, "nonce-member-bare")
            .expect("a bootstrap-issued grant is never judged by membership");
        assert_eq!(principal.member_class, None);
        assert_eq!(principal.scopes, MEMBER_SCOPES);

        // A remote node's grant, written by the node's own authorize path.
        let node_key = Ed25519SigningKey::from_seed(&[103u8; 32]);
        let node_fp = register_remote_node_key(&state, &node_key, "site:peer");
        let principal = verify_as(&state, &node_key, &node_fp, "nonce-member-node")
            .expect("a remote node's grant is never judged by membership");
        assert_eq!(principal.member_class, None);
        assert_eq!(
            principal.scopes,
            [ryeos_node_runtime::identity::FORWARDED_OPERATOR_ATTESTATION_SCOPE]
        );
    }

    #[test]
    fn a_token_grant_whose_retained_record_has_no_class_is_refused() {
        let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
        crate::test_support::set_membership_classes(&mut state, &[]);
        let key = Ed25519SigningKey::from_seed(&[104u8; 32]);
        // A token minted before a class existed: its record has no class and
        // an older format.
        let granted_by = retain_claimed_token(&state, "token-classless", 2, None, "");
        let fp = grant_issued_by(&state, &key, &MEMBER_SCOPES, &granted_by);
        let error = verify_as(&state, &key, &fp, "nonce-member-classless")
            .expect_err("a token grant with no class is refused");
        assert_eq!(membership_code(&error), Some("membership_class_unknown"));

        // The same record in the current format but with no class line.
        let granted_by = retain_claimed_token(
            &state,
            "token-classless-current",
            token_format_version(),
            None,
            "",
        );
        let other = Ed25519SigningKey::from_seed(&[105u8; 32]);
        let fp = grant_issued_by(&state, &other, &MEMBER_SCOPES, &granted_by);
        let error = verify_as(&state, &other, &fp, "nonce-member-classless-current")
            .expect_err("a record that keeps no class is refused");
        assert_eq!(membership_code(&error), Some("membership_class_unknown"));
    }

    #[test]
    fn a_token_grant_with_a_class_is_admitted_with_scopes_cut_by_the_ceiling() {
        let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
        crate::test_support::set_membership_classes(
            &mut state,
            &[("guest", &["ryeos.fetch.item.*"])],
        );
        let key = Ed25519SigningKey::from_seed(&[106u8; 32]);
        let granted_by = retain_claimed_token(
            &state,
            "token-guest",
            token_format_version(),
            None,
            "membership_class = \"guest\"\n",
        );
        let fp = grant_issued_by(&state, &key, &MEMBER_SCOPES, &granted_by);
        let principal = verify_as(&state, &key, &fp, "nonce-member-guest")
            .expect("a token grant with a class the policy holds is admitted");
        assert_eq!(principal.member_class.as_deref(), Some("guest"));
        assert_eq!(principal.scopes, ["ryeos.fetch.item.read"]);
    }

    #[test]
    fn a_key_the_operators_record_adds_is_judged_by_membership() {
        let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
        crate::test_support::set_membership_classes(
            &mut state,
            &[("guest", &["ryeos.fetch.item.*"])],
        );
        let signer = Ed25519SigningKey::from_seed(&[116u8; 32]);
        let retired = Ed25519SigningKey::from_seed(&[117u8; 32]);
        let signer_fp = crate::test_support::add_operator_role_signer(
            &mut state,
            &signer,
            ryeos_engine::trust::SignerStatus::Active,
        );
        let retired_fp = crate::test_support::add_operator_role_signer(
            &mut state,
            &retired,
            ryeos_engine::trust::SignerStatus::Retired,
        );
        // Two keys the operator's principal record adds, in turn: one granted
        // with no class, then one granted into a class (one grant per key).
        let added = Ed25519SigningKey::from_seed(&[107u8; 32]);
        crate::test_support::add_key_to_operator_record(&mut state, &added);

        // A token whose record has no class, with the policy naming a class
        // only for other tokens.
        let classless = retain_claimed_token(&state, "token-added", 2, None, "");
        let guest = retain_claimed_token(
            &state,
            "token-added-guest",
            token_format_version(),
            None,
            "membership_class = \"guest\"\n",
        );

        // The added key keeps only its own grant: with no class it is
        // refused, and with a class its scopes are cut by the class ceiling.
        let fp = grant_issued_by(&state, &added, &MEMBER_SCOPES, &classless);
        let error = verify_as(&state, &added, &fp, "nonce-member-added")
            .expect_err("a key the record adds is judged by membership");
        assert_eq!(membership_code(&error), Some("membership_class_unknown"));
        let added_member = Ed25519SigningKey::from_seed(&[109u8; 32]);
        crate::test_support::add_key_to_operator_record(&mut state, &added_member);
        let fp = grant_issued_by(&state, &added_member, &MEMBER_SCOPES, &guest);
        let principal = verify_as(&state, &added_member, &fp, "nonce-member-added-guest")
            .expect("a key the record adds, with a class, is admitted at its class");
        assert_eq!(principal.member_class.as_deref(), Some("guest"));
        assert_eq!(principal.scopes, ["ryeos.fetch.item.read"]);

        // The configured operator key and an active operator signer are not
        // judged by membership.
        let fp = grant_issued_by(&state, &signer, &MEMBER_SCOPES, &classless);
        assert_eq!(fp, signer_fp.trim_start_matches("fp:"));
        let principal = verify_as(&state, &signer, &fp, "nonce-member-signer")
            .expect("an active operator signer is never judged by membership");
        assert_eq!(principal.member_class, None);
        assert_eq!(principal.scopes, MEMBER_SCOPES);

        // A retired operator signer no longer acts for an identity, so it is
        // refused, typed, before membership is judged.
        let fp = grant_issued_by(&state, &retired, &MEMBER_SCOPES, &classless);
        assert_eq!(fp, retired_fp.trim_start_matches("fp:"));
        match verify_as(&state, &retired, &fp, "nonce-member-retired") {
            Err(RequestAuthError::Owner(refusal)) => {
                assert_eq!(refusal.code(), "owner_key_not_active")
            }
            other => panic!("a retired operator signer must be refused typed, got {other:?}"),
        }

        // A key with its own owner, admitted the same way, is judged too.
        let stranger = Ed25519SigningKey::from_seed(&[108u8; 32]);
        let fp = grant_issued_by(&state, &stranger, &MEMBER_SCOPES, &classless);
        let error = verify_as(&state, &stranger, &fp, "nonce-member-stranger")
            .expect_err("a key outside the operator owner is judged by membership");
        assert_eq!(membership_code(&error), Some("membership_class_unknown"));
    }

    #[test]
    fn an_altered_removed_or_missing_record_is_refused() {
        let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
        crate::test_support::set_membership_classes(
            &mut state,
            &[("guest", &["ryeos.fetch.item.*"])],
        );
        let version = token_format_version();
        let altered_hash = "ab".repeat(32);
        let cases: [(&str, Option<&str>, &str, &str); 3] = [
            // The class was altered to one the policy does not hold.
            (
                "token-altered-class",
                None,
                "membership_class = \"admin\"\n",
                "altered class",
            ),
            // The class line was removed.
            ("token-removed-class", None, "", "removed class"),
            // The stored hash no longer matches the record's file name.
            (
                "token-altered-hash",
                Some(altered_hash.as_str()),
                "membership_class = \"guest\"\n",
                "altered hash",
            ),
        ];
        for (index, (token, stored_hash, extra, label)) in cases.into_iter().enumerate() {
            let key = Ed25519SigningKey::from_seed(&[110 + index as u8; 32]);
            let granted_by = retain_claimed_token(&state, token, version, stored_hash, extra);
            let fp = grant_issued_by(&state, &key, &MEMBER_SCOPES, &granted_by);
            let error = verify_as(&state, &key, &fp, &format!("nonce-member-record-{index}"))
                .expect_err(label);
            assert_eq!(
                membership_code(&error),
                Some("membership_class_unknown"),
                "{label}"
            );
        }

        // No claimed record at all.
        let key = Ed25519SigningKey::from_seed(&[120u8; 32]);
        let fp = grant_issued_by(&state, &key, &MEMBER_SCOPES, "admission:0123456789ab");
        let error = verify_as(&state, &key, &fp, "nonce-member-no-record")
            .expect_err("a grant whose token record is gone is refused");
        assert_eq!(membership_code(&error), Some("membership_class_unknown"));

        // The class existed when the token was claimed and was later removed
        // from the policy.
        let key = Ed25519SigningKey::from_seed(&[121u8; 32]);
        let granted_by = retain_claimed_token(
            &state,
            "token-class-withdrawn",
            version,
            None,
            "membership_class = \"guest\"\n",
        );
        let fp = grant_issued_by(&state, &key, &MEMBER_SCOPES, &granted_by);
        verify_as(&state, &key, &fp, "nonce-member-before-withdrawal").expect("the class is held");
        crate::test_support::set_membership_classes(&mut state, &[]);
        let error = verify_as(&state, &key, &fp, "nonce-member-after-withdrawal")
            .expect_err("a withdrawn class refuses its members");
        assert_eq!(membership_code(&error), Some("membership_class_unknown"));
    }

    #[test]
    fn a_record_the_node_did_not_sign_or_that_was_altered_is_refused() {
        let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
        crate::test_support::set_membership_classes(
            &mut state,
            &[
                ("guest", &["ryeos.fetch.item.*"]),
                ("admin", &["ryeos.fetch.item.*"]),
            ],
        );
        let version = token_format_version();
        let record_path = |token: &str| {
            state.config.app_root.join(format!(
                ".ryeos/node/admission/tokens/{}.claimed",
                lillux::cas::sha256_hex(token.as_bytes())
            ))
        };
        let body_of = |token: &str| {
            let raw = std::fs::read_to_string(record_path(token)).unwrap();
            lillux::signature::strip_signature_lines(&raw)
        };

        // The same record, signed by a key that is not the node's.
        let other = Ed25519SigningKey::from_seed(&[130u8; 32]);
        let granted_by = retain_claimed_token(
            &state,
            "token-wrong-signer",
            version,
            None,
            "membership_class = \"guest\"\n",
        );
        let body = body_of("token-wrong-signer");
        std::fs::write(
            record_path("token-wrong-signer"),
            lillux::signature::sign_content(&body, &other, "#", None),
        )
        .unwrap();
        let key = Ed25519SigningKey::from_seed(&[131u8; 32]);
        let fp = grant_issued_by(&state, &key, &MEMBER_SCOPES, &granted_by);
        let error = verify_as(&state, &key, &fp, "nonce-member-wrong-signer")
            .expect_err("a record signed by another key is refused");
        assert_eq!(membership_code(&error), Some("membership_class_unknown"));

        // No signature at all.
        let granted_by = retain_claimed_token(
            &state,
            "token-unsigned",
            version,
            None,
            "membership_class = \"guest\"\n",
        );
        std::fs::write(record_path("token-unsigned"), body_of("token-unsigned")).unwrap();
        let key = Ed25519SigningKey::from_seed(&[132u8; 32]);
        let fp = grant_issued_by(&state, &key, &MEMBER_SCOPES, &granted_by);
        let error = verify_as(&state, &key, &fp, "nonce-member-unsigned")
            .expect_err("an unsigned record is refused");
        assert_eq!(membership_code(&error), Some("membership_class_unknown"));

        // The class edited after signing, to another class the policy holds:
        // the signature no longer matches.
        let granted_by = retain_claimed_token(
            &state,
            "token-edited-class",
            version,
            None,
            "membership_class = \"guest\"\n",
        );
        let edited = std::fs::read_to_string(record_path("token-edited-class"))
            .unwrap()
            .replace(
                "membership_class = \"guest\"",
                "membership_class = \"admin\"",
            );
        std::fs::write(record_path("token-edited-class"), edited).unwrap();
        let key = Ed25519SigningKey::from_seed(&[133u8; 32]);
        let fp = grant_issued_by(&state, &key, &MEMBER_SCOPES, &granted_by);
        let error = verify_as(&state, &key, &fp, "nonce-member-edited")
            .expect_err("an edited record is refused");
        assert_eq!(membership_code(&error), Some("membership_class_unknown"));
    }

    #[test]
    fn a_remote_node_token_grant_is_never_a_member() {
        let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
        crate::test_support::set_membership_classes(&mut state, &[]);
        // The record keeps no class at all; the grant still keeps its scopes
        // and gets no member class.
        let granted_by = retain_claimed_token(&state, "token-peer", 2, None, "");
        let key = Ed25519SigningKey::from_seed(&[134u8; 32]);
        let vk = key.verifying_key();
        let fp = lillux::signature::compute_fingerprint(&vk);
        ryeos_node_runtime::identity::write_authorized_remote_node_key_toml(
            &state.config.authorized_keys_dir,
            &fp,
            &base64::engine::general_purpose::STANDARD.encode(vk.as_bytes()),
            &ryeos_node_runtime::identity::GrantContent::for_tests(
                "token-admitted-peer",
                &[ryeos_node_runtime::identity::FORWARDED_OPERATOR_ATTESTATION_SCOPE.to_string()],
            ),
            "2026-01-01T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms {
                issued: ryeos_node_runtime::identity::Issuance::for_tests(&granted_by),
                ..ryeos_node_runtime::identity::GrantTerms::for_tests()
            },
            "site:peer",
            state.identity.signing_key(),
        )
        .unwrap();
        let principal = verify_as(&state, &key, &fp, "nonce-member-token-peer")
            .expect("a token-admitted remote node is not judged by membership");
        assert_eq!(principal.member_class, None);
        assert_eq!(
            principal.scopes,
            [ryeos_node_runtime::identity::FORWARDED_OPERATOR_ATTESTATION_SCOPE]
        );
    }

    #[test]
    fn a_classless_remote_principal_token_grant_is_refused() {
        let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
        crate::test_support::set_membership_classes(&mut state, &[]);
        let key = Ed25519SigningKey::from_seed(&[135u8; 32]);
        let fp = register_remote_principal_key(&state, &key, "site:peer");
        let mut grant =
            load_authorized_key_unjudged(&fp, &state.config.authorized_keys_dir, &state.identity)
                .unwrap()
                .grant;
        assert_eq!(
            grant.principal_class,
            AuthorizedKeyPrincipalClass::RemotePrincipal
        );
        grant.issued = ryeos_node_runtime::identity::Issuance::for_tests(&retain_claimed_token(
            &state,
            "token-principal",
            2,
            None,
            "",
        ));
        let scopes = grant.gate_scopes();
        let error = judge_membership(&state, &grant, &fp, scopes)
            .expect_err("a classless remote_principal token grant is refused");
        assert_eq!(membership_code(&error), Some("membership_class_unknown"));
    }

    #[test]
    fn a_member_holds_a_launch_capability_only_on_an_enforcing_running_class() {
        let launch = [
            "ryeos.execute.directive.ryeos/core/hello".to_owned(),
            "ryeos.execute.graph.*".to_owned(),
            "ryeos.execute.tool.x".to_owned(),
            "ryeos.execute.*".to_owned(),
        ];
        for scope in &launch {
            let refusal = refuse_member_launch_capability(
                false,
                "guest",
                &["ryeos.fetch.item.read".to_owned(), scope.clone()],
            )
            .expect_err(scope);
            assert_eq!(refusal.code(), "membership_launch_capability_refused");
            assert!(refusal.to_string().contains(scope.as_str()), "{refusal}");
        }
        // On a running class that enforces what a member's tool needs, the
        // compiled class ceiling is the only bound.
        assert!(refuse_member_launch_capability(true, "guest", &launch).is_ok());
        assert!(
            refuse_member_launch_capability(
                false,
                "guest",
                &[
                    "ryeos.fetch.item.read".to_owned(),
                    "ryeos.execute.service.ui/*".to_owned()
                ],
            )
            .is_ok()
        );
    }

    use ryeos_app::membership_test_support::register_member_key as member_key;

    fn gate_code(
        result: Result<
            Option<ryeos_app::membership_judgement::MemberLaunch>,
            ryeos_app::membership_judgement::MembershipJudgementError,
        >,
    ) -> Option<&'static str> {
        match result {
            Err(ryeos_app::membership_judgement::MembershipJudgementError::Refused(refusal)) => {
                Some(refusal.code())
            }
            _ => None,
        }
    }

    #[test]
    fn the_launch_gate_admits_a_member_whose_sealed_caps_the_class_still_covers() {
        let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
        crate::test_support::set_membership_classes(
            &mut state,
            &[("guest", &["ryeos.fetch.item.*", "ryeos.read.thread.*"])],
        );
        let scopes = [
            "ryeos.fetch.item.*".to_owned(),
            "ryeos.read.thread.*".to_owned(),
        ];
        let fp = member_key(&state, 41, "guest", &scopes);
        let launch = ryeos_app::membership_judgement::admit_member_launch(
            &state,
            &fp,
            Some("guest"),
            &["ryeos.fetch.item.read".to_owned()],
        )
        .unwrap()
        .expect("a member launch");
        assert_eq!(launch.class, "guest");
    }

    #[test]
    fn the_launch_gate_refuses_a_sealed_cap_outside_a_narrowed_ceiling() {
        // The class keeps one capability and loses the one the launch was
        // sealed with: having some capability left is not enough.
        let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
        crate::test_support::set_membership_classes(
            &mut state,
            &[("guest", &["ryeos.fetch.item.*"])],
        );
        let scopes = [
            "ryeos.fetch.item.*".to_owned(),
            "ryeos.read.thread.*".to_owned(),
        ];
        let fp = member_key(&state, 42, "guest", &scopes);
        let refused = ryeos_app::membership_judgement::admit_member_launch(
            &state,
            &fp,
            Some("guest"),
            &[
                "ryeos.fetch.item.read".to_owned(),
                "ryeos.read.thread.get".to_owned(),
            ],
        );
        assert_eq!(
            gate_code(refused),
            Some("member_sealed_capability_not_covered")
        );
    }

    #[test]
    fn the_launch_gate_refuses_a_member_whose_grant_is_gone_or_revoked() {
        let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
        crate::test_support::set_membership_classes(
            &mut state,
            &[("guest", &["ryeos.fetch.item.*"])],
        );
        let scopes = ["ryeos.fetch.item.*".to_owned()];
        // Revoked: a node-signed tombstone names the grant's digest.
        let revoked = member_key(&state, 43, "guest", &scopes);
        let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
            &revoked,
            &state.config.authorized_keys_dir,
            &state.identity,
        )
        .unwrap()
        .unwrap();
        ryeos_node_runtime::grant_revocation::write_tombstone(
            &ryeos_node_runtime::grant_revocation::revocations_dir(
                &state.config.authorized_keys_dir,
            ),
            &revoked,
            &grant.source_file_hash,
            "fp:operator",
            "test",
            &state.identity,
        )
        .unwrap();
        for sealed in [Some("guest"), None] {
            assert_eq!(
                gate_code(ryeos_app::membership_judgement::admit_member_launch(
                    &state,
                    &revoked,
                    sealed,
                    &[]
                )),
                Some("member_grant_not_live"),
                "{sealed:?}"
            );
        }
        // Gone: a launch sealed for a member whose grant file was removed.
        let gone = member_key(&state, 44, "guest", &scopes);
        for entry in std::fs::read_dir(&state.config.authorized_keys_dir).unwrap() {
            let path = entry.unwrap().path();
            if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.contains(&gone))
            {
                std::fs::remove_file(path).unwrap();
            }
        }
        assert_eq!(
            gate_code(ryeos_app::membership_judgement::admit_member_launch(
                &state,
                &gone,
                Some("guest"),
                &[]
            )),
            Some("member_grant_not_live")
        );
    }

    #[test]
    fn the_launch_gate_refuses_a_sealed_launch_capability_no_class_can_hold() {
        // A class's ceiling cannot name a launch capability, so a launch
        // sealed with one for a member (a grant that once held it, or a
        // narrowed class) is refused as not covered by the member's scopes.
        let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
        crate::test_support::set_membership_classes(
            &mut state,
            &[("guest", &["ryeos.fetch.item.*"])],
        );
        let scopes = [
            "ryeos.fetch.item.*".to_owned(),
            "ryeos.execute.tool.*".to_owned(),
        ];
        let fp = member_key(&state, 45, "guest", &scopes);
        assert_eq!(
            gate_code(ryeos_app::membership_judgement::admit_member_launch(
                &state,
                &fp,
                Some("guest"),
                &["ryeos.execute.tool.x".to_owned()],
            )),
            Some("member_sealed_capability_not_covered")
        );
    }

    #[test]
    fn the_launch_gate_leaves_a_key_membership_does_not_judge() {
        let (_tmp, _store_owner, state) = crate::test_support::build_test_state();
        let key = Ed25519SigningKey::from_seed(&[46; 32]);
        let fp = register_remote_principal_key(&state, &key, "site:peer");
        assert_eq!(
            ryeos_app::membership_judgement::admit_member_launch(&state, &fp, None, &[]).unwrap(),
            None
        );
        // A sealed member class can demand the judgement but not stand in for
        // it: a key whose grant is no longer a member's is refused.
        assert_eq!(
            gate_code(ryeos_app::membership_judgement::admit_member_launch(
                &state,
                &fp,
                Some("guest"),
                &[]
            )),
            Some("member_grant_not_live")
        );
    }

    #[test]
    fn the_test_runtime_does_not_enforce_member_tools() {
        // The daemon test state runs without an enforcing backend, so the
        // request-time judgement refuses a member's launch capability there
        // whatever its host class is named.
        let (_tmp, _store_owner, state) = crate::test_support::build_test_state();
        assert!(!running_class_enforces_member_tools(
            state.isolation.inspection()
        ));
    }
}
