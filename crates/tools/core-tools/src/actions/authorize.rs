//! Authorize an HTTP client to call the daemon's authenticated endpoints.
//!
//! Writes a node-signed authorized-key TOML to
//! `<app_root>/.ryeos/node/auth/authorized_keys/<fp>.toml`.
//!
//! The daemon's auth loader reads these files at startup (and on hot-reload).
//! Each file must be signed by the node identity key.
//!
//! Delegates to the canonical `ryeos_node_runtime::identity::write_authorized_key_toml`
//! so there is exactly one TOML emitter.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::Engine;
use lillux::crypto::VerifyingKey;
use rand::RngCore;

use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;

use crate::actions::hosted_policy::load_hosted_policy;

const DEFAULT_ADMISSION_TOKEN_TTL_SECS: u64 = 600;
/// Format version of stored admission tokens. The admission claim handler
/// refuses every other version and names re-minting as the cure.
pub use ryeos_node_runtime::admission_token::ADMISSION_TOKEN_FORMAT_VERSION;

/// Shared input for node-owned grant reconciliation. The target app root and
/// signing authority come from the host entrypoint, never from this payload.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizeClientRequest {
    pub public_key: String,
    pub scopes: String,
    #[serde(default = "default_authorize_client_label")]
    pub label: String,
    #[serde(default)]
    pub merge_scopes: bool,
    #[serde(default)]
    pub origin_site_id: Option<String>,
    /// Bind this key as the authenticated identity of a remote RyeOS node.
    /// Mutually exclusive with `origin_site_id`, which selects a forwarded
    /// remote operator.
    #[serde(default)]
    pub remote_node_origin_site_id: Option<String>,
    #[serde(default)]
    pub allow_semantic_conversion: bool,
    /// Requested grant lifetime in seconds. Absent: the class maximum from the
    /// node's authorization policy. Above that maximum: refused.
    #[serde(default)]
    pub lifetime_secs: Option<u64>,
    /// Exact-argument constraints on the grant's offline-operation scopes, a
    /// JSON array of `{scope, argument, equals, max_uses, not_after?}`. Only
    /// the node's local operator may ask for them, and not together with
    /// `merge_scopes`.
    #[serde(default)]
    pub offline_bind: Option<String>,
}

fn default_authorize_client_label() -> String {
    "cli-authorized".into()
}

impl AuthorizeClientRequest {
    /// Parameters for a grant written on behalf of anyone but the node's local
    /// operator: no scope under the offline-operation prefix may be granted.
    pub fn into_params(self, app_root: PathBuf) -> Result<AuthorizeClientParams> {
        self.build_params(app_root, false)
    }

    /// Parameters for a grant the node's local operator asks for, either on
    /// the volume itself or through the daemon after it proved the caller is
    /// the configured local operator. Exact offline-operation scopes may be
    /// granted this way, and only this way; wildcards under the prefix never.
    pub fn into_params_as_local_operator(self, app_root: PathBuf) -> Result<AuthorizeClientParams> {
        self.build_params(app_root, true)
    }

    fn build_params(
        self,
        app_root: PathBuf,
        local_operator: bool,
    ) -> Result<AuthorizeClientParams> {
        if self.origin_site_id.is_some() && self.remote_node_origin_site_id.is_some() {
            bail!("origin_site_id and remote_node_origin_site_id are mutually exclusive");
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&self.public_key)
            .context("invalid base64 public key")?;
        let public_key = VerifyingKey::from_bytes(
            bytes
                .as_slice()
                .try_into()
                .context("public key must be 32 bytes (ed25519)")?,
        )
        .context("invalid ed25519 public key")?;
        // The key enters the authorized-key role: judge it from the key-role
        // table, keeping the typed refusal.
        lillux::crypto::admit_key(
            lillux::crypto::PublicKey::from_ed25519(public_key)?,
            lillux::crypto::role::AUTHORIZED_KEY,
        )?;
        let scopes: Vec<String> = self
            .scopes
            .split(',')
            .map(str::trim)
            .filter(|scope| !scope.is_empty())
            .map(str::to_owned)
            .collect();
        if scopes.is_empty() {
            bail!("scopes must not be empty");
        }
        for scope in &scopes {
            ryeos_runtime::authorizer::validate_scope_pattern(scope)
                .map_err(|error| anyhow::anyhow!("invalid scope: {error}"))?;
        }
        ryeos_node_runtime::identity::reject_offline_scope_wildcards(&scopes)?;
        if !local_operator {
            ryeos_node_runtime::identity::reject_offline_grant_scopes(&scopes)?;
        }
        let offline_constraints = match self.offline_bind.as_deref() {
            None => Vec::new(),
            Some(text) => {
                if !local_operator {
                    bail!("offline_bind may only be asked for by the node's local operator");
                }
                if self.merge_scopes {
                    bail!("offline_bind replaces a grant's constraints and cannot be merged");
                }
                let constraints: Vec<ryeos_node_runtime::identity::OfflineConstraint> =
                    serde_json::from_str(text).context(
                        "offline_bind must be a JSON array of {scope, argument, equals, max_uses, not_after?}",
                    )?;
                ryeos_node_runtime::identity::validate_offline_constraints(&constraints, &scopes)?;
                constraints
            }
        };
        let subject = match (self.origin_site_id, self.remote_node_origin_site_id) {
            (Some(origin_site_id), None) => {
                AuthorizeClientSubject::RemotePrincipal { origin_site_id }
            }
            (None, Some(origin_site_id)) => AuthorizeClientSubject::RemoteNode { origin_site_id },
            (None, None) => AuthorizeClientSubject::LocalClient,
            (Some(_), Some(_)) => unreachable!("mutual exclusion checked above"),
        };
        Ok(AuthorizeClientParams {
            app_root,
            public_key,
            scopes,
            label: self.label,
            allow_wildcard: false,
            merge: self.merge_scopes,
            subject,
            allow_semantic_conversion: self.allow_semantic_conversion,
            offline_constraints,
            issued_at: lillux::time::unix_secs_now(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizeClientSubject {
    LocalClient,
    RemoteNode { origin_site_id: String },
    RemotePrincipal { origin_site_id: String },
}

/// Parameters for the authorize-client action.
pub struct AuthorizeClientParams {
    /// App root directory (contains `.ryeos/node/identity/`).
    pub app_root: PathBuf,
    /// Client public key as raw 32-byte Ed25519 verifying key.
    pub public_key: VerifyingKey,
    /// Scopes to grant (e.g. `["remote.admin", "bundle.install"]`).
    /// Pass `["*"]` only with `allow_wildcard: true`.
    pub scopes: Vec<String>,
    /// Human-readable label for the key file.
    pub label: String,
    /// Allow wildcard `"*"` in scopes. Should only be `true` for
    /// operator bootstrap.
    pub allow_wildcard: bool,
    /// When `true`, union `scopes` with any scopes already present in the
    /// existing authorized-key file for this fingerprint instead of
    /// replacing them. Mirrors the `--merge-scopes` CLI flag. Without it,
    /// the write replaces the scope set (and any dropped scope is reported
    /// in `AuthorizeClientResult::dropped_scopes`).
    pub merge: bool,
    /// Exact semantic class and site binding for the grant.
    pub subject: AuthorizeClientSubject,
    /// Explicitly authorize changing an incumbent grant's principal class or
    /// origin constraint. Operationally this is valid only with the daemon
    /// stopped; ordinary scope updates leave it false.
    pub allow_semantic_conversion: bool,
    /// Exact-argument constraints the grant is issued with.
    pub offline_constraints: Vec<ryeos_node_runtime::identity::OfflineConstraint>,
    /// The instant the grant is issued, read once: it dates the grant's
    /// signed `created_at`, its expiry and the single-use ceiling, so issue
    /// and use measure from one value.
    pub issued_at: u64,
}

impl AuthorizeClientParams {
    /// The principal class this grant will carry.
    pub fn principal_class(&self) -> ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass {
        use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass as Class;
        match self.subject {
            AuthorizeClientSubject::LocalClient => Class::LocalClient,
            AuthorizeClientSubject::RemoteNode { .. } => Class::RemoteNode,
            AuthorizeClientSubject::RemotePrincipal { .. } => Class::RemotePrincipal,
        }
    }
}

/// The lifetime and provenance an authorize-client grant is issued with:
/// `lifetime_secs` (or the class maximum) judged against the node's
/// authorization `policy`, attributed to `authorized_by`. A lifetime above
/// the class maximum fails with a typed
/// [`ryeos_node_runtime::identity::GrantLifetimeError`].
pub fn authorize_client_terms(
    params: &AuthorizeClientParams,
    lifetime_secs: Option<u64>,
    policy: &ryeos_node_runtime::node_policy::sections::authorization::NodeAuthorizationPolicy,
    authorized_by: ryeos_node_runtime::identity::AuthorizedBy,
) -> Result<
    ryeos_node_runtime::identity::GrantTerms,
    ryeos_node_runtime::identity::GrantLifetimeError,
> {
    Ok(ryeos_node_runtime::identity::GrantTerms {
        expires_at: policy.expiry_for(params.principal_class(), lifetime_secs, params.issued_at)?,
        authorized_by,
        offline_constraints: params.offline_constraints.clone(),
    })
}

/// Result of a successful authorize-client run.
#[derive(Debug, serde::Serialize)]
pub struct AuthorizeClientResult {
    /// Fingerprint of the authorized key.
    pub fingerprint: String,
    /// Path of the written TOML file.
    pub path: PathBuf,
    /// Scopes that existed on the prior authorized-key file but are NOT in
    /// the scope set just written. Empty when the file was new or when
    /// `merge` preserved everything. The caller should warn loudly if this
    /// is non-empty — it means an existing grant was narrowed.
    pub dropped_scopes: Vec<String>,
    /// Whether existing scopes were merged into the written set.
    pub merged: bool,
    /// Origin site constraint for a remote grant.
    pub origin_site_id: Option<String>,
    /// Exact incumbent semantic class observed under the publication lock.
    pub previous_principal_class: Option<String>,
    /// Exact incumbent origin constraint observed under the publication lock.
    pub previous_origin_site_id: Option<String>,
    /// Semantic class written by this operation.
    pub principal_class: String,
}

/// Reconcile a requested scope set against the scopes already on disk.
///
/// Returns `(final_scopes, dropped_scopes)`. With `merge`, the result is
/// `existing ∪ requested` (order-preserving) and nothing is dropped. Without
/// `merge`, the result is exactly `requested` and `dropped` lists the existing
/// scopes that are not being re-granted.
#[cfg(test)]
fn reconcile_scopes(
    existing: &[String],
    requested: &[String],
    merge: bool,
) -> (Vec<String>, Vec<String>) {
    if merge {
        let mut final_scopes = existing.to_vec();
        for s in requested {
            if !final_scopes.contains(s) {
                final_scopes.push(s.clone());
            }
        }
        (final_scopes, Vec::new())
    } else {
        let dropped = existing
            .iter()
            .filter(|s| !requested.contains(s))
            .cloned()
            .collect();
        (requested.to_vec(), dropped)
    }
}

pub struct MintAdmissionTokenParams {
    /// App root directory for the target node.
    pub app_root: PathBuf,
    /// Capabilities this one-time token is allowed to grant.
    pub scopes: Vec<String>,
    /// Optional default label for the eventual authorized-key entry.
    pub label: Option<String>,
    /// Token lifetime in seconds.
    pub ttl_secs: u64,
    /// Class of the grant redeeming this token writes.
    pub class: AuthorizedKeyPrincipalClass,
    /// Membership class the redeemed key belongs to. It names a class of the
    /// node's membership policy and is recorded on the token.
    pub membership_class: String,
    /// Site the redeemed grant is bound to. Required for `remote_principal`,
    /// whose claim a node of this site must co-sign; refused for other classes.
    pub origin_site_id: Option<String>,
    /// Lifetime of the grant redeeming this token writes, bounded at claim
    /// time by the node's authorization policy. Absent: the class maximum.
    pub grant_lifetime_secs: Option<u64>,
}

/// Signed-service input for minting one target-local admission token.
///
/// The service composition root supplies the selected node root and its
/// already-compiled hosted policy. A caller never supplies either authority.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MintAdmissionTokenRequest {
    pub scopes: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default = "default_admission_token_ttl_secs")]
    pub ttl_secs: u64,
    /// Class of the grant the token admits: `local_client`, `remote_node` or
    /// `remote_principal`.
    pub class: AuthorizedKeyPrincipalClass,
    /// Membership class the redeemed key belongs to: a class of the node's
    /// membership policy, chosen by the operator. Required.
    pub membership_class: String,
    /// Origin site of a `remote_principal` token (`site:<name>`).
    #[serde(default)]
    pub origin_site_id: Option<String>,
    /// Requested lifetime of the admitted grant, in seconds.
    #[serde(default)]
    pub grant_lifetime_secs: Option<u64>,
}

fn default_admission_token_ttl_secs() -> u64 {
    DEFAULT_ADMISSION_TOKEN_TTL_SECS
}

impl MintAdmissionTokenRequest {
    pub fn into_params(self, app_root: PathBuf) -> Result<MintAdmissionTokenParams> {
        let scopes = self
            .scopes
            .split(',')
            .map(str::trim)
            .filter(|scope| !scope.is_empty())
            .map(str::to_owned)
            .collect::<Vec<String>>();
        // An admission token is redeemed by the party being admitted, never by
        // the local operator, so it cannot carry an offline-operation scope or
        // the scope that stops the node.
        ryeos_node_runtime::identity::reject_offline_grant_scopes(&scopes)?;
        Ok(MintAdmissionTokenParams {
            app_root,
            scopes,
            label: self.label,
            ttl_secs: self.ttl_secs,
            class: self.class,
            membership_class: self.membership_class,
            origin_site_id: self.origin_site_id,
            grant_lifetime_secs: self.grant_lifetime_secs,
        })
    }
}

#[derive(serde::Serialize, Debug)]
pub struct MintAdmissionTokenResult {
    /// One-time bearer token. Show once to the local node being admitted.
    pub token: String,
    /// SHA-256 hash of `token`, used as the token file name.
    pub token_hash: String,
    /// Path of the target-node-local token file.
    pub path: PathBuf,
    /// Unix timestamp when the token was minted.
    pub issued_at_unix: u64,
    /// Original requested token lifetime in seconds.
    pub ttl_secs: u64,
    /// Unix expiry timestamp.
    pub expires_at_unix: u64,
    /// Scopes this token may grant.
    pub scopes: Vec<String>,
    /// Optional default label stored in the token file.
    pub label: Option<String>,
    /// Class of the grant the token admits.
    pub class: AuthorizedKeyPrincipalClass,
    /// Membership class the token places the admitted key in.
    pub membership_class: String,
    /// Origin site a `remote_principal` token is bound to.
    pub origin_site_id: Option<String>,
    /// Lifetime requested for the admitted grant, in seconds.
    pub grant_lifetime_secs: Option<u64>,
}

/// Stored admission token format. Version 3 carries the class of the grant it
/// admits and the membership class of the key it admits, under a node
/// signature line; the claim side refuses any other version as stale and any
/// record the node did not sign.
#[derive(serde::Serialize)]
struct AdmissionTokenFile<'a> {
    version: u32,
    token_hash: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'a str>,
    scopes: &'a [String],
    issued_at_unix: u64,
    ttl_secs: u64,
    expires_at_unix: u64,
    class: AuthorizedKeyPrincipalClass,
    membership_class: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin_site_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    grant_lifetime_secs: Option<u64>,
}

/// Authorize a client by writing a node-signed authorized-key TOML.
///
/// Reconciles an existing fingerprint only within the explicitly selected
/// same-class or stopped-node semantic-transition contract.
///
/// Delegates to the canonical writer in `ryeos_node_runtime::identity` so the
/// TOML format is identical to what the daemon's own handler produces.
pub fn run_authorize_client(
    params: AuthorizeClientParams,
    terms: &ryeos_node_runtime::identity::GrantTerms,
) -> Result<AuthorizeClientResult> {
    // Explicit pre-node bootstrap entry only. A confined Tool must never
    // reopen node private state; normal CLI use goes through the node-owned
    // identity/authorize-client service and its retained identity instead.
    let _stopped_node_lock = acquire_semantic_conversion_lock(&params)?;
    let root = ryeos_engine::roots::RuntimeRoot::new(params.app_root.clone());
    let node_identity =
        ryeos_node_runtime::identity::NodeIdentity::load(&root.node_signing_key_path())?;
    run_authorize_client_with_authority(
        params,
        terms,
        &node_identity,
        &root.authorized_keys_dir(),
        _stopped_node_lock.as_ref(),
    )
}

/// Reuse the canonical grant writer with the selected node's retained
/// authority. This is a local operator operation, not a worker permission.
pub fn run_authorize_client_with_authority(
    params: AuthorizeClientParams,
    terms: &ryeos_node_runtime::identity::GrantTerms,
    node_identity: &ryeos_node_runtime::identity::NodeIdentity,
    auth_dir: &std::path::Path,
    stopped_node_authority: Option<&ryeos_node_runtime::state_lock::StateLock>,
) -> Result<AuthorizeClientResult> {
    if params.allow_semantic_conversion {
        stopped_node_authority
            .context("semantic authorized-key conversion requires stopped-node authority")?
            .ensure_protects_app_root(&params.app_root)?;
    }
    reconcile_client_grant(params, terms, node_identity, auth_dir)
}

fn acquire_semantic_conversion_lock(
    params: &AuthorizeClientParams,
) -> Result<Option<ryeos_node_runtime::state_lock::StateLock>> {
    // Principal-class and origin changes alter the meaning of an existing
    // fingerprint. Prove stopped-node ownership and retain it through the
    // read/verify/sign/publish transaction instead of treating the CLI flag
    // as sufficient authority on its own. Ordinary same-class provisioning
    // remains usable for bootstrap and release tooling while the daemon runs.
    params
        .allow_semantic_conversion
        .then(|| {
            let lock_path = ryeos_node_runtime::state_lock::default_lock_path(&params.app_root);
            ryeos_node_runtime::state_lock::StateLock::acquire(&lock_path).with_context(
                || "semantic authorized-key conversion requires stopped-node authority",
            )
        })
        .transpose()
}

fn reconcile_client_grant(
    params: AuthorizeClientParams,
    terms: &ryeos_node_runtime::identity::GrantTerms,
    node_identity: &ryeos_node_runtime::identity::NodeIdentity,
    auth_dir: &std::path::Path,
) -> Result<AuthorizeClientResult> {
    if params.subject != AuthorizeClientSubject::LocalClient && params.allow_wildcard {
        bail!("remote grants require exact, non-wildcard scopes");
    }
    let fp = lillux::crypto::fingerprint(&params.public_key);
    // A node that trusts an Active known-public key admits no key but its own
    // and its configured operator's, unless it is a rehearsal node.
    ryeos_node_runtime::known_public_admission::judge_stopped_node(
        &params.app_root,
        ryeos_node_runtime::known_public_admission::AdmissionSubject::Key(&fp),
    )?;
    let key_b64 = base64::engine::general_purpose::STANDARD.encode(params.public_key.as_bytes());

    let now = lillux::time::iso8601_from_unix_secs(params.issued_at);

    let wildcard = if params.allow_wildcard {
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap
    } else {
        ryeos_node_runtime::identity::WildcardPolicy::Reject
    };

    // Verified load, scope reconciliation, signing, and conditional
    // publication share one descriptor-pinned directory lock. A concurrent
    // merge can therefore never silently lose scopes.
    let identity_subject = match &params.subject {
        AuthorizeClientSubject::LocalClient => {
            ryeos_node_runtime::identity::AuthorizedKeySubject::LocalClient
        }
        AuthorizeClientSubject::RemoteNode { origin_site_id } => {
            ryeos_node_runtime::identity::AuthorizedKeySubject::RemoteNode { origin_site_id }
        }
        AuthorizeClientSubject::RemotePrincipal { origin_site_id } => {
            ryeos_node_runtime::identity::AuthorizedKeySubject::RemotePrincipal { origin_site_id }
        }
    };
    let (path, dropped_scopes, transition) =
        ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes_for_subject(
            auth_dir,
            &fp,
            &key_b64,
            &params.scopes,
            &params.label,
            &terms.authorized_by.principal,
            &now,
            terms,
            node_identity,
            wildcard,
            params.merge,
            identity_subject,
            params.allow_semantic_conversion,
        )
        .context("failed to write authorized-key TOML")?;

    Ok(AuthorizeClientResult {
        fingerprint: fp,
        path,
        dropped_scopes,
        merged: params.merge,
        origin_site_id: transition.origin_site_id.clone(),
        previous_principal_class: transition
            .previous_principal_class
            .map(|class| class.as_str().to_string()),
        previous_origin_site_id: transition.previous_origin_site_id,
        principal_class: transition.principal_class.as_str().to_string(),
    })
}

pub fn run_mint_admission_token(
    params: MintAdmissionTokenParams,
) -> Result<MintAdmissionTokenResult> {
    if params.ttl_secs == 0 {
        bail!("ttl_secs must be greater than zero");
    }
    let policy = load_hosted_policy(&params.app_root)?;
    let membership = crate::actions::hosted_policy::load_membership_policy(&params.app_root)?;
    let node_identity = ryeos_node_runtime::identity::NodeIdentity::load(
        &ryeos_engine::roots::RuntimeRoot::new(params.app_root.clone()).node_signing_key_path(),
    )?;
    mint_admission_token_with_policy(
        params,
        &policy.policy,
        &policy.source_file,
        &membership,
        &node_identity,
    )
}

/// Mint through the daemon-owned service using its already-loaded, exact
/// policy generation. This deliberately avoids reopening node-private policy
/// state from a confined subprocess Tool.
pub fn mint_admission_token_with_policy(
    params: MintAdmissionTokenParams,
    policy: &ryeos_node_runtime::node_policy::sections::hosted::HostedNodePolicy,
    policy_source: &std::path::Path,
    membership: &ryeos_node_runtime::node_policy::sections::membership::MembershipPolicy,
    node_identity: &ryeos_node_runtime::identity::NodeIdentity,
) -> Result<MintAdmissionTokenResult> {
    if params.ttl_secs == 0 {
        bail!("ttl_secs must be greater than zero");
    }
    if !policy.admission_enabled {
        bail!(
            "hosted-node admission is disabled by policy from {}",
            policy_source.display()
        );
    }
    let maximum_token_ttl_secs = policy
        .admission_token_ttl_secs
        .context("enabled hosted-node admission policy is missing its bounded token TTL")?;
    if params.ttl_secs > maximum_token_ttl_secs {
        bail!(
            "ttl_secs {} exceeds hosted-node policy maximum {} from {}",
            params.ttl_secs,
            maximum_token_ttl_secs,
            policy_source.display()
        );
    }

    if !membership.classes.contains_key(&params.membership_class) {
        bail!(
            "membership_class_unknown: membership class `{}` is not a class of this node's membership policy; it names {}",
            params.membership_class,
            if membership.classes.is_empty() {
                "no class".to_owned()
            } else {
                membership
                    .classes
                    .keys()
                    .map(|id| format!("`{id}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        );
    }

    let mut scopes = params
        .scopes
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    scopes.sort();
    scopes.dedup();
    if scopes.is_empty() {
        bail!("scopes must not be empty");
    }
    if scopes.iter().any(|scope| scope.contains('*')) {
        bail!("wildcard scopes are not allowed in admission tokens");
    }
    for scope in &scopes {
        ryeos_runtime::authorizer::validate_scope_pattern(scope)
            .map_err(|e| anyhow::anyhow!("invalid scope: {e}"))?;
    }

    match (params.class, params.origin_site_id.as_deref()) {
        (AuthorizedKeyPrincipalClass::RemotePrincipal, None) => bail!(
            "a remote_principal admission token requires --origin-site-id <site:name>, the site \
             whose node must co-sign the principal's claim"
        ),
        (AuthorizedKeyPrincipalClass::RemotePrincipal, Some(site)) => {
            ryeos_node_runtime::identity::validate_canonical_site_id(site)
                .context("origin_site_id must use the canonical `site:<name>` form")?;
        }
        (class, Some(_)) => bail!(
            "an origin site binds only a remote_principal token; drop --origin-site-id for class {}",
            class.as_str()
        ),
        (_, None) => {}
    }
    if params.grant_lifetime_secs == Some(0) {
        bail!("grant_lifetime_secs must be greater than zero");
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let expires_at_unix = now
        .checked_add(params.ttl_secs)
        .ok_or_else(|| anyhow::anyhow!("ttl_secs overflows unix timestamp"))?;

    let mut token_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut token_bytes);
    let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(token_bytes);
    let token_hash = lillux::cas::sha256_hex(token.as_bytes());
    let label = params.label.clone();
    let token_dir = params
        .app_root
        .join(".ryeos")
        .join("node")
        .join("admission")
        .join("tokens");
    std::fs::create_dir_all(&token_dir).with_context(|| {
        format!(
            "failed to create admission token dir {}",
            token_dir.display()
        )
    })?;
    let path = token_dir.join(format!("{token_hash}.toml"));

    let body = toml::to_string(&AdmissionTokenFile {
        version: ADMISSION_TOKEN_FORMAT_VERSION,
        token_hash: &token_hash,
        label: label.as_deref(),
        scopes: &scopes,
        issued_at_unix: now,
        ttl_secs: params.ttl_secs,
        expires_at_unix,
        class: params.class,
        membership_class: &params.membership_class,
        origin_site_id: params.origin_site_id.as_deref(),
        grant_lifetime_secs: params.grant_lifetime_secs,
    })?;
    // The node signs the record, membership class included, so that claim
    // and request authentication can trust the class it keeps.
    let doc = ryeos_node_runtime::identity::sign_node_toml(&body, node_identity);
    let token_dir = lillux::PinnedDirectory::open(&token_dir)?
        .ok_or_else(|| anyhow::anyhow!("admission token directory is unavailable"))?;
    token_dir
        .atomic_write_if_same(
            path.file_name().expect("token path has a file name"),
            None,
            doc.as_bytes(),
            0o600,
            crate::TOOLS_TEMP_PURPOSE,
        )
        .with_context(|| format!("failed to install admission token file {}", path.display()))?;
    token_dir.ensure_path_binding()?;

    Ok(MintAdmissionTokenResult {
        token,
        token_hash,
        path,
        issued_at_unix: now,
        ttl_secs: params.ttl_secs,
        expires_at_unix,
        scopes,
        label,
        class: params.class,
        membership_class: params.membership_class,
        origin_site_id: params.origin_site_id,
        grant_lifetime_secs: params.grant_lifetime_secs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lillux::crypto::EncodePrivateKey;
    use rand::rngs::OsRng;
    struct HostedPolicyFixture {
        key: lillux::crypto::SigningKey,
    }

    impl HostedPolicyFixture {
        fn new(root: &std::path::Path) -> Self {
            let key = lillux::crypto::SigningKey::generate(&mut OsRng);
            write_node_bootstrap(root, &key);
            Self { key }
        }
    }

    fn write_hosted_policy(
        app_root: &std::path::Path,
        admission_enabled: bool,
        token_ttl_secs: u64,
        key: &lillux::crypto::SigningKey,
    ) {
        let path = app_root.join(".ryeos/node/policies/hosted.yaml");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let ttl = if admission_enabled {
            format!("admission_token_ttl_secs: {token_ttl_secs}\n")
        } else {
            Default::default()
        };
        let body = format!(
            r#"
schema: 1
admission_enabled: {admission_enabled}
{ttl}allow_loopback_http: true
"#
        );
        std::fs::write(path, lillux::signature::sign_content(&body, key, "#", None)).unwrap();
    }

    fn write_node_bootstrap(app_root: &std::path::Path, fallback_key: &lillux::crypto::SigningKey) {
        let identity_dir = app_root.join(".ryeos/node/identity");
        std::fs::create_dir_all(&identity_dir).unwrap();
        let identity_path = identity_dir.join("private_key.pem");
        let node_identity = if identity_path.exists() {
            ryeos_node_runtime::identity::NodeIdentity::load(&identity_path).unwrap()
        } else {
            std::fs::write(
                &identity_path,
                fallback_key
                    .to_pkcs8_pem(Default::default())
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
            ryeos_node_runtime::identity::NodeIdentity::load(&identity_path).unwrap()
        };
        node_identity
            .write_public_identity(&ryeos_engine::trust::node_public_identity_path(app_root))
            .unwrap();

        crate::actions::hosted_policy::write_required_non_hosted_test_policies(
            app_root,
            node_identity.signing_key(),
        );
    }

    #[test]
    fn reconcile_scopes_replace_reports_dropped() {
        let existing = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let requested = vec!["a".to_string(), "d".to_string()];
        let (final_scopes, dropped) = reconcile_scopes(&existing, &requested, false);
        assert_eq!(final_scopes, vec!["a".to_string(), "d".to_string()]);
        // b and c existed but were not re-granted.
        assert_eq!(dropped, vec!["b".to_string(), "c".to_string()]);
    }

    #[test]
    fn reconcile_scopes_merge_unions_and_drops_nothing() {
        let existing = vec!["a".to_string(), "b".to_string()];
        let requested = vec!["b".to_string(), "c".to_string()];
        let (final_scopes, dropped) = reconcile_scopes(&existing, &requested, true);
        // existing order preserved, new appended, no duplicates.
        assert_eq!(
            final_scopes,
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );
        assert!(dropped.is_empty());
    }

    #[test]
    fn reconcile_scopes_new_file_no_drops() {
        let (final_scopes, dropped) = reconcile_scopes(&[], &["x".to_string()], false);
        assert_eq!(final_scopes, vec!["x".to_string()]);
        assert!(dropped.is_empty());
    }

    #[test]
    fn admission_token_request_has_no_node_root_input() {
        let request: MintAdmissionTokenRequest = serde_json::from_value(serde_json::json!({
            "scopes": "ryeos.attest.request.forwarded-operator",
            "class": "remote_node",
            "membership_class": "guest"
        }))
        .expect("signed service input must decode");
        let params = request.into_params(PathBuf::from("/node")).unwrap();
        assert_eq!(params.app_root, PathBuf::from("/node"));
        assert_eq!(params.ttl_secs, DEFAULT_ADMISSION_TOKEN_TTL_SECS);
        assert_eq!(
            params.scopes,
            vec!["ryeos.attest.request.forwarded-operator"]
        );

        let err = serde_json::from_value::<MintAdmissionTokenRequest>(serde_json::json!({
            "scopes": "ryeos.attest.request.forwarded-operator",
            "system_space_dir": "/attacker-selected-node"
        }))
        .expect_err("service input must not select a node root");
        assert!(err.to_string().contains("system_space_dir"));
    }

    fn bind_request(offline_bind: Option<&str>, merge_scopes: bool) -> AuthorizeClientRequest {
        let key = lillux::crypto::SigningKey::generate(&mut OsRng).verifying_key();
        AuthorizeClientRequest {
            public_key: base64::engine::general_purpose::STANDARD.encode(key.to_bytes()),
            scopes: "ryeos.offline.node.key.link".to_owned(),
            label: "x".to_owned(),
            merge_scopes,
            origin_site_id: Some("site:source".to_owned()),
            remote_node_origin_site_id: None,
            allow_semantic_conversion: false,
            lifetime_secs: None,
            offline_bind: offline_bind.map(str::to_owned),
        }
    }

    const LINK_BIND: &str = r#"[{"scope":"ryeos.offline.node.key.link","argument":"/link/body/key","equals":"fp:abc","max_uses":1,"not_after":4102444800}]"#;

    #[test]
    fn offline_bind_reaches_the_grant_terms_for_the_local_operator_only() {
        let params = bind_request(Some(LINK_BIND), false)
            .into_params_as_local_operator(PathBuf::from("/x"))
            .unwrap();
        assert_eq!(params.offline_constraints.len(), 1);
        assert_eq!(params.offline_constraints[0].equals, "fp:abc");
        assert!(
            bind_request(Some(LINK_BIND), false)
                .into_params(PathBuf::from("/x"))
                .is_err()
        );
    }

    #[test]
    fn offline_bind_refuses_merge_and_malformed_or_foreign_constraints() {
        let local = |request: AuthorizeClientRequest| {
            request.into_params_as_local_operator(PathBuf::from("/x"))
        };
        assert!(local(bind_request(Some(LINK_BIND), true)).is_err());
        assert!(local(bind_request(Some("not json"), false)).is_err());
        let other_scope = LINK_BIND.replace("node.key.link", "node.other");
        assert!(local(bind_request(Some(&other_scope), false)).is_err());
        let no_uses = LINK_BIND.replace("\"max_uses\":1", "\"max_uses\":0");
        assert!(local(bind_request(Some(&no_uses), false)).is_err());
    }

    #[test]
    fn authorize_client_can_emit_exact_scope_remote_principal_grant() {
        let tmp = tempfile::tempdir().unwrap();
        let _fixture = HostedPolicyFixture::new(tmp.path());
        let client = lillux::crypto::SigningKey::generate(&mut OsRng).verifying_key();
        let result = run_authorize_client(
            AuthorizeClientParams {
                app_root: tmp.path().to_path_buf(),
                public_key: client,
                scopes: vec!["ryeos.execute.service.remote/run".to_owned()],
                label: "forwarded operator".to_owned(),
                allow_wildcard: false,
                merge: false,
                subject: AuthorizeClientSubject::RemotePrincipal {
                    origin_site_id: "site:source".to_owned(),
                },
                allow_semantic_conversion: false,
                offline_constraints: Vec::new(),
                issued_at: lillux::time::unix_secs_now(),
            },
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        )
        .unwrap();

        assert_eq!(result.origin_site_id.as_deref(), Some("site:source"));
        let signed = std::fs::read_to_string(result.path).unwrap();
        assert!(signed.contains("principal_class = \"remote_principal\""));
        assert!(signed.contains("origin_site_id = \"site:source\""));
    }

    #[test]
    fn authorize_client_reports_and_requires_explicit_semantic_conversion() {
        let tmp = tempfile::tempdir().unwrap();
        let _fixture = HostedPolicyFixture::new(tmp.path());
        let client = lillux::crypto::SigningKey::generate(&mut OsRng).verifying_key();
        let local = run_authorize_client(
            AuthorizeClientParams {
                app_root: tmp.path().to_path_buf(),
                public_key: client,
                scopes: vec!["ryeos.execute.service.remote/run".to_owned()],
                label: "operator".to_owned(),
                allow_wildcard: false,
                merge: false,
                subject: AuthorizeClientSubject::LocalClient,
                allow_semantic_conversion: false,
                offline_constraints: Vec::new(),
                issued_at: lillux::time::unix_secs_now(),
            },
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        )
        .unwrap();
        assert_eq!(local.principal_class, "local_client");
        assert_eq!(local.previous_principal_class, None);

        let denied = run_authorize_client(
            AuthorizeClientParams {
                app_root: tmp.path().to_path_buf(),
                public_key: client,
                scopes: vec!["ryeos.execute.service.remote/run".to_owned()],
                label: "operator".to_owned(),
                allow_wildcard: false,
                merge: false,
                subject: AuthorizeClientSubject::RemotePrincipal {
                    origin_site_id: "site:source".to_owned(),
                },
                allow_semantic_conversion: false,
                offline_constraints: Vec::new(),
                issued_at: lillux::time::unix_secs_now(),
            },
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        )
        .expect_err("class conversion must require explicit authorization");
        assert!(
            format!("{denied:#}").contains("semantic-conversion"),
            "got: {denied:#}"
        );

        let converted = run_authorize_client(
            AuthorizeClientParams {
                app_root: tmp.path().to_path_buf(),
                public_key: client,
                scopes: vec!["ryeos.execute.service.remote/run".to_owned()],
                label: "operator".to_owned(),
                allow_wildcard: false,
                merge: false,
                subject: AuthorizeClientSubject::RemotePrincipal {
                    origin_site_id: "site:source".to_owned(),
                },
                allow_semantic_conversion: true,
                offline_constraints: Vec::new(),
                issued_at: lillux::time::unix_secs_now(),
            },
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        )
        .unwrap();
        assert_eq!(
            converted.previous_principal_class.as_deref(),
            Some("local_client")
        );
        assert_eq!(converted.previous_origin_site_id, None);
        assert_eq!(converted.principal_class, "remote_principal");
        assert_eq!(converted.origin_site_id.as_deref(), Some("site:source"));

        let lock_path = ryeos_node_runtime::state_lock::default_lock_path(tmp.path());
        let _live_daemon_lock =
            ryeos_node_runtime::state_lock::StateLock::acquire(&lock_path).unwrap();
        let while_live = run_authorize_client(
            AuthorizeClientParams {
                app_root: tmp.path().to_path_buf(),
                public_key: client,
                scopes: vec!["ryeos.execute.service.remote/run".to_owned()],
                label: "operator".to_owned(),
                allow_wildcard: false,
                merge: false,
                subject: AuthorizeClientSubject::LocalClient,
                allow_semantic_conversion: true,
                offline_constraints: Vec::new(),
                issued_at: lillux::time::unix_secs_now(),
            },
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        )
        .expect_err("semantic conversion must prove stopped-node ownership");
        assert!(
            format!("{while_live:#}").contains("stopped-node authority"),
            "got: {while_live:#}"
        );
    }

    #[test]
    fn authorize_client_maintains_remote_node_subject_without_conversion() {
        let tmp = tempfile::tempdir().unwrap();
        let _fixture = HostedPolicyFixture::new(tmp.path());
        let client = lillux::crypto::SigningKey::generate(&mut OsRng).verifying_key();
        let subject = AuthorizeClientSubject::RemoteNode {
            origin_site_id: "site:source".to_owned(),
        };
        let first = run_authorize_client(
            AuthorizeClientParams {
                app_root: tmp.path().to_path_buf(),
                public_key: client,
                scopes: vec!["ryeos.attest.request.forwarded-operator".to_owned()],
                label: "remote node".to_owned(),
                allow_wildcard: false,
                merge: false,
                subject: subject.clone(),
                allow_semantic_conversion: false,
                offline_constraints: Vec::new(),
                issued_at: lillux::time::unix_secs_now(),
            },
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        )
        .unwrap();
        assert_eq!(first.principal_class, "remote_node");

        let maintained = run_authorize_client(
            AuthorizeClientParams {
                app_root: tmp.path().to_path_buf(),
                public_key: client,
                scopes: vec!["ryeos.execute.service.objects/has".to_owned()],
                label: "remote node".to_owned(),
                allow_wildcard: false,
                merge: true,
                subject,
                allow_semantic_conversion: false,
                offline_constraints: Vec::new(),
                issued_at: lillux::time::unix_secs_now(),
            },
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        )
        .unwrap();
        assert_eq!(
            maintained.previous_principal_class.as_deref(),
            Some("remote_node")
        );
        assert_eq!(maintained.principal_class, "remote_node");
        assert_eq!(maintained.origin_site_id.as_deref(), Some("site:source"));
        let signed = std::fs::read_to_string(maintained.path).unwrap();
        assert!(signed.contains("principal_class = \"remote_node\""));
        assert!(signed.contains("ryeos.attest.request.forwarded-operator"));
        assert!(signed.contains("ryeos.execute.service.objects/has"));

        let wrong_origin = run_authorize_client(
            AuthorizeClientParams {
                app_root: tmp.path().to_path_buf(),
                public_key: client,
                scopes: vec!["ryeos.execute.service.objects/get".to_owned()],
                label: "remote node".to_owned(),
                allow_wildcard: false,
                merge: true,
                subject: AuthorizeClientSubject::RemoteNode {
                    origin_site_id: "site:different".to_owned(),
                },
                allow_semantic_conversion: false,
                offline_constraints: Vec::new(),
                issued_at: lillux::time::unix_secs_now(),
            },
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        )
        .expect_err("scope merge must not conceal a remote-node origin change");
        assert!(format!("{wrong_origin:#}").contains("cannot merge scopes"));
    }

    #[test]
    fn mint_admission_token_rejects_ttl_above_hosted_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let fixture = HostedPolicyFixture::new(tmp.path());
        write_hosted_policy(tmp.path(), true, 60, &fixture.key);

        let err = match run_mint_admission_token(MintAdmissionTokenParams {
            app_root: tmp.path().to_path_buf(),
            scopes: vec!["ryeos.execute.service.threads".into()],
            label: None,
            ttl_secs: 600,
            class: AuthorizedKeyPrincipalClass::RemoteNode,
            membership_class: "guest".to_owned(),
            origin_site_id: None,
            grant_lifetime_secs: None,
        }) {
            Ok(_) => panic!("minting should reject TTL above hosted policy"),
            Err(err) => err,
        };

        assert!(
            err.to_string().contains("hosted-node policy maximum"),
            "got: {err:#}"
        );
    }

    #[test]
    fn mint_admission_token_refuses_when_hosted_admission_is_disabled() {
        let tmp = tempfile::tempdir().unwrap();
        let fixture = HostedPolicyFixture::new(tmp.path());
        write_hosted_policy(tmp.path(), false, 60, &fixture.key);

        let err = run_mint_admission_token(MintAdmissionTokenParams {
            app_root: tmp.path().to_path_buf(),
            scopes: vec!["ryeos.execute.service.threads".into()],
            label: None,
            ttl_secs: 60,
            class: AuthorizedKeyPrincipalClass::RemoteNode,
            membership_class: "guest".to_owned(),
            origin_site_id: None,
            grant_lifetime_secs: None,
        })
        .expect_err("explicitly disabled hosted admission must block token minting");

        assert!(
            format!("{err:#}").contains("hosted-node admission is disabled"),
            "got: {err:#}"
        );
    }

    fn offline_scope_request(scopes: &str) -> AuthorizeClientRequest {
        let key = lillux::crypto::SigningKey::generate(&mut OsRng);
        AuthorizeClientRequest {
            public_key: base64::engine::general_purpose::STANDARD
                .encode(key.verifying_key().as_bytes()),
            scopes: scopes.to_owned(),
            label: "remote operator".to_owned(),
            merge_scopes: false,
            origin_site_id: Some("site:origin".to_owned()),
            remote_node_origin_site_id: None,
            allow_semantic_conversion: false,
            lifetime_secs: None,
            offline_bind: None,
        }
    }

    #[test]
    fn authorize_client_refuses_offline_operation_wildcards() {
        for scopes in [
            "ryeos.offline.*",
            "ryeos.offline.node.*",
            "ryeos.execute.service.remote/run,ryeos.offline.node.reset.*",
        ] {
            let error = offline_scope_request(scopes)
                .into_params(std::path::PathBuf::from("/nonexistent"))
                .err()
                .unwrap_or_else(|| panic!("{scopes} was accepted"));
            assert!(
                format!("{error:#}").contains("wildcard"),
                "{scopes}: {error:#}"
            );
        }
    }

    #[test]
    fn only_the_local_operator_may_grant_an_exact_offline_operation_scope() {
        let scopes =
            "ryeos.offline.node.external-execution.compose,ryeos.execute.service.remote/run";
        let params = offline_scope_request(scopes)
            .into_params_as_local_operator(std::path::PathBuf::from("/nonexistent"))
            .unwrap();
        assert_eq!(params.scopes.len(), 2);
        let error = offline_scope_request(scopes)
            .into_params(std::path::PathBuf::from("/nonexistent"))
            .err()
            .expect("an offline scope was granted on behalf of someone else");
        assert!(format!("{error:#}").contains("local operator"), "{error:#}");
        // Wildcards under the prefix are refused even for the local operator.
        assert!(
            offline_scope_request("ryeos.offline.*")
                .into_params_as_local_operator(std::path::PathBuf::from("/nonexistent"))
                .is_err()
        );
    }

    /// Replace the node's membership policy with one that names `ids`, each a
    /// class with a non-launch ceiling.
    fn write_membership_policy(
        app_root: &std::path::Path,
        ids: &[&str],
        key: &lillux::crypto::SigningKey,
    ) {
        let class = r#"
    admitted_through: [admission_token]
    scope_ceiling: ["ryeos.fetch.item.*"]
    surfaces: ["surface:ryeos/ui/member-home"]
    execute_allowlist: []
    runtime_cap_bundles_reviewed: []
    interpreter_products: []
    quotas:
      sessions: 2
      requests_per_minute: 60
      max_request_bytes: 1048576
      max_response_bytes: 1048576
      enrolled_keys: 3
      storage_bytes: null
      live_threads: 0
      schedules: 0
      provider_contacts_per_day: 0
    lifetime:
      session_sliding_days: 7
      retention_days_after_last_renewal: 90
      purge_after_retention: true
    directory_listed_by_default: false
    self_enrolment:
      enabled: false
    owner_head_statements: not_required
    record_self_extension: not_allowed
"#;
        let classes = if ids.is_empty() {
            " {}\n".to_owned()
        } else {
            ids.iter()
                .map(|id| format!("\n  {id}:{class}"))
                .collect::<String>()
        };
        let body = format!("schema: 2\nclasses:{classes}");
        let path = app_root.join(".ryeos/node/policies/membership.yaml");
        std::fs::write(path, lillux::signature::sign_content(&body, key, "#", None)).unwrap();
    }

    fn mint_for(
        tmp: &std::path::Path,
        class: AuthorizedKeyPrincipalClass,
        origin_site_id: Option<&str>,
    ) -> Result<MintAdmissionTokenResult> {
        mint_for_membership_class(tmp, class, origin_site_id, "guest")
    }

    fn mint_for_membership_class(
        tmp: &std::path::Path,
        class: AuthorizedKeyPrincipalClass,
        origin_site_id: Option<&str>,
        membership_class: &str,
    ) -> Result<MintAdmissionTokenResult> {
        let fixture = HostedPolicyFixture::new(tmp);
        write_hosted_policy(tmp, true, 600, &fixture.key);
        write_membership_policy(tmp, &["guest"], &fixture.key);
        run_mint_admission_token(MintAdmissionTokenParams {
            app_root: tmp.to_path_buf(),
            scopes: vec!["ryeos.execute.service.threads".into()],
            label: None,
            ttl_secs: 60,
            class,
            membership_class: membership_class.to_owned(),
            origin_site_id: origin_site_id.map(str::to_owned),
            grant_lifetime_secs: None,
        })
    }

    #[test]
    fn minted_token_records_its_class_and_origin_site() {
        let tmp = tempfile::tempdir().unwrap();
        let minted = mint_for(
            tmp.path(),
            AuthorizedKeyPrincipalClass::RemotePrincipal,
            Some("site:home"),
        )
        .unwrap();
        let stored = std::fs::read_to_string(&minted.path).unwrap();
        assert!(stored.starts_with("# ryeos:signed:"), "{stored}");
        assert!(stored.contains("version = 3"), "{stored}");
        assert!(stored.contains("class = \"remote_principal\""), "{stored}");
        assert!(stored.contains("membership_class = \"guest\""), "{stored}");
        assert!(
            stored.contains("origin_site_id = \"site:home\""),
            "{stored}"
        );
    }

    #[test]
    fn principal_token_requires_an_origin_site_and_others_refuse_one() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = mint_for(
            tmp.path(),
            AuthorizedKeyPrincipalClass::RemotePrincipal,
            None,
        )
        .expect_err("a principal token must name its origin site");
        assert!(
            format!("{missing:#}").contains("--origin-site-id"),
            "{missing:#}"
        );

        let tmp = tempfile::tempdir().unwrap();
        let unexpected = mint_for(
            tmp.path(),
            AuthorizedKeyPrincipalClass::RemoteNode,
            Some("site:home"),
        )
        .expect_err("only a principal token binds an origin site");
        assert!(
            format!("{unexpected:#}").contains("drop --origin-site-id"),
            "{unexpected:#}"
        );

        let tmp = tempfile::tempdir().unwrap();
        let malformed = mint_for(
            tmp.path(),
            AuthorizedKeyPrincipalClass::RemotePrincipal,
            Some("home"),
        )
        .expect_err("the origin site must be canonical");
        assert!(
            format!("{malformed:#}").contains("site:<name>"),
            "{malformed:#}"
        );
    }

    #[test]
    fn token_request_requires_a_class() {
        let error = serde_json::from_value::<MintAdmissionTokenRequest>(serde_json::json!({
            "scopes": "ryeos.execute.service.threads",
            "membership_class": "guest"
        }))
        .expect_err("a token without a class must not decode");
        assert!(error.to_string().contains("class"), "{error}");
    }

    #[test]
    fn token_request_requires_a_membership_class() {
        let error = serde_json::from_value::<MintAdmissionTokenRequest>(serde_json::json!({
            "scopes": "ryeos.execute.service.threads",
            "class": "remote_node"
        }))
        .expect_err("a token without a membership class must not decode");
        assert!(error.to_string().contains("membership_class"), "{error}");
    }

    #[test]
    fn minting_refuses_a_membership_class_the_policy_does_not_name() {
        let tmp = tempfile::tempdir().unwrap();
        let error = mint_for_membership_class(
            tmp.path(),
            AuthorizedKeyPrincipalClass::RemoteNode,
            None,
            "nobody",
        )
        .expect_err("an unknown membership class must not mint");
        assert!(
            format!("{error:#}").contains("membership_class_unknown"),
            "{error:#}"
        );
        let tokens = tmp.path().join(".ryeos/node/admission/tokens");
        assert!(
            !tokens.exists() || std::fs::read_dir(tokens).unwrap().next().is_none(),
            "a refused mint must leave no token file"
        );
    }

    #[test]
    fn an_admission_token_cannot_carry_an_offline_operation_scope() {
        let request = MintAdmissionTokenRequest {
            scopes: "ryeos.offline.node.allow-restart".to_owned(),
            label: None,
            ttl_secs: 60,
            class: AuthorizedKeyPrincipalClass::RemoteNode,
            membership_class: "guest".to_owned(),
            origin_site_id: None,
            grant_lifetime_secs: None,
        };
        assert!(
            request
                .into_params(std::path::PathBuf::from("/nonexistent"))
                .is_err()
        );
    }
}
