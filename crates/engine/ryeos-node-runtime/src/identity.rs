use std::path::Path;

use anyhow::{Context, Result, bail};
use base64::Engine;
use lillux::crypto::{
    KeyAlgorithm, KeySignature, PublicKey, Signature, Signer, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};

use crate::grant_revocation::MAX_REVOCATION_REASON_BYTES;

/// The typed refusal code when the node's identity sources disagree: the
/// opened node key, the public key in the key file's clear header, and the
/// key the node's public identity document names.
pub const NODE_IDENTITY_MISMATCH: &str = "node_identity_mismatch";

/// The typed refusal code when the node's public identity document cannot be
/// read or its self-signature does not verify.
pub const NODE_PUBLIC_IDENTITY_UNVERIFIED: &str = "node_public_identity_unverified";

/// The typed refusal code when a trust decision in the daemon names an app
/// root whose opened node key this process has not established.
pub const NODE_IDENTITY_NOT_ESTABLISHED: &str = "node_identity_not_established";

/// A typed refusal naming which node identity source failed and why.
#[derive(Debug, thiserror::Error)]
#[error("{code}: {detail}")]
pub struct NodeIdentityRefusal {
    code: &'static str,
    detail: String,
}

impl NodeIdentityRefusal {
    fn mismatch(detail: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self {
            code: NODE_IDENTITY_MISMATCH,
            detail: detail.into(),
        })
    }

    fn unverified(detail: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self {
            code: NODE_PUBLIC_IDENTITY_UNVERIFIED,
            detail: detail.into(),
        })
    }

    fn not_established(detail: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self {
            code: NODE_IDENTITY_NOT_ESTABLISHED,
            detail: detail.into(),
        })
    }

    /// The stable refusal code.
    pub fn code(&self) -> &'static str {
        self.code
    }

    /// The refusal anywhere in `error`'s chain.
    pub fn find(error: &anyhow::Error) -> Option<&Self> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

fn node_key_file_path(app_root: &Path) -> std::path::PathBuf {
    ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).node_signing_key_path()
}

/// The fingerprint of the public key in the node key file's clear header.
/// Nothing is unsealed, and nothing vouches for the value on its own.
fn key_file_header_fingerprint(app_root: &Path) -> Result<String> {
    let key_path = node_key_file_path(app_root);
    lillux::crypto::signing_key_file_fingerprint(&key_path)
        .with_context(|| format!("read the node key file header at {}", key_path.display()))
}

/// The fingerprint of the key the node's public identity document names,
/// after its self-signature verifies. A document that cannot be read, parsed
/// or verified is refused `node_public_identity_unverified`.
fn verified_public_identity_fingerprint(app_root: &Path) -> Result<String> {
    let path = ryeos_engine::trust::node_public_identity_path(app_root);
    NodeIdentity::load_public_identity(&path)
        .and_then(|document| document.verified_fingerprint())
        .map_err(|error| {
            NodeIdentityRefusal::unverified(format!(
                "the node public identity {} does not verify: {error:#}",
                path.display()
            ))
        })
}

/// The node fingerprint WITHOUT opening the node key, for paths that grant
/// nothing (a stopped-node check, a pre-launch check, a locked node's report)
/// or that only refuse. The key file's clear header is cross-checked with the
/// node's verified public identity document; when the two name different
/// keys the read is refused `node_identity_mismatch`. A process that holds
/// the opened node key decides trust with [`node_fingerprint_for_trust`].
pub fn node_identity_fingerprint_unopened(app_root: &Path) -> Result<String> {
    let header = key_file_header_fingerprint(app_root)?;
    let public = verified_public_identity_fingerprint(app_root)?;
    if header != public {
        return Err(NodeIdentityRefusal::mismatch(format!(
            "the node key file header names key {header} but the node public identity names {public}: restore the node's own key file and public identity"
        )));
    }
    Ok(header)
}

/// Refuse `node_identity_mismatch` unless the opened node key, the key file's
/// clear header and the node's verified public identity all name one key.
/// The daemon runs this when it opens the node key at start (and when an
/// unlock completes the start), before anything is served.
pub fn verify_opened_node_identity(app_root: &Path, opened: &NodeIdentity) -> Result<()> {
    let recorded = node_identity_fingerprint_unopened(app_root)?;
    if opened.fingerprint() != recorded {
        return Err(NodeIdentityRefusal::mismatch(format!(
            "the opened node key is {} but the node key file header and public identity name {recorded}: restore the node's own key file and public identity",
            opened.fingerprint()
        )));
    }
    Ok(())
}

/// Refuse `node_identity_mismatch` unless `opened` is the key the node key
/// file holds, by the public key in its clear header. A refusal-only check
/// for a caller that already holds an opened key it is about to sign with:
/// it names no fingerprint to trust.
pub fn require_opened_is_node_key_file(app_root: &Path, opened: &NodeIdentity) -> Result<()> {
    let header = key_file_header_fingerprint(app_root)?;
    if opened.fingerprint() != header {
        return Err(NodeIdentityRefusal::mismatch(format!(
            "the opened key is {} but the node key file at {} holds {header}",
            opened.fingerprint(),
            node_key_file_path(app_root).display()
        )));
    }
    Ok(())
}

/// Replace the public key in the node key file's clear header with `other`,
/// leaving the sealed body as it is: the planted tamper the cross-checks
/// refuse.
#[cfg(test)]
pub(crate) fn swap_node_key_file_header_for_tests(app_root: &Path, other: &VerifyingKey) {
    let key_path = node_key_file_path(app_root);
    let mut document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&key_path).unwrap()).unwrap();
    document["public"] = serde_json::Value::String(format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(other.as_bytes())
    ));
    std::fs::write(&key_path, serde_json::to_vec(&document).unwrap()).unwrap();
}

/// Opened node fingerprints this process holds, by app root (as given and,
/// when it resolves, canonical).
type OpenedNodeFingerprints =
    std::sync::Mutex<std::collections::BTreeMap<std::path::PathBuf, String>>;

static OPENED_NODE_FINGERPRINTS: std::sync::LazyLock<OpenedNodeFingerprints> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::BTreeMap::new()));

fn opened_fingerprint_keys(app_root: &Path) -> Vec<std::path::PathBuf> {
    let mut keys = vec![app_root.to_path_buf()];
    if let Ok(canonical) = std::fs::canonicalize(app_root)
        && canonical.as_path() != app_root
    {
        keys.push(canonical);
    }
    keys
}

/// Verify the opened node key against the key file header and the public
/// identity ([`verify_opened_node_identity`]) and hold its fingerprint for
/// this process, so every later trust decision on `app_root` in this process
/// uses the opened key and never reads a file. A second, different opened
/// key for the same app root is refused `node_identity_mismatch`.
pub fn establish_opened_node_identity(app_root: &Path, opened: &NodeIdentity) -> Result<()> {
    verify_opened_node_identity(app_root, opened)?;
    let mut held = OPENED_NODE_FINGERPRINTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let keys = opened_fingerprint_keys(app_root);
    for key in &keys {
        if let Some(existing) = held.get(key)
            && existing.as_str() != opened.fingerprint()
        {
            return Err(NodeIdentityRefusal::mismatch(format!(
                "this process already opened node key {existing} for {}, not {}",
                app_root.display(),
                opened.fingerprint()
            )));
        }
    }
    for key in keys {
        held.insert(key, opened.fingerprint().to_owned());
    }
    Ok(())
}

fn held_opened_fingerprint(app_root: &Path) -> Option<String> {
    let held = OPENED_NODE_FINGERPRINTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if held.is_empty() {
        return None;
    }
    opened_fingerprint_keys(app_root)
        .iter()
        .find_map(|key| held.get(key).cloned())
}

/// Set once, never cleared: this process is the daemon.
static DAEMON_PROCESS: std::sync::OnceLock<()> = std::sync::OnceLock::new();

/// Mark this process as the daemon, once and for good. The daemon calls it
/// before it establishes its opened node key; from then on a trust decision
/// for an app root whose opened key this process does not hold is refused
/// `node_identity_not_established` and never falls back to a file read. Only
/// the daemon's start calls it; unit tests in a shared test binary never do,
/// since the mark cannot be undone.
pub fn mark_daemon_process() {
    let _ = DAEMON_PROCESS.set(());
}

/// The node fingerprint a trust decision uses (which items are node-owned,
/// which registrations and policy the node wrote). In a process that opened
/// the node key and established it ([`establish_opened_node_identity`]) it is
/// that opened key's fingerprint, read from memory. In the daemon
/// ([`mark_daemon_process`]) any other app root is refused
/// `node_identity_not_established`. Elsewhere (a stopped-node command, a
/// tool) the key is not open, and the value is the cross-checked unopened
/// read ([`node_identity_fingerprint_unopened`]).
pub fn node_fingerprint_for_trust(app_root: &Path) -> Result<String> {
    if let Some(fingerprint) = held_opened_fingerprint(app_root) {
        return Ok(fingerprint);
    }
    if DAEMON_PROCESS.get().is_some() {
        return Err(NodeIdentityRefusal::not_established(format!(
            "this daemon has not established an opened node key for {}",
            app_root.display()
        )));
    }
    node_identity_fingerprint_unopened(app_root)
}

#[derive(Clone)]
pub struct NodeIdentity {
    // Immutable identity handles share the original secret allocation.
    signing_key: std::sync::Arc<SigningKey>,
    verifying_key: VerifyingKey,
    fingerprint: String,
}

/// Manual impl so a stray `{:?}` can never serialize the signing key.
impl std::fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeIdentity")
            .field("fingerprint", &self.fingerprint)
            .field("signing_key", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureDoc {
    pub signer: String,
    pub sig: String,
    pub signed_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicIdentityDoc {
    pub kind: String,
    pub principal_id: String,
    pub signing_key: String,
    pub created_at: String,
    #[serde(rename = "_signature")]
    pub signature: SignatureDoc,
}

impl PublicIdentityDoc {
    /// Verify the public document against its actual key, not its editable
    /// principal-id text. This proves the self-signature, not possession by a
    /// running process; live node authentication remains a separate boundary.
    pub fn verified_fingerprint(&self) -> Result<String> {
        Ok(self.verified_key()?.0)
    }

    /// [`Self::verified_fingerprint`] with the verifying key it proved.
    pub fn verified_key(&self) -> Result<(String, VerifyingKey)> {
        if self.kind != "identity/v1" {
            bail!("public node identity has an unsupported kind");
        }
        // The refusal is the typed RoleKeyRefusal itself.
        let public = lillux::crypto::admit_tagged(&self.signing_key, lillux::crypto::role::NODE)?;
        let key = *public
            .as_ed25519()
            .context("public node identity requires an ed25519 key")?;
        let fingerprint = public.fingerprint().to_hex();
        let principal = format!("fp:{fingerprint}");
        if self.principal_id != principal || self.signature.signer != principal {
            bail!("public node identity does not name its actual signing key");
        }
        let signature = KeySignature::from_base64(&self.signature.sig)
            .context("invalid public node identity self-signature")?;
        // Exactly the existing authoring contract in build_public_identity_at;
        // do not introduce a second signature envelope for host supervision.
        let payload = lillux::canonical_json(&serde_json::json!({
            "kind": self.kind, "principal_id": self.principal_id,
            "signing_key": self.signing_key, "created_at": self.created_at,
        }))?
        .into_bytes();
        public
            .verify(&payload, &signature)
            .context("invalid public node identity self-signature")?;
        Ok((fingerprint, key))
    }
}

impl NodeIdentity {
    /// Generate a new signing key and persist. Errors if key already exists.
    pub fn create(key_path: &Path) -> Result<Self> {
        let signing_key = lillux::crypto::create_signing_key(key_path)?;
        Self::from_signing_key(signing_key)
    }

    /// Load existing signing key. Errors if missing.
    pub fn load(key_path: &Path) -> Result<Self> {
        let signing_key = lillux::crypto::load_signing_key(key_path).with_context(|| {
            format!(
                "signing key not found at {} — run 'ryeos init' first",
                key_path.display()
            )
        })?;
        Self::from_signing_key(signing_key)
    }

    /// Load a signing key from one exact pinned regular file the caller has
    /// already checked, so the bytes read are those of the checked inode.
    pub fn load_from_pinned_file(file: &lillux::PinnedRegularFile) -> Result<Self> {
        Self::from_signing_key(lillux::crypto::load_signing_key_from_pinned_file(file)?)
    }

    /// An identity over a signing key the caller already loaded.
    pub fn from_signing_key(signing_key: SigningKey) -> Result<Self> {
        let verifying_key = signing_key.verifying_key();
        let fingerprint = lillux::sha256_hex(verifying_key.as_bytes());
        Ok(Self {
            signing_key: std::sync::Arc::new(signing_key),
            verifying_key,
            fingerprint,
        })
    }

    /// Write a stable public identity document to disk. Uses
    /// `iso8601_now()` for `created_at`/`signed_at`.
    pub fn write_public_identity(&self, path: &Path) -> Result<()> {
        self.write_public_identity_at(path, &lillux::time::iso8601_now())
    }

    /// Like [`Self::write_public_identity`] but takes the timestamp explicitly,
    /// for byte-deterministic test fixtures.
    pub fn write_public_identity_at(&self, path: &Path, now: &str) -> Result<()> {
        let doc = self.build_public_identity_at(now)?;
        let json = serde_json::to_vec_pretty(&doc)?;
        let parent_path = path
            .parent()
            .context("public identity path has no parent")?;
        let name = path
            .file_name()
            .context("public identity path has no filename")?;
        let parent = lillux::PinnedDirectory::open_or_create(parent_path)?;
        let incumbent = parent.open_pinned_regular(name, false)?;
        let state = incumbent
            .as_ref()
            .map(|file| {
                let observation = file.observation()?;
                let bytes = file.read_stable_bounded(&observation, 1024 * 1024)?;
                Ok::<_, anyhow::Error>((observation, bytes))
            })
            .transpose()?;
        match state {
            Some((observation, incumbent_bytes)) => parent
                .replace_pinned_bytes_if_matches_atomic(
                    name,
                    incumbent.as_ref(),
                    move |current| {
                        let current_observation = current.observation()?;
                        anyhow::ensure!(
                            current_observation.matches_quarantined_incumbent(&observation),
                            "public identity changed before publication"
                        );
                        anyhow::ensure!(
                            current.read_stable_bounded(&current_observation, 1024 * 1024)?
                                == incumbent_bytes,
                            "public identity bytes changed before publication"
                        );
                        Ok(())
                    },
                    &json,
                    0o644,
                )
                .map_err(anyhow::Error::from)?,
            None => parent
                .replace_pinned_bytes_if_matches_atomic(name, None, |_| Ok(()), &json, 0o644)
                .map_err(anyhow::Error::from)?,
        }
        Ok(())
    }

    /// Load a persisted public identity document.
    pub fn load_public_identity(path: &Path) -> Result<PublicIdentityDoc> {
        let data =
            lillux::read_regular_file_bounded_no_follow(path, 1024 * 1024).with_context(|| {
                format!(
                    "public identity not found at {} — run 'ryeos init' first",
                    path.display()
                )
            })?;
        serde_json::from_slice(&data).context("failed to parse public identity document")
    }

    fn build_public_identity_at(&self, now: &str) -> Result<PublicIdentityDoc> {
        let principal_id = format!("fp:{}", self.fingerprint);
        let signing_key_str = format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(self.verifying_key.as_bytes())
        );
        let unsigned = serde_json::json!({
            "kind": "identity/v1",
            "principal_id": principal_id,
            "signing_key": signing_key_str,
            "created_at": now,
        });
        let payload = lillux::canonical_json(&unsigned)?.into_bytes();
        let signature: Signature = self.signing_key.sign(&payload);
        Ok(PublicIdentityDoc {
            kind: "identity/v1".to_string(),
            principal_id,
            signing_key: signing_key_str,
            created_at: now.to_string(),
            signature: SignatureDoc {
                signer: format!("fp:{}", self.fingerprint),
                sig: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
                signed_at: now.to_string(),
            },
        })
    }

    pub fn principal_id(&self) -> String {
        format!("fp:{}", self.fingerprint)
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Stable federation site identity derived from the node signing
    /// authority. It is independent of hostnames, app-root paths, and local
    /// supervisor labels, so moving or renaming a host cannot silently change
    /// execution-chain authority.
    pub fn site_id(&self) -> String {
        format!("site:{}", self.fingerprint)
    }

    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    pub fn verify_hash(&self, hash_hex: &str, signature: &[u8]) -> Result<()> {
        let key = PublicKey::from_ed25519(self.verifying_key).context("node key refused")?;
        let signature =
            KeySignature::from_bytes(signature).context("signature verification failed")?;
        key.verify(hash_hex.as_bytes(), &signature)
            .context("signature verification failed")
    }
}

/// Policy governing whether wildcard scopes are permitted in
/// an authorized-key TOML write.
///
/// Wildcard delegation is dangerous: wildcard entries authorize broad
/// capability ranges. Only two paths legitimately need it:
///
/// 1. Operator bootstrap — the node's own operator key gets `["*"]`
///    so the operator can administer everything on their own node.
/// 2. The local `ryeos authorize-key --allow-wildcard` CLI, when the
///    operator explicitly opts in.
///
/// Every other path must use [`WildcardPolicy::Reject`]. The
/// `AllowBootstrap` variant exists in the public API but is meant to
/// be constructed only by those two callsites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WildcardPolicy {
    /// Reject any scope containing `"*"`. The normal path for all
    /// delegated authorize-key writes.
    Reject,
    /// Permit wildcard scopes. Use only during operator bootstrap or when the
    /// local CLI is invoked with `--allow-wildcard`.
    AllowBootstrap,
}

/// Schema of the node-signed grant body. Version 3 added the required
/// `expires_at` and `authorized_by` fields and renamed the forwarded-principal
/// class to `remote_principal`.
pub const AUTHORIZED_KEY_SCHEMA_VERSION: u32 = 3;

/// Prefix of every offline-operation scope. An offline operation is
/// authorized only by a grant that names its exact scope; no wildcard pattern
/// satisfies one, and no grant may carry a wildcard under this prefix.
pub const OFFLINE_OPERATION_SCOPE_PREFIX: &str = "ryeos.offline.";

/// Whether `scope` is a wildcard pattern under the offline-operation prefix.
/// Such a pattern could only ever express "every offline operation", which no
/// grant may hold.
pub fn is_offline_scope_wildcard(scope: &str) -> bool {
    scope.starts_with(OFFLINE_OPERATION_SCOPE_PREFIX) && scope.contains('*')
}

/// Whether a grant's scopes reach `required` only through a wildcard pattern,
/// that is, ordinary wildcard matching would admit it although no scope names
/// it exactly. Offline operations never accept such a grant; this reports the
/// ones that would have matched.
pub fn matches_only_by_wildcard(scopes: &[String], required: &str) -> bool {
    !scopes.iter().any(|scope| scope == required)
        && scopes
            .iter()
            .any(|scope| ryeos_runtime::authorizer::cap_matches(scope, required))
}

/// Refuse every scope under the offline-operation prefix. Writers that act
/// for anyone but the node's local operator use this: only the local operator
/// may put an offline scope into a grant.
pub fn reject_offline_scopes(scopes: &[String]) -> Result<()> {
    if let Some(scope) = scopes
        .iter()
        .find(|scope| scope.starts_with(OFFLINE_OPERATION_SCOPE_PREFIX))
    {
        bail!(
            "scope `{scope}` is an offline-operation scope; only the node's local operator may grant one"
        );
    }
    Ok(())
}

/// Exact scope that lets a caller make the node stop when it delivers an
/// offline operation. Queueing a request and stopping the node are separate
/// scopes: holding the queue scope, or a wildcard that would match this one,
/// never grants it.
pub const OFFLINE_STOP_SCOPE: &str = "ryeos.execute.service.offline-operations/stop";

/// [`reject_offline_scopes`], and also the exact stop scope. Writers of a
/// grant that act for anyone but the node's local operator use this: only the
/// local operator may put the stop scope into a grant. A delegation does not
/// use it: a delegation only lends part of what its signer's own grant holds.
pub fn reject_offline_grant_scopes(scopes: &[String]) -> Result<()> {
    reject_offline_scopes(scopes)?;
    if scopes.iter().any(|scope| scope == OFFLINE_STOP_SCOPE) {
        bail!(
            "scope `{OFFLINE_STOP_SCOPE}` stops the node; only the node's local operator may grant it"
        );
    }
    Ok(())
}

/// Refuse any scope that is a wildcard under the offline-operation prefix.
pub fn reject_offline_scope_wildcards(scopes: &[String]) -> Result<()> {
    if let Some(scope) = scopes.iter().find(|scope| is_offline_scope_wildcard(scope)) {
        bail!(
            "scope `{scope}` is a wildcard under `{OFFLINE_OPERATION_SCOPE_PREFIX}`; \
             offline operations are granted one exact scope at a time"
        );
    }
    Ok(())
}

/// Exact capability an admitted source-node key must carry before it may
/// co-sign a configured operator's forwarded request.
pub const FORWARDED_OPERATOR_ATTESTATION_SCOPE: &str = "ryeos.attest.request.forwarded-operator";

/// Validate the one wire spelling accepted for authenticated RyeOS site
/// identities. Site ids are protocol identifiers, not display names: keeping
/// the alphabet deliberately small makes the value byte-stable across TOML,
/// JSON, signatures, and remote admission claims.
pub fn validate_canonical_site_id(site_id: &str) -> Result<()> {
    ryeos_engine::principal_contract::validate_canonical_site_id(site_id)
}

/// How a principal is written when it is shown across nodes: its fingerprint
/// (`fp:<64 hex>`, accepted with or without the prefix), then `@site:<origin>`
/// when the grant records the site it arrives from. This is display only: a
/// principal is its fingerprint, and no code may match on a label or on this
/// string.
pub fn cross_node_principal_display(fingerprint: &str, origin_site_id: Option<&str>) -> String {
    let bare = fingerprint.strip_prefix("fp:").unwrap_or(fingerprint);
    match origin_site_id {
        Some(site) => format!("fp:{bare}@{site}"),
        None => format!("fp:{bare}"),
    }
}

/// Check a caller-signed forwarding-origin assertion against origin verified
/// from the source-node co-signature and both target-signed grants. The
/// assertion can only narrow and never creates origin authority.
pub fn validate_forwarding_origin_assertion(
    required_origin_site_id: Option<&str>,
    principal_class: Option<AuthorizedKeyPrincipalClass>,
    authenticated_origin_site_id: Option<&str>,
) -> Result<()> {
    let Some(required_origin_site_id) = required_origin_site_id else {
        if principal_class == Some(AuthorizedKeyPrincipalClass::RemotePrincipal) {
            bail!("remote_principal execution requires a signed forwarding-origin assertion");
        }
        return Ok(());
    };
    if principal_class != Some(AuthorizedKeyPrincipalClass::RemotePrincipal) {
        bail!("forwarding-origin assertions are valid only for remote_principal principals");
    }
    validate_canonical_site_id(required_origin_site_id)?;
    if authenticated_origin_site_id != Some(required_origin_site_id) {
        bail!("authenticated origin does not match the signed forwarding assertion");
    }
    Ok(())
}

pub use ryeos_engine::principal_contract::AuthorizedKeyPrincipalClass;

/// Closed create-only publication failure used by online authorization paths.
/// Callers may expose this as a conflict without parsing an anyhow message;
/// all other publication failures remain internal errors.
#[derive(Debug, thiserror::Error)]
pub enum AuthorizedKeyCreateError {
    #[error("authorized-key fingerprint already has a grant")]
    AlreadyExists,
}

/// When a grant stops authenticating its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantExpiry {
    /// The grant never lapses. Only the node's configured operator grant is
    /// issued this way.
    Never,
    /// The grant lapses at this Unix second: from then on it authenticates
    /// nothing.
    At(u64),
}

const GRANT_NEVER_EXPIRES: &str = "never";

impl GrantExpiry {
    /// The exact text a grant body carries: `never` or an RFC 3339 UTC time.
    pub fn to_grant_text(self) -> String {
        match self {
            Self::Never => GRANT_NEVER_EXPIRES.to_owned(),
            Self::At(secs) => lillux::time::iso8601_from_unix_secs(secs),
        }
    }

    pub fn from_grant_text(text: &str) -> Result<Self> {
        if text == GRANT_NEVER_EXPIRES {
            return Ok(Self::Never);
        }
        let secs = lillux::time::unix_secs_from_iso8601(text).ok_or_else(|| {
            anyhow::anyhow!("authorized-key expires_at must be `never` or an RFC 3339 UTC time")
        })?;
        if lillux::time::iso8601_from_unix_secs(secs) != text {
            bail!("authorized-key expires_at must be written in canonical UTC form");
        }
        Ok(Self::At(secs))
    }

    pub fn is_expired_at(self, now: u64) -> bool {
        matches!(self, Self::At(secs) if now >= secs)
    }
}

/// Who asked for a grant, and the exact signed request that admitted it.
/// The node signs every grant; this records the asking principal's evidence
/// next to that signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedBy {
    /// `fp:<64 hex>` of the key that asked for the grant.
    pub principal: String,
    /// `ryeos-request-v1` content hash of the signed request (or the digest
    /// of the signed claim) that caused the grant. Absent only where no signed
    /// request exists, such as the operator grant written at initialization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_digest: Option<String>,
}

fn is_lower_sha256_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl AuthorizedBy {
    /// The grant was asked for by the key `principal_fingerprint` (bare hex,
    /// with or without the `fp:` prefix), through a signed request.
    pub fn principal_request(principal_fingerprint: &str, request_digest: Option<String>) -> Self {
        let bare = principal_fingerprint
            .strip_prefix("fp:")
            .unwrap_or(principal_fingerprint);
        Self {
            principal: format!("fp:{bare}"),
            request_digest,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !self
            .principal
            .strip_prefix("fp:")
            .is_some_and(is_lower_sha256_hex)
        {
            bail!("authorized_by.principal must be `fp:` and a SHA-256 fingerprint");
        }
        if let Some(digest) = &self.request_digest
            && !is_lower_sha256_hex(digest)
        {
            bail!("authorized_by.request_digest must be a lowercase SHA-256 digest");
        }
        Ok(())
    }
}

/// A narrowing of one exact offline scope on a grant: the operation it names
/// may be applied under the grant only while the request's `argument` (a JSON
/// pointer into the request's arguments) equals `equals`, at most `max_uses`
/// times, and until `not_after`. A constraint only narrows; it never widens
/// what the exact scope allows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineConstraint {
    /// The exact offline scope this constraint narrows.
    pub scope: String,
    /// JSON pointer (RFC 6901) into the request's arguments.
    pub argument: String,
    /// The exact string the pointed-at argument must equal.
    pub equals: String,
    /// Most requests that may be applied under the grant for this operation.
    pub max_uses: u32,
    /// Unix seconds after which the constraint no longer admits a request;
    /// tighter than the grant's own expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<u64>,
}

/// Whether `pointer` is a non-empty RFC 6901 JSON pointer: it starts with `/`
/// and every `~` is the start of `~0` or `~1`.
pub fn is_valid_json_pointer(pointer: &str) -> bool {
    if !pointer.starts_with('/') {
        return false;
    }
    let mut chars = pointer.chars();
    while let Some(c) = chars.next() {
        if c == '~' && !matches!(chars.next(), Some('0' | '1')) {
            return false;
        }
    }
    true
}

/// Check the constraints of a grant about to be written, against the grant's
/// own scopes: each names one exact offline scope that the grant also names,
/// points with a valid JSON pointer, allows at least one use, and no
/// (scope, argument) pair repeats. Which pointers an operation lets a grant
/// bind is the operation table's rule, checked by the node that owns the table.
pub fn validate_offline_constraints(
    constraints: &[OfflineConstraint],
    scopes: &[String],
) -> Result<()> {
    for (index, constraint) in constraints.iter().enumerate() {
        let scope = &constraint.scope;
        if !scope.starts_with(OFFLINE_OPERATION_SCOPE_PREFIX) || scope.contains('*') {
            bail!("offline constraint scope `{scope}` is not an exact offline-operation scope");
        }
        if !scopes.iter().any(|granted| granted == scope) {
            bail!("offline constraint scope `{scope}` is not named in the grant's scopes");
        }
        if !is_valid_json_pointer(&constraint.argument) {
            bail!(
                "offline constraint argument `{}` is not a JSON pointer",
                constraint.argument
            );
        }
        if constraint.max_uses == 0 {
            bail!("offline constraint on `{scope}` must allow at least one use");
        }
        if constraints[..index]
            .iter()
            .any(|earlier| earlier.scope == *scope && earlier.argument == constraint.argument)
        {
            bail!(
                "offline constraint on `{scope}` binds `{}` twice",
                constraint.argument
            );
        }
    }
    Ok(())
}

/// The lifetime and provenance every grant is issued with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantTerms {
    pub expires_at: GrantExpiry,
    pub authorized_by: AuthorizedBy,
    /// Per-operation argument constraints on the grant's offline scopes.
    pub offline_constraints: Vec<OfflineConstraint>,
}

impl GrantTerms {
    /// Terms of the configured operator's own grant, the one grant that never
    /// lapses. Callers: initialization and the offline authorization reset.
    pub fn operator(authorized_by: AuthorizedBy) -> Self {
        Self {
            expires_at: GrantExpiry::Never,
            authorized_by,
            offline_constraints: Vec::new(),
        }
    }

    /// Fixed far-future terms for fixtures that do not exercise expiry.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests() -> Self {
        Self {
            expires_at: GrantExpiry::At(4_102_444_800),
            authorized_by: AuthorizedBy::principal_request(&"9".repeat(64), None),
            offline_constraints: Vec::new(),
        }
    }
}

/// A requested grant lifetime the node's authorization policy refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrantLifetimeError {
    #[error(
        "a {} grant may live at most {maximum_secs} seconds under this node's authorization \
         policy; {requested_secs} seconds were requested. Request a shorter lifetime",
        class.as_str()
    )]
    ExceedsPolicy {
        class: AuthorizedKeyPrincipalClass,
        requested_secs: u64,
        maximum_secs: u64,
    },
    #[error("a grant lifetime must be at least one second")]
    Zero,
}

impl GrantLifetimeError {
    /// Stable machine-readable code of the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ExceedsPolicy { .. } => "grant_lifetime_exceeds_policy",
            Self::Zero => "grant_lifetime_invalid",
        }
    }
}

/// A grant this node will not authenticate, with the cure each refusal names.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthorizedKeyError {
    #[error(
        "authorized-key grant {fingerprint} expired at {expired_at}; ask the principal that \
         granted it or the node operator to renew it with `ryeos renew-key`"
    )]
    Expired {
        fingerprint: String,
        expired_at: String,
    },
    #[error(
        "authorized-key grant {fingerprint} was revoked at {revoked_at} by {revoked_by} ({reason}); \
         a revoked grant stays refused even if its file is put back. To trust the key again, \
         authorize it afresh with `ryeos authorize-client`: a new grant is a new generation"
    )]
    Revoked {
        fingerprint: String,
        grant_digest: String,
        revoked_at: String,
        revoked_by: String,
        reason: String,
    },
    #[error(
        "authorized-key grant {fingerprint} uses schema_version {seen} but this node admits only \
         {admitted}; re-issue it: remove the grant file and authorize the key again with \
         `ryeos authorize-client`, or run `ryeos node reset authorization` on the stopped node \
         and re-issue every key"
    )]
    StaleSchema {
        fingerprint: String,
        seen: u32,
        admitted: u32,
    },
    #[error(
        "authorized-key grant {fingerprint} has the retired class `{class}`; re-admit the key as \
         `remote_principal`: remove the grant file and authorize the key again with \
         `ryeos authorize-client --origin-site-id <site>`"
    )]
    StaleClass { fingerprint: String, class: String },
    #[error(
        "authorized-key grant {fingerprint} never expires but is not the configured operator's \
         grant; re-issue it with a bounded lifetime"
    )]
    NeverExpiresNotOperator { fingerprint: String },
}

impl AuthorizedKeyError {
    /// Stable machine-readable code of the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Expired { .. } => "grant_expired",
            Self::Revoked { .. } => "grant_revoked",
            Self::StaleSchema { .. } => "grant_schema_stale",
            Self::StaleClass { .. } => "grant_class_stale",
            Self::NeverExpiresNotOperator { .. } => "grant_never_expires_not_operator",
        }
    }
}

/// A renewal this node refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthorizedKeyRenewError {
    #[error("no authorized-key grant exists for fingerprint {fingerprint}")]
    NotFound { fingerprint: String },
    #[error(
        "only the principal that granted {fingerprint} or the node operator may renew it; \
         the grantee cannot renew its own grant"
    )]
    NotGranterOrOperator { fingerprint: String },
    #[error("the configured operator's grant never expires and is not renewed")]
    NeverExpires,
    #[error(
        "the renewing principal no longer holds the scope `{scope}` of grant {fingerprint}; \
         renew it as the node operator, or re-issue the grant with narrower scopes"
    )]
    ScopesNoLongerCovered { fingerprint: String, scope: String },
}

impl AuthorizedKeyRenewError {
    /// Stable machine-readable code of the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound { .. } => "grant_not_found",
            Self::NotGranterOrOperator { .. } => "grant_renewal_not_permitted",
            Self::NeverExpires => "grant_never_expires",
            Self::ScopesNoLongerCovered { .. } => "grant_renewal_scopes_not_covered",
        }
    }
}

/// Exact semantic subject of a node-signed authorized-key grant.
///
/// Scope reconciliation must carry this explicitly. Inferring it from the
/// presence of one optional origin field previously made an admitted
/// `remote_node` grant impossible to maintain without reclassifying it.
#[derive(Debug, Clone, Copy)]
pub enum AuthorizedKeySubject<'a> {
    LocalClient,
    RemoteNode {
        origin_site_id: &'a str,
    },
    /// A configured operator key forwarded by another RyeOS node. The key
    /// remains the workflow owner, while the node-signed grant constrains the
    /// one source site whose separately admitted node key may co-sign it.
    RemotePrincipal {
        origin_site_id: &'a str,
    },
}

#[derive(Serialize)]
struct AuthorizedKeyGrantBody<'a> {
    schema_version: u32,
    principal_class: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin_site_id: Option<&'a str>,
    fingerprint: &'a str,
    public_key: String,
    scopes: &'a [String],
    label: &'a str,
    granted_by: &'a str,
    created_at: &'a str,
    expires_at: String,
    // Tables, so they stay last in the serialized body.
    authorized_by: &'a AuthorizedBy,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    offline_constraints: &'a [OfflineConstraint],
}

/// Just enough of any grant body, current or stale, to name why a stale grant
/// is refused. Deliberately lenient: its job is to read old shapes.
#[derive(Debug, Deserialize)]
struct GrantBodyHeader {
    schema_version: u32,
    #[serde(default)]
    principal_class: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedAuthorizedKeyGrantBody {
    schema_version: u32,
    principal_class: String,
    #[serde(default)]
    origin_site_id: Option<String>,
    fingerprint: String,
    public_key: String,
    scopes: Vec<String>,
    label: String,
    granted_by: String,
    created_at: String,
    expires_at: String,
    authorized_by: AuthorizedBy,
    #[serde(default)]
    offline_constraints: Vec<OfflineConstraint>,
}

/// One node-signed authorized-key grant after exact descriptor-relative read,
/// signature verification, subject binding, and canonical scope validation.
#[derive(Debug, Clone)]
pub struct VerifiedAuthorizedKeyGrant {
    pub public_key: VerifyingKey,
    pub scopes: Vec<String>,
    pub owner: String,
    pub principal_class: AuthorizedKeyPrincipalClass,
    /// Site to which a remote grant is constrained. For `remote_node`, the
    /// subject key itself authenticates this site when it signs a request. For
    /// `remote_principal`, this is only an allow-list constraint until a
    /// separately admitted source-node key co-signs the exact request.
    pub configured_origin_site_id: Option<String>,
    /// Whole-file digest of the exact signed grant bytes used for this view.
    pub source_file_hash: String,
    pub fingerprint: String,
    /// The granting authority: the principal that granted the key, or the
    /// admission token it was admitted with. Renewal belongs to this principal
    /// and the node operator.
    pub granted_by: String,
    pub created_at: String,
    pub expires_at: GrantExpiry,
    pub authorized_by: AuthorizedBy,
    /// Argument constraints narrowing the grant's exact offline scopes.
    pub offline_constraints: Vec<OfflineConstraint>,
}

impl VerifiedAuthorizedKeyGrant {
    /// Refuse a grant that has lapsed at `now` (Unix seconds).
    pub fn ensure_unexpired(&self, now: u64) -> Result<(), AuthorizedKeyError> {
        match self.expires_at {
            GrantExpiry::At(secs) if self.expires_at.is_expired_at(now) => {
                Err(AuthorizedKeyError::Expired {
                    fingerprint: self.fingerprint.clone(),
                    expired_at: lillux::time::iso8601_from_unix_secs(secs),
                })
            }
            _ => Ok(()),
        }
    }

    /// Whether `principal` (`fp:<hex>` or bare hex) is the granting authority
    /// recorded on this grant.
    pub fn was_granted_by(&self, principal: &str) -> bool {
        let bare = |text: &str| text.strip_prefix("fp:").unwrap_or(text).to_owned();
        bare(&self.granted_by) == bare(principal)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedKeyTransition {
    pub previous_principal_class: Option<AuthorizedKeyPrincipalClass>,
    pub previous_origin_site_id: Option<String>,
    pub principal_class: AuthorizedKeyPrincipalClass,
    pub origin_site_id: Option<String>,
}

/// Load one exact node-signed authorized-key grant that has not lapsed.
/// Absence is distinct from malformed or unverifiable content: callers may
/// treat absence as no prior grant, but must never fold corrupt authority into
/// an empty grant. A lapsed grant fails with [`AuthorizedKeyError::Expired`].
pub fn load_verified_authorized_key(
    fingerprint: &str,
    auth_dir: &Path,
    node_identity: &NodeIdentity,
) -> Result<Option<VerifiedAuthorizedKeyGrant>> {
    load_verified_authorized_key_at(
        fingerprint,
        auth_dir,
        node_identity,
        lillux::time::unix_secs_now(),
    )
}

/// [`load_verified_authorized_key`] judged at an explicit `now` (Unix seconds).
pub fn load_verified_authorized_key_at(
    fingerprint: &str,
    auth_dir: &Path,
    node_identity: &NodeIdentity,
    now: u64,
) -> Result<Option<VerifiedAuthorizedKeyGrant>> {
    let Some(grant) = load_verified_authorized_key_unjudged(fingerprint, auth_dir, node_identity)?
    else {
        return Ok(None);
    };
    grant.ensure_unexpired(now)?;
    Ok(Some(grant))
}

/// Load one exact node-signed grant without judging its expiry. Request
/// authentication uses it to verify the caller's signature first, so only the
/// holder of the key learns that its grant lapsed; renewal and inspection use
/// it because they act on lapsed grants. Every other reader must use
/// [`load_verified_authorized_key`].
pub fn load_verified_authorized_key_unjudged(
    fingerprint: &str,
    auth_dir: &Path,
    node_identity: &NodeIdentity,
) -> Result<Option<VerifiedAuthorizedKeyGrant>> {
    let Some(directory) = lillux::PinnedDirectory::open(auth_dir)? else {
        return Ok(None);
    };
    load_verified_authorized_key_from_directory(fingerprint, auth_dir, &directory, node_identity)
}

/// The funnel every grant read passes through: the verified grant, unless its
/// digest has a revocation tombstone, which refuses it with
/// [`AuthorizedKeyError::Revoked`] whatever the file's own signature says.
fn load_verified_authorized_key_from_directory(
    fingerprint: &str,
    auth_dir: &Path,
    directory: &lillux::PinnedDirectory,
    node_identity: &NodeIdentity,
) -> Result<Option<VerifiedAuthorizedKeyGrant>> {
    let Some(grant) = load_grant_ignoring_revocation(fingerprint, directory, node_identity)? else {
        return Ok(None);
    };
    if let Some(tombstone) = crate::grant_revocation::read_tombstone(
        &crate::grant_revocation::revocations_dir(auth_dir),
        &grant.source_file_hash,
        node_identity,
    )? {
        return Err(AuthorizedKeyError::Revoked {
            fingerprint: fingerprint.to_owned(),
            grant_digest: tombstone.grant_digest,
            revoked_at: tombstone.revoked_at,
            revoked_by: tombstone.revoked_by,
            reason: tombstone.reason,
        }
        .into());
    }
    Ok(Some(grant))
}

/// Read and verify one grant file without consulting the revocation ledger.
/// Only the funnel above and revocation itself (which must read a grant it
/// already tombstoned, to finish removing it) may call this.
fn load_grant_ignoring_revocation(
    fingerprint: &str,
    directory: &lillux::PinnedDirectory,
    node_identity: &NodeIdentity,
) -> Result<Option<VerifiedAuthorizedKeyGrant>> {
    let name = format!("{fingerprint}.toml");
    let Some(file) = directory.open_regular(std::ffi::OsStr::new(&name), false)? else {
        directory.ensure_path_binding()?;
        return Ok(None);
    };
    let observation = lillux::observe_open_regular_file(&file)?;
    let bytes = lillux::read_open_regular_file_stable_bounded(&file, &observation, 1024 * 1024)?;
    directory.ensure_regular_entry_matches(std::ffi::OsStr::new(&name), Some(&file))?;
    directory.ensure_path_binding()?;
    let raw = std::str::from_utf8(&bytes).context("authorized-key grant is not UTF-8")?;
    let (body, header) =
        lillux::signature::strip_canonical_signature_with_envelope(raw, "#", None, false)?;
    let header = header.ok_or_else(|| anyhow::anyhow!("unsigned key file"))?;
    if header.signer_fingerprint != node_identity.fingerprint() {
        bail!("wrong signer");
    }
    let actual_hash = lillux::sha256_hex(body.as_bytes());
    if actual_hash != header.content_hash {
        bail!("tampered key file");
    }
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(&header.signature_b64)
        .context("authorized-key signature is not valid base64")?;
    node_identity.verify_hash(&header.content_hash, &sig_bytes)?;

    let header: GrantBodyHeader = toml::from_str(&body)
        .map_err(|error| anyhow::anyhow!("invalid authorized-key grant body: {error}"))?;
    if header.schema_version != AUTHORIZED_KEY_SCHEMA_VERSION {
        if header.principal_class.as_deref() == Some("remote_operator") {
            return Err(AuthorizedKeyError::StaleClass {
                fingerprint: fingerprint.to_owned(),
                class: "remote_operator".to_owned(),
            }
            .into());
        }
        return Err(AuthorizedKeyError::StaleSchema {
            fingerprint: fingerprint.to_owned(),
            seen: header.schema_version,
            admitted: AUTHORIZED_KEY_SCHEMA_VERSION,
        }
        .into());
    }
    let grant: RetainedAuthorizedKeyGrantBody = toml::from_str(&body)
        .map_err(|error| anyhow::anyhow!("invalid authorized-key grant body: {error}"))?;
    if grant.schema_version != AUTHORIZED_KEY_SCHEMA_VERSION {
        bail!("authorized-key grant schema_version changed while it was read");
    }
    let (principal_class, configured_origin_site_id) = match grant.principal_class.as_str() {
        "local_client" => {
            if grant.origin_site_id.is_some() {
                bail!("local_client authorized-key grant cannot carry origin_site_id");
            }
            (AuthorizedKeyPrincipalClass::LocalClient, None)
        }
        "remote_node" => {
            let site_id = grant.origin_site_id.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "remote_node authorized-key grant has no authenticated origin_site_id"
                )
            })?;
            validate_canonical_site_id(site_id)?;
            (
                AuthorizedKeyPrincipalClass::RemoteNode,
                Some(site_id.to_owned()),
            )
        }
        "remote_principal" => {
            let site_id = grant.origin_site_id.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "remote_principal authorized-key grant has no authenticated origin_site_id"
                )
            })?;
            validate_canonical_site_id(site_id)?;
            (
                AuthorizedKeyPrincipalClass::RemotePrincipal,
                Some(site_id.to_owned()),
            )
        }
        "remote_operator" => {
            return Err(AuthorizedKeyError::StaleClass {
                fingerprint: fingerprint.to_owned(),
                class: "remote_operator".to_owned(),
            }
            .into());
        }
        other => bail!("unknown authorized-key principal_class '{other}'"),
    };
    if grant.fingerprint != fingerprint {
        bail!("fingerprint mismatch");
    }
    // The refusal is the typed RoleKeyRefusal itself, so a caller reads its
    // code from the error rather than from the message.
    let public =
        lillux::crypto::admit_tagged(&grant.public_key, lillux::crypto::role::AUTHORIZED_KEY)?;
    let public_key = *public
        .as_ed25519()
        .ok_or_else(|| anyhow::anyhow!("invalid public key format"))?;
    let computed = public.fingerprint().to_hex();
    if computed != fingerprint {
        bail!(
            "authorized-key grant public key computes to fingerprint {computed}, not {fingerprint}"
        );
    }
    for scope in &grant.scopes {
        if let Err(reason) = ryeos_runtime::authorizer::validate_scope_pattern(scope) {
            bail!("authorized-key grant contains an invalid scope: {reason}");
        }
    }
    if grant.granted_by.trim().is_empty() || grant.created_at.trim().is_empty() {
        bail!("authorized-key grant audit fields must not be empty");
    }
    grant.authorized_by.validate()?;
    validate_offline_constraints(&grant.offline_constraints, &grant.scopes)?;
    let expires_at = GrantExpiry::from_grant_text(&grant.expires_at)?;
    Ok(Some(VerifiedAuthorizedKeyGrant {
        public_key,
        scopes: grant.scopes,
        owner: grant.label,
        principal_class,
        configured_origin_site_id,
        source_file_hash: lillux::sha256_hex(&bytes),
        fingerprint: grant.fingerprint,
        granted_by: grant.granted_by,
        created_at: grant.created_at,
        expires_at,
        authorized_by: grant.authorized_by,
        offline_constraints: grant.offline_constraints,
    }))
}

/// Write a node-signed authorized-key TOML entry.
///
/// Used by bootstrap (local operator) and the authorize-key handler
/// (remote delegation). There is exactly one TOML emitter.
///
/// The TOML is signed with the node's signing key. Only the node can
/// create valid authorized keys — remote callers can only request that
/// the node create one.
///
/// ## Wildcard policy
///
/// `wildcard` controls whether wildcard scopes are accepted in `scopes`. See
/// [`WildcardPolicy`] for when each variant is appropriate.
// One argument per authorized_key TOML field; a dozen call sites
// (tests included) enumerate them positionally.
pub fn write_authorized_key_toml(
    auth_dir: &Path,
    fingerprint: &str,
    public_key_b64: &str,
    scopes: &[String],
    label: &str,
    granted_by: &str,
    created_at: &str,
    terms: &GrantTerms,
    node_signing_key: &lillux::crypto::SigningKey,
    wildcard: WildcardPolicy,
) -> Result<std::path::PathBuf> {
    write_authorized_key_toml_for_subject(
        auth_dir,
        fingerprint,
        public_key_b64,
        scopes,
        label,
        granted_by,
        created_at,
        terms,
        node_signing_key,
        wildcard,
        AuthorizedKeySubject::LocalClient,
    )
}

/// Create a delegated local-client grant without replacing any incumbent.
///
/// Online delegation must not be able to alter the semantic class, site
/// constraint, scopes, or label of an already-authorized fingerprint. Class
/// conversion remains an explicit stopped-daemon operation through
/// `reconcile_authorized_key_toml_scopes`.
pub fn create_authorized_key_toml(
    auth_dir: &Path,
    fingerprint: &str,
    public_key_b64: &str,
    scopes: &[String],
    label: &str,
    granted_by: &str,
    created_at: &str,
    terms: &GrantTerms,
    node_signing_key: &lillux::crypto::SigningKey,
) -> Result<std::path::PathBuf> {
    let signed = render_authorized_key_toml_for_subject(
        fingerprint,
        public_key_b64,
        scopes,
        label,
        granted_by,
        created_at,
        terms,
        node_signing_key,
        WildcardPolicy::Reject,
        AuthorizedKeySubject::LocalClient,
    )?;
    let directory = lillux::PinnedDirectory::open_or_create(auth_dir)?;
    let _lock = directory.lock_exclusive()?;
    directory.ensure_path_binding()?;
    publish_authorized_key_bytes(&directory, fingerprint, signed.as_bytes(), Some(None))?;
    Ok(auth_dir.join(format!("{fingerprint}.toml")))
}

/// Write a node-signed grant for a remote RyeOS node. Unlike a normal client
/// grant, this binds the admitted signing key to the node's authenticated site
/// identity. The binding is consumed by remote execution admission; it never
/// comes from an execute request body or header.
pub fn write_authorized_remote_node_key_toml(
    auth_dir: &Path,
    fingerprint: &str,
    public_key_b64: &str,
    scopes: &[String],
    label: &str,
    granted_by: &str,
    created_at: &str,
    terms: &GrantTerms,
    origin_site_id: &str,
    node_signing_key: &lillux::crypto::SigningKey,
) -> Result<std::path::PathBuf> {
    create_authorized_key_toml_for_subject(
        auth_dir,
        fingerprint,
        public_key_b64,
        scopes,
        label,
        granted_by,
        created_at,
        terms,
        node_signing_key,
        AuthorizedKeySubject::RemoteNode { origin_site_id },
    )
}

/// Create a node-signed grant of any class without replacing an incumbent.
/// A remote subject's origin site must be canonical. Admission redeems a
/// token through this writer, so the class and origin come from the token.
pub fn create_authorized_key_toml_for_subject(
    auth_dir: &Path,
    fingerprint: &str,
    public_key_b64: &str,
    scopes: &[String],
    label: &str,
    granted_by: &str,
    created_at: &str,
    terms: &GrantTerms,
    node_signing_key: &lillux::crypto::SigningKey,
    subject: AuthorizedKeySubject<'_>,
) -> Result<std::path::PathBuf> {
    if let AuthorizedKeySubject::RemoteNode { origin_site_id }
    | AuthorizedKeySubject::RemotePrincipal { origin_site_id } = subject
    {
        validate_canonical_site_id(origin_site_id)
            .context("remote grant origin_site_id is not canonical")?;
    }
    let signed = render_authorized_key_toml_for_subject(
        fingerprint,
        public_key_b64,
        scopes,
        label,
        granted_by,
        created_at,
        terms,
        node_signing_key,
        WildcardPolicy::Reject,
        subject,
    )?;
    let directory = lillux::PinnedDirectory::open_or_create(auth_dir)?;
    let _lock = directory.lock_exclusive()?;
    directory.ensure_path_binding()?;
    publish_authorized_key_bytes(&directory, fingerprint, signed.as_bytes(), Some(None))?;
    Ok(auth_dir.join(format!("{fingerprint}.toml")))
}

fn write_authorized_key_toml_for_subject(
    auth_dir: &Path,
    fingerprint: &str,
    public_key_b64: &str,
    scopes: &[String],
    label: &str,
    granted_by: &str,
    created_at: &str,
    terms: &GrantTerms,
    node_signing_key: &lillux::crypto::SigningKey,
    wildcard: WildcardPolicy,
    subject: AuthorizedKeySubject<'_>,
) -> Result<std::path::PathBuf> {
    let signed = render_authorized_key_toml_for_subject(
        fingerprint,
        public_key_b64,
        scopes,
        label,
        granted_by,
        created_at,
        terms,
        node_signing_key,
        wildcard,
        subject,
    )?;
    let directory = lillux::PinnedDirectory::open_or_create(auth_dir)?;
    let _lock = directory.lock_exclusive()?;
    publish_authorized_key_bytes(&directory, fingerprint, signed.as_bytes(), None)?;
    Ok(auth_dir.join(format!("{fingerprint}.toml")))
}

fn render_authorized_key_toml_for_subject(
    fingerprint: &str,
    public_key_b64: &str,
    scopes: &[String],
    label: &str,
    granted_by: &str,
    created_at: &str,
    terms: &GrantTerms,
    node_signing_key: &lillux::crypto::SigningKey,
    wildcard: WildcardPolicy,
    subject: AuthorizedKeySubject<'_>,
) -> Result<String> {
    // Reject wildcard delegation unless the policy permits it.
    if wildcard == WildcardPolicy::Reject && scopes.iter().any(|s| s.contains('*')) {
        bail!(
            "wildcard scopes rejected. \
             Wildcard delegation is only permitted during operator bootstrap. \
             Specify explicit scopes instead."
        );
    }
    for scope in scopes {
        ryeos_runtime::authorizer::validate_scope_pattern(scope)
            .map_err(|error| anyhow::anyhow!("authorized-key scope is not canonical: {error}"))?;
    }
    reject_offline_scope_wildcards(scopes)?;
    if fingerprint.len() != 64
        || !fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("authorized-key fingerprint must be a lowercase SHA-256 digest");
    }
    let key_bytes = base64::engine::general_purpose::STANDARD
        .decode(public_key_b64)
        .context("decode authorized-key public key")?;
    let public_key = lillux::crypto::admit_key(
        PublicKey::from_raw(KeyAlgorithm::Ed25519, &key_bytes)
            .context("decode authorized-key Ed25519 public key")?,
        lillux::crypto::role::AUTHORIZED_KEY,
    )?;
    let computed_fingerprint = public_key.fingerprint().to_hex();
    if computed_fingerprint != fingerprint {
        bail!(
            "authorized-key fingerprint does not match its public key: declared {fingerprint}, computed {computed_fingerprint}"
        );
    }
    if granted_by.trim().is_empty() || created_at.trim().is_empty() {
        bail!("authorized-key audit fields must not be empty");
    }
    terms.authorized_by.validate()?;
    validate_offline_constraints(&terms.offline_constraints, scopes)?;

    let (principal_class, origin_site_id) = match subject {
        AuthorizedKeySubject::LocalClient => ("local_client", None),
        AuthorizedKeySubject::RemoteNode { origin_site_id } => {
            ("remote_node", Some(origin_site_id))
        }
        AuthorizedKeySubject::RemotePrincipal { origin_site_id } => {
            ("remote_principal", Some(origin_site_id))
        }
    };
    if terms.expires_at == GrantExpiry::Never
        && !(matches!(subject, AuthorizedKeySubject::LocalClient)
            && wildcard == WildcardPolicy::AllowBootstrap)
    {
        bail!("only the configured operator's grant may be written without an expiry");
    }
    let body = toml::to_string(&AuthorizedKeyGrantBody {
        schema_version: AUTHORIZED_KEY_SCHEMA_VERSION,
        principal_class,
        origin_site_id,
        fingerprint,
        public_key: format!("ed25519:{public_key_b64}"),
        scopes,
        label,
        granted_by,
        created_at,
        expires_at: terms.expires_at.to_grant_text(),
        authorized_by: &terms.authorized_by,
        offline_constraints: &terms.offline_constraints,
    })
    .context("serialize authorized-key grant")?;

    Ok(lillux::signature::sign_content(
        &body,
        node_signing_key,
        "#",
        None,
    ))
}

/// Sign a TOML record body with the node key: the body under one leading
/// `#` signature line, the envelope node-signed grant files use.
pub fn sign_node_toml(body: &str, node_identity: &NodeIdentity) -> String {
    lillux::signature::sign_content(body, node_identity.signing_key(), "#", None)
}

/// Verify a TOML record signed by [`sign_node_toml`] and return its body. An
/// unsigned record, one signed by any other key, and one whose body was
/// altered are all refused.
pub fn verify_node_signed_toml(raw: &str, node_identity: &NodeIdentity) -> Result<String> {
    verify_node_signed_toml_with_key(
        raw,
        node_identity.fingerprint(),
        node_identity.verifying_key(),
    )
}

/// [`verify_node_signed_toml`] for a reader that holds only the node's public
/// key and fingerprint, such as a backup verified away from its node.
pub fn verify_node_signed_toml_with_key(
    raw: &str,
    node_fingerprint: &str,
    node_key: &VerifyingKey,
) -> Result<String> {
    let (body, header) =
        lillux::signature::strip_canonical_signature_with_envelope(raw, "#", None, false)?;
    let header = header.ok_or_else(|| anyhow::anyhow!("unsigned record"))?;
    if header.signer_fingerprint != node_fingerprint {
        bail!("wrong signer");
    }
    if lillux::sha256_hex(body.as_bytes()) != header.content_hash {
        bail!("tampered record");
    }
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(&header.signature_b64)
        .context("record signature is not valid base64")?;
    PublicKey::from_ed25519(*node_key)
        .context("node key refused")?
        .verify(
            header.content_hash.as_bytes(),
            &KeySignature::from_bytes(&sig_bytes).context("signature verification failed")?,
        )
        .context("signature verification failed")?;
    Ok(body.to_string())
}

fn publish_authorized_key_bytes(
    directory: &lillux::PinnedDirectory,
    fingerprint: &str,
    signed: &[u8],
    expected_file_hash: Option<Option<&str>>,
) -> Result<()> {
    let name = format!("{fingerprint}.toml");
    let expected = directory.open_pinned_regular(std::ffi::OsStr::new(&name), false)?;
    let expected_state = expected
        .as_ref()
        .map(|file| {
            let observation = file.observation()?;
            let bytes = file.read_stable_bounded(&observation, 1024 * 1024)?;
            Ok::<_, anyhow::Error>((observation, bytes))
        })
        .transpose()?;
    match (expected_file_hash, expected_state.as_ref()) {
        (Some(None), Some(_)) => return Err(AuthorizedKeyCreateError::AlreadyExists.into()),
        (Some(Some(_)), None) => bail!("authorized-key grant disappeared during reconciliation"),
        (Some(Some(expected_hash)), Some((_, bytes)))
            if lillux::sha256_hex(bytes) != expected_hash =>
        {
            bail!("authorized-key grant changed during reconciliation")
        }
        _ => {}
    }
    let validation = expected_state.as_ref().map(|(observation, bytes)| {
        let observation = observation.clone();
        let bytes = bytes.clone();
        move |current: &lillux::PinnedRegularFile| {
            let current_observation = current.observation()?;
            if !current_observation.matches_quarantined_incumbent(&observation) {
                bail!("authorized-key grant metadata changed before publication");
            }
            if current.read_stable_bounded(&current_observation, 1024 * 1024)? != bytes {
                bail!("authorized-key grant bytes changed before publication");
            }
            Ok(())
        }
    });
    directory.ensure_path_binding()?;
    let result = match validation {
        Some(validate) => directory.replace_pinned_bytes_if_matches_atomic(
            std::ffi::OsStr::new(&name),
            expected.as_ref(),
            validate,
            signed,
            0o600,
        ),
        None => directory.replace_pinned_bytes_if_matches_atomic(
            std::ffi::OsStr::new(&name),
            None,
            |_| Ok(()),
            signed,
            0o600,
        ),
    };
    match result {
        Ok(()) => Ok(()),
        Err(error) if error.namespace_committed() => {
            tracing::warn!(%error, "authorized-key grant committed; retrying its durability barrier");
            directory.sync().map_err(|sync_error| {
                anyhow::anyhow!(
                    "authorized-key grant was committed, but durability remains uncertain after retrying the directory barrier; do not repeat the mutation blindly: {error}; {sync_error:#}"
                )
            })
        }
        Err(error) => Err(anyhow::anyhow!(error)),
    }
}

/// Reconcile and publish one client or node grant under a single pinned
/// directory lock. The requested subject is explicit so scope maintenance can
/// never accidentally convert a remote node into an operator (or vice versa).
/// Remote grants never accept wildcard scopes. The verified incumbent is the exact
/// compare-and-swap input, so concurrent merge operations cannot silently
/// lose scopes.
pub fn reconcile_authorized_key_toml_scopes_for_subject(
    auth_dir: &Path,
    fingerprint: &str,
    public_key_b64: &str,
    requested_scopes: &[String],
    label: &str,
    granted_by: &str,
    created_at: &str,
    terms: &GrantTerms,
    node_identity: &NodeIdentity,
    wildcard: WildcardPolicy,
    merge: bool,
    subject: AuthorizedKeySubject<'_>,
    allow_semantic_conversion: bool,
) -> Result<(std::path::PathBuf, Vec<String>, AuthorizedKeyTransition)> {
    let requested_origin_site_id = match subject {
        AuthorizedKeySubject::LocalClient => None,
        AuthorizedKeySubject::RemoteNode { origin_site_id } => Some(origin_site_id),
        AuthorizedKeySubject::RemotePrincipal { origin_site_id } => Some(origin_site_id),
    };
    if let Some(origin_site_id) = requested_origin_site_id {
        validate_canonical_site_id(origin_site_id)
            .context("remote authorized-key origin_site_id is not canonical")?;
        if wildcard != WildcardPolicy::Reject {
            bail!("remote grants require exact, non-wildcard scopes");
        }
    }
    let directory = lillux::PinnedDirectory::open_or_create(auth_dir)?;
    let _lock = directory.lock_exclusive()?;
    directory.ensure_path_binding()?;
    let existing = load_verified_authorized_key_from_directory(
        fingerprint,
        auth_dir,
        &directory,
        node_identity,
    )?;
    let requested_class = match subject {
        AuthorizedKeySubject::LocalClient => AuthorizedKeyPrincipalClass::LocalClient,
        AuthorizedKeySubject::RemoteNode { .. } => AuthorizedKeyPrincipalClass::RemoteNode,
        AuthorizedKeySubject::RemotePrincipal { .. } => {
            AuthorizedKeyPrincipalClass::RemotePrincipal
        }
    };
    if merge
        && let Some(existing) = existing.as_ref()
        && (existing.principal_class != requested_class
            || existing.configured_origin_site_id.as_deref() != requested_origin_site_id)
    {
        bail!(
            "cannot merge scopes while changing authorized-key principal class or origin site; rerun without --merge-scopes as an explicit stopped-daemon conversion"
        );
    }
    if let Some(existing) = existing.as_ref()
        && (existing.principal_class != requested_class
            || existing.configured_origin_site_id.as_deref() != requested_origin_site_id)
        && !allow_semantic_conversion
    {
        bail!(
            "authorized-key principal class or origin change requires explicit offline semantic-conversion authorization"
        );
    }
    let existing_scopes = existing
        .as_ref()
        .map(|grant| grant.scopes.as_slice())
        .unwrap_or(&[]);
    let mut final_scopes = if merge {
        existing_scopes.to_vec()
    } else {
        requested_scopes.to_vec()
    };
    if merge {
        for scope in requested_scopes {
            if !final_scopes.contains(scope) {
                final_scopes.push(scope.clone());
            }
        }
    }
    let dropped = existing_scopes
        .iter()
        .filter(|scope| !final_scopes.contains(scope))
        .cloned()
        .collect();
    let transition = AuthorizedKeyTransition {
        previous_principal_class: existing.as_ref().map(|grant| grant.principal_class),
        previous_origin_site_id: existing
            .as_ref()
            .and_then(|grant| grant.configured_origin_site_id.clone()),
        principal_class: requested_class,
        origin_site_id: requested_origin_site_id.map(str::to_owned),
    };
    // A merge keeps the incumbent's constraints and adds the requested ones;
    // a replacement carries exactly the requested ones.
    let mut final_terms = terms.clone();
    if merge && let Some(existing) = existing.as_ref() {
        let mut constraints = existing.offline_constraints.clone();
        for constraint in &terms.offline_constraints {
            if !constraints.contains(constraint) {
                constraints.push(constraint.clone());
            }
        }
        final_terms.offline_constraints = constraints;
    }
    let signed = render_authorized_key_toml_for_subject(
        fingerprint,
        public_key_b64,
        &final_scopes,
        label,
        granted_by,
        created_at,
        &final_terms,
        node_identity.signing_key(),
        wildcard,
        subject,
    )?;
    let expected_hash = existing
        .as_ref()
        .map(|grant| grant.source_file_hash.as_str());
    directory.ensure_path_binding()?;
    publish_authorized_key_bytes(
        &directory,
        fingerprint,
        signed.as_bytes(),
        Some(expected_hash),
    )?;
    Ok((
        auth_dir.join(format!("{fingerprint}.toml")),
        dropped,
        transition,
    ))
}

/// Convenience for callers whose contract selects only a local client or a
/// remote operator. Callers that can maintain a `remote_node` subject use
/// [`reconcile_authorized_key_toml_scopes_for_subject`] explicitly.
pub fn reconcile_authorized_key_toml_scopes(
    auth_dir: &Path,
    fingerprint: &str,
    public_key_b64: &str,
    requested_scopes: &[String],
    label: &str,
    granted_by: &str,
    created_at: &str,
    terms: &GrantTerms,
    node_identity: &NodeIdentity,
    wildcard: WildcardPolicy,
    merge: bool,
    remote_principal_origin_site_id: Option<&str>,
    allow_semantic_conversion: bool,
) -> Result<(std::path::PathBuf, Vec<String>, AuthorizedKeyTransition)> {
    let subject = match remote_principal_origin_site_id {
        Some(origin_site_id) => AuthorizedKeySubject::RemotePrincipal { origin_site_id },
        None => AuthorizedKeySubject::LocalClient,
    };
    reconcile_authorized_key_toml_scopes_for_subject(
        auth_dir,
        fingerprint,
        public_key_b64,
        requested_scopes,
        label,
        granted_by,
        created_at,
        terms,
        node_identity,
        wildcard,
        merge,
        subject,
        allow_semantic_conversion,
    )
}

/// A grant that was re-signed with a new expiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewedAuthorizedKey {
    /// Digest of the grant generation the renewal superseded.
    pub previous_grant_digest: String,
    /// Digest of the renewed grant file.
    pub grant_digest: String,
    pub previous_expires_at: GrantExpiry,
    pub expires_at: GrantExpiry,
    pub principal_class: AuthorizedKeyPrincipalClass,
    pub scopes: Vec<String>,
    pub label: String,
}

/// Re-sign one existing grant with new `terms` (a new expiry and the
/// renewer's provenance), keeping its key, class, origin, scopes, label,
/// granting authority and creation time. Only the principal that granted it
/// (`renewer`, as `fp:<hex>`) or the node operator (`renewer_is_operator`) may
/// renew: the grantee cannot extend its own grant. The configured operator's
/// grant never lapses and is not renewed. A lapsed grant can be renewed.
pub fn renew_authorized_key_toml(
    auth_dir: &Path,
    fingerprint: &str,
    renewer: &str,
    renewer_is_operator: bool,
    terms: &GrantTerms,
    node_identity: &NodeIdentity,
) -> Result<RenewedAuthorizedKey> {
    let directory = lillux::PinnedDirectory::open_or_create(auth_dir)?;
    let _lock = directory.lock_exclusive()?;
    directory.ensure_path_binding()?;
    let existing = load_verified_authorized_key_from_directory(
        fingerprint,
        auth_dir,
        &directory,
        node_identity,
    )?
    .ok_or_else(|| AuthorizedKeyRenewError::NotFound {
        fingerprint: fingerprint.to_owned(),
    })?;
    if existing.expires_at == GrantExpiry::Never {
        return Err(AuthorizedKeyRenewError::NeverExpires.into());
    }
    if !renewer_is_operator && !existing.was_granted_by(renewer) {
        return Err(AuthorizedKeyRenewError::NotGranterOrOperator {
            fingerprint: fingerprint.to_owned(),
        }
        .into());
    }
    let subject = match (
        existing.principal_class,
        existing.configured_origin_site_id.as_deref(),
    ) {
        (AuthorizedKeyPrincipalClass::LocalClient, _) => AuthorizedKeySubject::LocalClient,
        (AuthorizedKeyPrincipalClass::RemoteNode, Some(origin_site_id)) => {
            AuthorizedKeySubject::RemoteNode { origin_site_id }
        }
        (AuthorizedKeyPrincipalClass::RemotePrincipal, Some(origin_site_id)) => {
            AuthorizedKeySubject::RemotePrincipal { origin_site_id }
        }
        _ => bail!("a remote authorized-key grant lost its origin site"),
    };
    let public_key_b64 =
        base64::engine::general_purpose::STANDARD.encode(existing.public_key.as_bytes());
    // Renewal re-dates a grant; it never changes what the grant is
    // constrained to.
    let carried_terms = GrantTerms {
        offline_constraints: existing.offline_constraints.clone(),
        ..terms.clone()
    };
    let signed = render_authorized_key_toml_for_subject(
        fingerprint,
        &public_key_b64,
        &existing.scopes,
        &existing.owner,
        &existing.granted_by,
        &existing.created_at,
        &carried_terms,
        node_identity.signing_key(),
        WildcardPolicy::Reject,
        subject,
    )?;
    directory.ensure_path_binding()?;
    publish_authorized_key_bytes(
        &directory,
        fingerprint,
        signed.as_bytes(),
        Some(Some(existing.source_file_hash.as_str())),
    )?;
    Ok(RenewedAuthorizedKey {
        previous_grant_digest: existing.source_file_hash.clone(),
        grant_digest: lillux::sha256_hex(signed.as_bytes()),
        previous_expires_at: existing.expires_at,
        expires_at: terms.expires_at,
        principal_class: existing.principal_class,
        scopes: existing.scopes,
        label: existing.owner,
    })
}

/// A revocation this node refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthorizedKeyRevokeError {
    #[error(
        "no authorized-key grant exists for fingerprint {fingerprint}, and the revocation ledger \
         holds no tombstone for it; list grants with `ryeos doctor` and name the fingerprint \
         exactly"
    )]
    NotFound { fingerprint: String },
    #[error("only the principal that granted {fingerprint} or the node operator may revoke it")]
    NotGranterOrOperator { fingerprint: String },
    #[error(
        "the configured operator's grant is revoked only offline: stop the node and run \
         `ryeos node authorization revoke --fingerprint <fingerprint> --reason <reason>`"
    )]
    OperatorGrantIsOfflineOnly,
    #[error("a revocation needs a reason of 1 to {MAX_REVOCATION_REASON_BYTES} bytes")]
    BadReason,
}

impl AuthorizedKeyRevokeError {
    /// Stable machine-readable code of the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound { .. } => "grant_not_found",
            Self::NotGranterOrOperator { .. } => "grant_revocation_not_permitted",
            Self::OperatorGrantIsOfflineOnly => "grant_is_operator",
            Self::BadReason => "grant_revocation_reason_invalid",
        }
    }
}

/// One grant a revocation withdrew.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedAuthorizedKey {
    pub fingerprint: String,
    /// Digest of the revoked grant file; live work is found by it.
    pub grant_digest: String,
    pub revoked_at: String,
    pub revoked_by: String,
    pub reason: String,
    /// The grant file was already gone and its tombstone already written:
    /// this call only confirmed an earlier revocation.
    pub already_revoked: bool,
    /// Fingerprint of the key whose revocation cascaded to this grant.
    pub cascaded_from: Option<String>,
}

fn trimmed_reason(reason: &str) -> Result<&str> {
    let reason = reason.trim();
    if reason.is_empty() || reason.len() > MAX_REVOCATION_REASON_BYTES {
        return Err(AuthorizedKeyRevokeError::BadReason.into());
    }
    Ok(reason)
}

/// Revoke one grant: write its tombstone, then remove the grant file. A crash
/// between the two leaves a tombstoned grant that is already refused, and
/// rerunning finishes the removal. When the grant file is gone and the ledger
/// holds a tombstone for the fingerprint, the call returns that tombstone
/// as `already_revoked`; with neither it fails with
/// [`AuthorizedKeyRevokeError::NotFound`].
pub fn revoke_authorized_key(
    auth_dir: &Path,
    fingerprint: &str,
    reason: &str,
    revoked_by: &str,
    node_identity: &NodeIdentity,
) -> Result<RevokedAuthorizedKey> {
    let reason = trimmed_reason(reason)?;
    let revocations = crate::grant_revocation::revocations_dir(auth_dir);
    let not_found = || AuthorizedKeyRevokeError::NotFound {
        fingerprint: fingerprint.to_owned(),
    };
    let Some(directory) = lillux::PinnedDirectory::open(auth_dir)? else {
        return Err(not_found().into());
    };
    let _lock = directory.lock_exclusive()?;
    directory.ensure_path_binding()?;
    let Some(grant) = load_grant_ignoring_revocation(fingerprint, &directory, node_identity)?
    else {
        let earlier = crate::grant_revocation::inspect_tombstones(&revocations, node_identity)?
            .into_iter()
            .find_map(|entry| match entry.state {
                crate::grant_revocation::TombstoneState::Sound(tombstone)
                    if tombstone.fingerprint == fingerprint =>
                {
                    Some(*tombstone)
                }
                _ => None,
            })
            .ok_or_else(not_found)?;
        return Ok(RevokedAuthorizedKey {
            fingerprint: earlier.fingerprint,
            grant_digest: earlier.grant_digest,
            revoked_at: earlier.revoked_at,
            revoked_by: earlier.revoked_by,
            reason: earlier.reason,
            already_revoked: true,
            cascaded_from: None,
        });
    };
    let tombstone = crate::grant_revocation::write_tombstone(
        &revocations,
        fingerprint,
        &grant.source_file_hash,
        revoked_by,
        reason,
        node_identity,
    )?;
    let name = format!("{fingerprint}.toml");
    let file = directory
        .open_pinned_regular(std::ffi::OsStr::new(&name), false)?
        .ok_or_else(|| anyhow::anyhow!("authorized-key grant disappeared during revocation"))?;
    directory.remove_pinned_regular_if_same(&file)?;
    directory.sync()?;
    Ok(RevokedAuthorizedKey {
        fingerprint: tombstone.fingerprint,
        grant_digest: tombstone.grant_digest,
        revoked_at: tombstone.revoked_at,
        revoked_by: tombstone.revoked_by,
        reason: tombstone.reason,
        already_revoked: false,
        cascaded_from: None,
    })
}

/// One grant a cascading revocation will withdraw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedRevocation {
    pub fingerprint: String,
    /// Digest of the grant file on disk now; `None` when the grant is already
    /// gone (a rerun).
    pub grant_digest: Option<String>,
    /// The revoked key this grant is cascaded from; `None` for the target.
    pub cascaded_from: Option<String>,
}

/// The grants revoking `fingerprint` withdraws: the target first, then, unless
/// `keep_delegates`, every grant it (transitively) granted, in the order they
/// are found. Fingerprints in `protected` are never cascaded to. Reads only.
pub fn plan_revocation_cascade(
    auth_dir: &Path,
    fingerprint: &str,
    keep_delegates: bool,
    protected: &[String],
    node_identity: &NodeIdentity,
) -> Result<Vec<PlannedRevocation>> {
    let inspected = inspect_authorized_keys(auth_dir, node_identity)?;
    let digest_of = |fingerprint: &str| {
        inspected.iter().find_map(|entry| match &entry.state {
            GrantFileState::Current(grant) if grant.fingerprint == fingerprint => {
                Some(grant.source_file_hash.clone())
            }
            _ => None,
        })
    };
    let mut planned = vec![PlannedRevocation {
        fingerprint: fingerprint.to_owned(),
        grant_digest: digest_of(fingerprint),
        cascaded_from: None,
    }];
    if keep_delegates {
        return Ok(planned);
    }
    let mut frontier = vec![fingerprint.to_owned()];
    while let Some(granter) = frontier.pop() {
        for entry in &inspected {
            let GrantFileState::Current(grant) = &entry.state else {
                continue;
            };
            if !grant.was_granted_by(&granter)
                || protected.contains(&grant.fingerprint)
                || planned
                    .iter()
                    .any(|done| done.fingerprint == grant.fingerprint)
            {
                continue;
            }
            planned.push(PlannedRevocation {
                fingerprint: grant.fingerprint.clone(),
                grant_digest: Some(grant.source_file_hash.clone()),
                cascaded_from: Some(granter.clone()),
            });
            frontier.push(grant.fingerprint.clone());
        }
    }
    Ok(planned)
}

/// Revoke `fingerprint` and, unless `keep_delegates`, every grant it
/// (transitively) granted: delegation was bounded by the granter, so the
/// granter's revocation withdraws it. See [`plan_revocation_cascade`] for the
/// order and `protected`. Rerunning converges: delegates still on disk are
/// revoked even when the target was already revoked.
pub fn revoke_authorized_key_cascade(
    auth_dir: &Path,
    fingerprint: &str,
    reason: &str,
    revoked_by: &str,
    keep_delegates: bool,
    protected: &[String],
    node_identity: &NodeIdentity,
) -> Result<Vec<RevokedAuthorizedKey>> {
    let planned = plan_revocation_cascade(
        auth_dir,
        fingerprint,
        keep_delegates,
        protected,
        node_identity,
    )?;
    let mut revoked = Vec::with_capacity(planned.len());
    for step in planned {
        let stated: String = reason.trim().chars().take(512).collect();
        let reason = match &step.cascaded_from {
            None => reason.to_owned(),
            Some(granter) => format!("{stated} (delegate of revoked key {granter})"),
        };
        let mut receipt = revoke_authorized_key(
            auth_dir,
            &step.fingerprint,
            &reason,
            revoked_by,
            node_identity,
        )?;
        receipt.cascaded_from = step.cascaded_from;
        revoked.push(receipt);
    }
    Ok(revoked)
}

/// What reading one grant file found.
#[derive(Debug, Clone)]
pub enum GrantFileState {
    /// Signed by this node and current; it may still have lapsed.
    Current(Box<VerifiedAuthorizedKeyGrant>),
    /// Signed by this node but of a retired schema or class.
    Stale(AuthorizedKeyError),
    /// Unreadable, unsigned, tampered or malformed.
    Invalid(String),
}

#[derive(Debug, Clone)]
pub struct GrantFileInspection {
    /// The file name without its `.toml` suffix (a fingerprint when sound).
    pub name: String,
    pub state: GrantFileState,
}

/// Read every grant file in `auth_dir` and report what each is, without
/// judging expiry and without failing on the first bad file. The doctor uses
/// it to list lapsed, soon-lapsing, stale and invalid grants.
pub fn inspect_authorized_keys(
    auth_dir: &Path,
    node_identity: &NodeIdentity,
) -> Result<Vec<GrantFileInspection>> {
    let Some(directory) = lillux::PinnedDirectory::open(auth_dir)? else {
        return Ok(Vec::new());
    };
    let mut names = directory
        .entries_no_follow()?
        .into_iter()
        .map(|entry| entry.name.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    names.sort();
    let mut inspections = Vec::with_capacity(names.len());
    for file_name in names {
        let Some(name) = file_name.strip_suffix(".toml") else {
            inspections.push(GrantFileInspection {
                name: file_name.clone(),
                state: GrantFileState::Invalid(format!(
                    "`{file_name}` is not a `<fingerprint>.toml` grant file"
                )),
            });
            continue;
        };
        let state = match load_verified_authorized_key_from_directory(
            name,
            auth_dir,
            &directory,
            node_identity,
        ) {
            Ok(Some(grant)) => GrantFileState::Current(Box::new(grant)),
            Ok(None) => GrantFileState::Invalid("the grant file vanished while listing".into()),
            Err(error) => match error.downcast::<AuthorizedKeyError>() {
                Ok(stale) => GrantFileState::Stale(stale),
                Err(error) => GrantFileState::Invalid(format!("{error:#}")),
            },
        };
        inspections.push(GrantFileInspection {
            name: name.to_owned(),
            state,
        });
    }
    Ok(inspections)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A node root whose key file is sealed under a fresh supplied secret no
    /// process unlock holds, with the matching self-signed public identity,
    /// and the identity opened with that secret.
    fn sealed_node(seed: u8) -> (tempfile::TempDir, NodeIdentity) {
        let app_root = tempfile::tempdir().unwrap();
        let key_path = node_key_file_path(app_root.path());
        std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();
        let key = SigningKey::from_bytes(&[seed; 32]);
        let unlock = lillux::crypto::write_test_key_file(&key_path, &key, "node").unwrap();
        let opened = NodeIdentity::from_signing_key(
            lillux::crypto::load_signing_key_with(&key_path, &unlock).unwrap(),
        )
        .unwrap();
        opened
            .write_public_identity(&ryeos_engine::trust::node_public_identity_path(
                app_root.path(),
            ))
            .unwrap();
        (app_root, opened)
    }

    fn swap_key_file_header(app_root: &Path, other: &SigningKey) {
        swap_node_key_file_header_for_tests(app_root, &other.verifying_key());
    }

    /// Replace the node public identity with `other`'s self-signed one.
    fn swap_public_identity(app_root: &Path, other: &SigningKey) {
        NodeIdentity::from_signing_key(other.clone())
            .unwrap()
            .write_public_identity(&ryeos_engine::trust::node_public_identity_path(app_root))
            .unwrap();
    }

    fn refusal_code(error: &anyhow::Error) -> Option<&'static str> {
        NodeIdentityRefusal::find(error).map(NodeIdentityRefusal::code)
    }

    #[test]
    fn the_unopened_fingerprint_reads_a_locked_key_and_equals_the_opened_one() {
        let (app_root, opened) = sealed_node(31);
        // The key cannot be opened: no unlock material at all, or another
        // test's process unlock that opens none of its slots.
        let locked = NodeIdentity::load(&node_key_file_path(app_root.path())).unwrap_err();
        assert!(
            matches!(
                lillux::crypto::key_file::refusal_code(&locked),
                Some("key_file_locked" | "key_file_no_slot_opens")
            ),
            "{locked:#}"
        );
        assert_eq!(
            node_identity_fingerprint_unopened(app_root.path()).unwrap(),
            opened.fingerprint()
        );
        verify_opened_node_identity(app_root.path(), &opened).unwrap();
        require_opened_is_node_key_file(app_root.path(), &opened).unwrap();
        // No process holds this root's opened key, so the trust value is the
        // cross-checked unopened read: the same fingerprint.
        assert_eq!(
            node_fingerprint_for_trust(app_root.path()).unwrap(),
            opened.fingerprint()
        );
    }

    #[test]
    fn the_unopened_fingerprint_refuses_a_file_that_is_not_a_key_file() {
        let (app_root, _opened) = sealed_node(32);
        std::fs::write(
            node_key_file_path(app_root.path()),
            b"{\"not\": \"a key file\"}",
        )
        .unwrap();
        let refused = node_identity_fingerprint_unopened(app_root.path()).unwrap_err();
        assert_eq!(
            lillux::crypto::key_file::refusal_code(&refused),
            Some("key_file_malformed")
        );
    }

    #[test]
    fn a_header_only_swap_is_refused_unopened_and_at_daemon_start() {
        let (app_root, opened) = sealed_node(33);
        swap_key_file_header(app_root.path(), &SigningKey::from_bytes(&[34u8; 32]));
        let unopened = node_identity_fingerprint_unopened(app_root.path()).unwrap_err();
        assert_eq!(
            refusal_code(&unopened),
            Some(NODE_IDENTITY_MISMATCH),
            "{unopened:#}"
        );
        let for_trust = node_fingerprint_for_trust(app_root.path()).unwrap_err();
        assert_eq!(
            refusal_code(&for_trust),
            Some(NODE_IDENTITY_MISMATCH),
            "{for_trust:#}"
        );
        let start = verify_opened_node_identity(app_root.path(), &opened).unwrap_err();
        assert_eq!(
            refusal_code(&start),
            Some(NODE_IDENTITY_MISMATCH),
            "{start:#}"
        );
        let established = establish_opened_node_identity(app_root.path(), &opened).unwrap_err();
        assert_eq!(
            refusal_code(&established),
            Some(NODE_IDENTITY_MISMATCH),
            "{established:#}"
        );
        let signer = require_opened_is_node_key_file(app_root.path(), &opened).unwrap_err();
        assert_eq!(
            refusal_code(&signer),
            Some(NODE_IDENTITY_MISMATCH),
            "{signer:#}"
        );
    }

    #[test]
    fn a_header_and_public_identity_swap_agrees_unopened_but_is_refused_at_daemon_start() {
        let (app_root, opened) = sealed_node(35);
        let other = SigningKey::from_bytes(&[36u8; 32]);
        swap_key_file_header(app_root.path(), &other);
        swap_public_identity(app_root.path(), &other);
        // The two unopened sources agree, so the grant-nothing read passes
        // and names the other key ...
        let other_fingerprint = lillux::crypto::fingerprint(&other.verifying_key());
        assert_eq!(
            node_identity_fingerprint_unopened(app_root.path()).unwrap(),
            other_fingerprint
        );
        // ... but the opened key is not that key: the start refuses.
        let start = verify_opened_node_identity(app_root.path(), &opened).unwrap_err();
        assert_eq!(
            refusal_code(&start),
            Some(NODE_IDENTITY_MISMATCH),
            "{start:#}"
        );
        let established = establish_opened_node_identity(app_root.path(), &opened).unwrap_err();
        assert_eq!(
            refusal_code(&established),
            Some(NODE_IDENTITY_MISMATCH),
            "{established:#}"
        );
    }

    #[test]
    fn a_public_identity_whose_signature_does_not_verify_is_refused_typed() {
        let (app_root, _opened) = sealed_node(37);
        let path = ryeos_engine::trust::node_public_identity_path(app_root.path());
        let mut document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        document["created_at"] = serde_json::Value::String("2000-01-01T00:00:00Z".to_owned());
        std::fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
        let refused = node_identity_fingerprint_unopened(app_root.path()).unwrap_err();
        assert_eq!(
            refusal_code(&refused),
            Some(NODE_PUBLIC_IDENTITY_UNVERIFIED),
            "{refused:#}"
        );
        std::fs::remove_file(&path).unwrap();
        let absent = node_identity_fingerprint_unopened(app_root.path()).unwrap_err();
        assert_eq!(
            refusal_code(&absent),
            Some(NODE_PUBLIC_IDENTITY_UNVERIFIED),
            "{absent:#}"
        );
    }

    #[test]
    fn an_identity_only_swap_is_refused_unopened_and_at_daemon_start() {
        let (app_root, opened) = sealed_node(40);
        swap_public_identity(app_root.path(), &SigningKey::from_bytes(&[41u8; 32]));
        let unopened = node_identity_fingerprint_unopened(app_root.path()).unwrap_err();
        assert_eq!(
            refusal_code(&unopened),
            Some(NODE_IDENTITY_MISMATCH),
            "{unopened:#}"
        );
        let start = verify_opened_node_identity(app_root.path(), &opened).unwrap_err();
        assert_eq!(
            refusal_code(&start),
            Some(NODE_IDENTITY_MISMATCH),
            "{start:#}"
        );
        let established = establish_opened_node_identity(app_root.path(), &opened).unwrap_err();
        assert_eq!(
            refusal_code(&established),
            Some(NODE_IDENTITY_MISMATCH),
            "{established:#}"
        );
    }

    #[test]
    fn a_second_different_opened_key_for_one_root_is_refused() {
        let (app_root, first) = sealed_node(42);
        establish_opened_node_identity(app_root.path(), &first).unwrap();
        // The root's files now consistently name another key, which opens:
        // the process still refuses to hold a second key for the root.
        let key_path = node_key_file_path(app_root.path());
        std::fs::remove_file(&key_path).unwrap();
        let key = SigningKey::from_bytes(&[43u8; 32]);
        let unlock = lillux::crypto::write_test_key_file(&key_path, &key, "node").unwrap();
        let second = NodeIdentity::from_signing_key(
            lillux::crypto::load_signing_key_with(&key_path, &unlock).unwrap(),
        )
        .unwrap();
        swap_public_identity(app_root.path(), &key);
        verify_opened_node_identity(app_root.path(), &second).unwrap();
        let refused = establish_opened_node_identity(app_root.path(), &second).unwrap_err();
        assert_eq!(
            refusal_code(&refused),
            Some(NODE_IDENTITY_MISMATCH),
            "{refused:#}"
        );
        assert_eq!(
            node_fingerprint_for_trust(app_root.path()).unwrap(),
            first.fingerprint()
        );
    }

    #[test]
    fn an_established_opened_key_decides_trust_from_memory() {
        let (app_root, opened) = sealed_node(38);
        establish_opened_node_identity(app_root.path(), &opened).unwrap();
        // Establishing the same key again is idempotent.
        establish_opened_node_identity(app_root.path(), &opened).unwrap();
        // A later header swap changes nothing for this process: the trust
        // value is the opened key's, never a file read.
        swap_key_file_header(app_root.path(), &SigningKey::from_bytes(&[39u8; 32]));
        assert_eq!(
            node_fingerprint_for_trust(app_root.path()).unwrap(),
            opened.fingerprint()
        );
        // The grant-nothing read still sees the disagreement.
        let unopened = node_identity_fingerprint_unopened(app_root.path()).unwrap_err();
        assert_eq!(
            refusal_code(&unopened),
            Some(NODE_IDENTITY_MISMATCH),
            "{unopened:#}"
        );
    }

    #[test]
    fn offline_scope_wildcards_are_recognised_and_refused() {
        for scope in [
            "ryeos.offline.*",
            "ryeos.offline.node.*",
            "ryeos.offline.node.reset.*",
        ] {
            assert!(is_offline_scope_wildcard(scope), "{scope}");
            assert!(reject_offline_scope_wildcards(&[scope.to_owned()]).is_err());
        }
        for scope in [
            "ryeos.offline.node.allow-restart",
            "ryeos.execute.service.remote/*",
            "ryeos.*",
            "*",
        ] {
            assert!(!is_offline_scope_wildcard(scope), "{scope}");
            reject_offline_scope_wildcards(&[scope.to_owned()]).unwrap();
        }
    }

    #[test]
    fn a_grant_reaches_an_offline_scope_by_wildcard_only_when_none_names_it() {
        let scope = "ryeos.offline.node.allow-restart";
        let exact = vec![scope.to_owned()];
        let wildcard = vec!["*".to_owned()];
        let both = vec!["*".to_owned(), scope.to_owned()];
        assert!(!matches_only_by_wildcard(&exact, scope));
        assert!(matches_only_by_wildcard(&wildcard, scope));
        assert!(!matches_only_by_wildcard(&both, scope));
        assert!(!matches_only_by_wildcard(
            &["ryeos.execute.service.remote/run".to_owned()],
            scope
        ));
    }

    #[test]
    fn the_grant_writer_refuses_an_offline_wildcard_whatever_the_wildcard_policy() {
        let key = SigningKey::from_bytes(&[41; 32]);
        let node = NodeIdentity::from_signing_key(key).unwrap();
        let client = SigningKey::from_bytes(&[42; 32]);
        let fingerprint = lillux::signature::compute_fingerprint(&client.verifying_key());
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(client.verifying_key().as_bytes());
        let directory = tempfile::tempdir().unwrap();
        for wildcard in [WildcardPolicy::Reject, WildcardPolicy::AllowBootstrap] {
            let error = write_authorized_key_toml(
                directory.path(),
                &fingerprint,
                &encoded,
                &["ryeos.offline.*".to_owned()],
                "client",
                "test",
                "2026-01-01T00:00:00Z",
                &GrantTerms::for_tests(),
                node.signing_key(),
                wildcard,
            )
            .unwrap_err();
            assert!(format!("{error:#}").contains("wildcard"), "{error:#}");
        }
        write_authorized_key_toml(
            directory.path(),
            &fingerprint,
            &encoded,
            &["ryeos.offline.node.allow-restart".to_owned()],
            "client",
            "test",
            "2026-01-01T00:00:00Z",
            &GrantTerms::for_tests(),
            node.signing_key(),
            WildcardPolicy::Reject,
        )
        .unwrap();
    }

    #[test]
    fn public_identity_checks_key_and_existing_self_signature() {
        let key = SigningKey::from_bytes(&[27; 32]);
        let node = NodeIdentity::from_signing_key(key).unwrap();
        let mut document = node
            .build_public_identity_at("2026-09-10T00:00:00Z")
            .unwrap();
        assert_eq!(document.verified_fingerprint().unwrap(), node.fingerprint());
        document.principal_id = format!("fp:{}", "b".repeat(64));
        assert!(document.verified_fingerprint().is_err());
        document.principal_id = node.principal_id();
        document.created_at = "2026-09-11T00:00:00Z".to_owned();
        assert!(document.verified_fingerprint().is_err());
    }
    use lillux::crypto::SigningKey;
    use rand::rngs::OsRng;

    #[test]
    fn cloned_identity_retains_same_secret_allocation_and_redacted_debug() {
        let original = NodeIdentity::from_signing_key(test_signing_key()).unwrap();
        let clone = original.clone();
        assert!(std::ptr::eq(original.signing_key(), clone.signing_key()));
        assert_eq!(original.fingerprint(), clone.fingerprint());
        assert!(format!("{clone:?}").contains("<redacted>"));
        drop(original);
        let signature: Signature = clone.signing_key().sign(b"same original identity");
        clone
            .verifying_key()
            .verify_strict(b"same original identity", &signature)
            .unwrap();
    }

    fn test_signing_key() -> SigningKey {
        SigningKey::generate(&mut OsRng)
    }

    #[test]
    fn wildcard_rejected_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let key = test_signing_key();
        let vk = key.verifying_key();
        let fp = lillux::sha256_hex(vk.as_bytes());
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.as_bytes());

        let result = write_authorized_key_toml(
            dir.path(),
            &fp,
            &key_b64,
            &["*".to_string()],
            "test",
            "test-granter",
            "2026-01-01T00:00:00Z",
            &GrantTerms::for_tests(),
            &key,
            WildcardPolicy::Reject,
        );
        let err = result.expect_err("wildcard should be rejected");
        assert!(err.to_string().contains("wildcard scope"));
    }

    #[test]
    fn prefix_wildcard_rejected_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let key = test_signing_key();
        let vk = key.verifying_key();
        let fp = lillux::sha256_hex(vk.as_bytes());
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.as_bytes());

        let result = write_authorized_key_toml(
            dir.path(),
            &fp,
            &key_b64,
            &["ryeos.execute.service.*".to_string()],
            "test",
            "test-granter",
            "2026-01-01T00:00:00Z",
            &GrantTerms::for_tests(),
            &key,
            WildcardPolicy::Reject,
        );
        let err = result.expect_err("prefix wildcard should be rejected");
        assert!(err.to_string().contains("wildcard scope"));
    }

    #[test]
    fn wildcard_allowed_with_bootstrap_policy() {
        let dir = tempfile::tempdir().unwrap();
        let key = test_signing_key();
        let vk = key.verifying_key();
        let fp = lillux::sha256_hex(vk.as_bytes());
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.as_bytes());

        let result = write_authorized_key_toml(
            dir.path(),
            &fp,
            &key_b64,
            &["*".to_string()],
            "test",
            "test-granter",
            "2026-01-01T00:00:00Z",
            &GrantTerms::for_tests(),
            &key,
            WildcardPolicy::AllowBootstrap,
        );
        assert!(
            result.is_ok(),
            "wildcard should be allowed under AllowBootstrap"
        );
    }

    #[test]
    fn canonical_scopes_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let key = test_signing_key();
        let vk = key.verifying_key();
        let fp = lillux::sha256_hex(vk.as_bytes());
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.as_bytes());

        let result = write_authorized_key_toml(
            dir.path(),
            &fp,
            &key_b64,
            &[
                "ryeos.execute.service.remote/admin".to_string(),
                "ryeos.execute.service.bundle/install".to_string(),
            ],
            "test",
            "test-granter",
            "2026-01-01T00:00:00Z",
            &GrantTerms::for_tests(),
            &key,
            WildcardPolicy::Reject,
        );
        assert!(result.is_ok(), "canonical scopes should be accepted");
    }

    #[test]
    fn round_trip_toml_is_valid() {
        let dir = tempfile::tempdir().unwrap();
        let key = test_signing_key();
        let vk = key.verifying_key();
        let fp = lillux::sha256_hex(vk.as_bytes());
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.as_bytes());

        let path = write_authorized_key_toml(
            dir.path(),
            &fp,
            &key_b64,
            &["ryeos.execute.service.remote/admin".to_string()],
            "test-label",
            "test-granter",
            "2026-01-01T00:00:00Z",
            &GrantTerms::for_tests(),
            &key,
            WildcardPolicy::Reject,
        )
        .unwrap();

        // Read back the file and verify the content
        let content = std::fs::read_to_string(&path).unwrap();
        // Skip signature line, find the body
        let body: String = content
            .lines()
            .filter(|l| !l.starts_with("# ryeos:signed:"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(body.contains("schema_version = 3"));
        assert!(body.contains("principal_class = \"local_client\""));
        assert!(!body.contains("origin_site_id"));
        assert!(body.contains(&format!("fingerprint = \"{fp}\"")));
        assert!(body.contains("ryeos.execute.service.remote/admin"));
        assert!(body.contains("test-label"));
        assert!(body.contains("test-granter"));
    }

    #[test]
    fn canonical_site_ids_have_one_exact_grammar() {
        for valid in ["site:node-1", "site:region.nz_2", "site:A"] {
            validate_canonical_site_id(valid).unwrap();
        }
        for invalid in [
            "node-1",
            "site:",
            "site:two words",
            "site:slash/value",
            "site:unicode-λ",
            " site:node",
        ] {
            assert!(
                validate_canonical_site_id(invalid).is_err(),
                "accepted invalid site id {invalid:?}"
            );
        }
    }

    #[test]
    fn forwarding_origin_assertion_can_only_narrow_authenticated_authority() {
        validate_forwarding_origin_assertion(
            None,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        )
        .unwrap();
        validate_forwarding_origin_assertion(
            None,
            Some(AuthorizedKeyPrincipalClass::RemoteNode),
            Some("site:source"),
        )
        .unwrap();
        validate_forwarding_origin_assertion(
            Some("site:source"),
            Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
            Some("site:source"),
        )
        .unwrap();
        assert!(
            validate_forwarding_origin_assertion(
                None,
                Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
                Some("site:source")
            )
            .is_err()
        );
        assert!(
            validate_forwarding_origin_assertion(
                Some("site:source"),
                Some(AuthorizedKeyPrincipalClass::LocalClient),
                None
            )
            .is_err()
        );
        assert!(
            validate_forwarding_origin_assertion(
                Some("site:source"),
                Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
                Some("site:different")
            )
            .is_err()
        );
    }

    #[test]
    fn remote_principal_reconciliation_preserves_owner_and_origin() {
        let dir = tempfile::tempdir().unwrap();
        let node = NodeIdentity::from_signing_key(test_signing_key()).unwrap();
        let client = test_signing_key().verifying_key();
        let fingerprint = lillux::signature::compute_fingerprint(&client);
        let public_key = base64::engine::general_purpose::STANDARD.encode(client.as_bytes());

        let (path, dropped, transition) = reconcile_authorized_key_toml_scopes(
            dir.path(),
            &fingerprint,
            &public_key,
            &["ryeos.execute.service.remote/run".to_owned()],
            "configured operator",
            "test",
            "2026-01-01T00:00:00Z",
            &GrantTerms::for_tests(),
            &node,
            WildcardPolicy::Reject,
            false,
            Some("site:source"),
            false,
        )
        .unwrap();

        assert!(dropped.is_empty());
        assert_eq!(transition.previous_principal_class, None);
        assert_eq!(
            transition.principal_class,
            AuthorizedKeyPrincipalClass::RemotePrincipal
        );
        let content = std::fs::read_to_string(path).unwrap();
        assert!(content.contains("principal_class = \"remote_principal\""));
        assert!(content.contains("origin_site_id = \"site:source\""));
        let grant = load_verified_authorized_key(&fingerprint, dir.path(), &node)
            .unwrap()
            .unwrap();
        assert_eq!(
            lillux::signature::compute_fingerprint(&grant.public_key),
            fingerprint
        );
        assert_eq!(
            grant.principal_class,
            AuthorizedKeyPrincipalClass::RemotePrincipal
        );
        assert_eq!(
            grant.configured_origin_site_id.as_deref(),
            Some("site:source")
        );
    }

    #[test]
    fn remote_principal_reconciliation_rejects_invalid_origin_and_wildcard_mode() {
        let dir = tempfile::tempdir().unwrap();
        let node = NodeIdentity::from_signing_key(test_signing_key()).unwrap();
        let client = test_signing_key().verifying_key();
        let fingerprint = lillux::signature::compute_fingerprint(&client);
        let public_key = base64::engine::general_purpose::STANDARD.encode(client.as_bytes());
        let invoke = |origin, wildcard| {
            reconcile_authorized_key_toml_scopes(
                dir.path(),
                &fingerprint,
                &public_key,
                &["ryeos.execute.service.remote/run".to_owned()],
                "configured operator",
                "test",
                "2026-01-01T00:00:00Z",
                &GrantTerms::for_tests(),
                &node,
                wildcard,
                false,
                Some(origin),
                false,
            )
        };
        assert!(invoke("source", WildcardPolicy::Reject).is_err());
        assert!(invoke("site:source", WildcardPolicy::AllowBootstrap).is_err());
    }

    #[test]
    fn authorized_key_writer_uses_toml_escaping_for_audit_fields() {
        let dir = tempfile::tempdir().unwrap();
        let key = test_signing_key();
        let vk = key.verifying_key();
        let fp = lillux::sha256_hex(vk.as_bytes());
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.as_bytes());
        let path = write_authorized_key_toml(
            dir.path(),
            &fp,
            &key_b64,
            &["ryeos.execute.service.remote/admin".to_string()],
            "operator \"one\"",
            "bootstrap\\owner",
            "2026-01-01T00:00:00Z",
            &GrantTerms::for_tests(),
            &key,
            WildcardPolicy::Reject,
        )
        .unwrap();
        let content = std::fs::read_to_string(path).unwrap();
        let (_, body) = content.split_once('\n').unwrap();
        let parsed: toml::Value = toml::from_str(body).unwrap();
        assert_eq!(parsed["label"].as_str(), Some("operator \"one\""));
        assert_eq!(parsed["granted_by"].as_str(), Some("bootstrap\\owner"));
    }

    #[test]
    fn concurrent_authorized_key_merges_preserve_both_scope_sets() {
        let dir = tempfile::tempdir().unwrap();
        let node = std::sync::Arc::new(NodeIdentity::from_signing_key(test_signing_key()).unwrap());
        let client = test_signing_key().verifying_key();
        let fingerprint = lillux::signature::compute_fingerprint(&client);
        let public_key = base64::engine::general_purpose::STANDARD.encode(client.as_bytes());
        let mut joins = Vec::new();
        for scope in ["ryeos.execute.service.alpha", "ryeos.execute.service.beta"] {
            let directory = dir.path().to_path_buf();
            let node = std::sync::Arc::clone(&node);
            let fingerprint = fingerprint.clone();
            let public_key = public_key.clone();
            let scope = scope.to_owned();
            joins.push(std::thread::spawn(move || {
                reconcile_authorized_key_toml_scopes(
                    &directory,
                    &fingerprint,
                    &public_key,
                    &[scope],
                    "client",
                    "test",
                    "2026-01-01T00:00:00Z",
                    &GrantTerms::for_tests(),
                    &node,
                    WildcardPolicy::Reject,
                    true,
                    None,
                    false,
                )
                .unwrap();
            }));
        }
        for join in joins {
            join.join().unwrap();
        }
        let grant = load_verified_authorized_key(&fingerprint, dir.path(), &node)
            .unwrap()
            .unwrap();
        assert!(
            grant
                .scopes
                .contains(&"ryeos.execute.service.alpha".to_owned())
        );
        assert!(
            grant
                .scopes
                .contains(&"ryeos.execute.service.beta".to_owned())
        );
    }

    #[test]
    fn online_create_never_replaces_an_existing_remote_grant() {
        let dir = tempfile::tempdir().unwrap();
        let node_key = lillux::crypto::SigningKey::from_bytes(&[71_u8; 32]);
        let client_key = lillux::crypto::SigningKey::from_bytes(&[72_u8; 32]);
        let client = client_key.verifying_key();
        let fingerprint = lillux::signature::compute_fingerprint(&client);
        let public_key = base64::engine::general_purpose::STANDARD.encode(client.as_bytes());
        let path = write_authorized_remote_node_key_toml(
            dir.path(),
            &fingerprint,
            &public_key,
            &["ryeos.execute.service.remote/run".to_owned()],
            "remote node",
            "test",
            "2026-01-01T00:00:00Z",
            &GrantTerms::for_tests(),
            "site:source",
            &node_key,
        )
        .unwrap();
        let before = std::fs::read(&path).unwrap();

        let admission_error = write_authorized_remote_node_key_toml(
            dir.path(),
            &fingerprint,
            &public_key,
            &["ryeos.attest.request.forwarded-operator".to_owned()],
            "changed remote node",
            "new admission",
            "2026-01-02T00:00:00Z",
            &GrantTerms::for_tests(),
            "site:different",
            &node_key,
        )
        .expect_err("online admission must not replace an existing grant");
        assert!(matches!(
            admission_error.downcast_ref::<AuthorizedKeyCreateError>(),
            Some(AuthorizedKeyCreateError::AlreadyExists)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);

        let error = create_authorized_key_toml(
            dir.path(),
            &fingerprint,
            &public_key,
            &["ryeos.execute.service.identity/authorize-key".to_owned()],
            "reclassified",
            "remote caller",
            "2026-01-02T00:00:00Z",
            &GrantTerms::for_tests(),
            &node_key,
        )
        .expect_err("online creation must not replace a remote grant");
        assert!(matches!(
            error.downcast_ref::<AuthorizedKeyCreateError>(),
            Some(AuthorizedKeyCreateError::AlreadyExists)
        ));
        assert_eq!(std::fs::read(path).unwrap(), before);
    }

    #[test]
    fn scope_merge_cannot_change_principal_class_or_origin() {
        let dir = tempfile::tempdir().unwrap();
        let node_key = lillux::crypto::SigningKey::from_bytes(&[73_u8; 32]);
        let node = NodeIdentity::from_signing_key(node_key).unwrap();
        let client_key = lillux::crypto::SigningKey::from_bytes(&[74_u8; 32]);
        let client = client_key.verifying_key();
        let fingerprint = lillux::signature::compute_fingerprint(&client);
        let public_key = base64::engine::general_purpose::STANDARD.encode(client.as_bytes());
        reconcile_authorized_key_toml_scopes(
            dir.path(),
            &fingerprint,
            &public_key,
            &["ryeos.execute.service.remote/run".to_owned()],
            "operator",
            "offline",
            "2026-01-01T00:00:00Z",
            &GrantTerms::for_tests(),
            &node,
            WildcardPolicy::Reject,
            false,
            Some("site:source"),
            false,
        )
        .unwrap();

        let error = reconcile_authorized_key_toml_scopes(
            dir.path(),
            &fingerprint,
            &public_key,
            &["ryeos.execute.service.vault/list".to_owned()],
            "operator",
            "offline",
            "2026-01-02T00:00:00Z",
            &GrantTerms::for_tests(),
            &node,
            WildcardPolicy::Reject,
            true,
            None,
            true,
        )
        .expect_err("merge must not conceal a class conversion");
        assert!(error.to_string().contains("cannot merge scopes"));
        let grant = load_verified_authorized_key(&fingerprint, dir.path(), &node)
            .unwrap()
            .unwrap();
        assert_eq!(
            grant.principal_class,
            AuthorizedKeyPrincipalClass::RemotePrincipal
        );
        assert_eq!(
            grant.configured_origin_site_id.as_deref(),
            Some("site:source")
        );
    }

    // ── Grant lifetime, provenance and stale-schema refusals ────────────────

    struct GrantFixture {
        _dir: tempfile::TempDir,
        auth_dir: std::path::PathBuf,
        node: NodeIdentity,
        fingerprint: String,
        public_key: String,
    }

    fn grant_fixture() -> GrantFixture {
        let dir = tempfile::tempdir().unwrap();
        let node = NodeIdentity::from_signing_key(SigningKey::from_bytes(&[61; 32])).unwrap();
        let grantee = SigningKey::from_bytes(&[62; 32]);
        let fingerprint = lillux::signature::compute_fingerprint(&grantee.verifying_key());
        let public_key =
            base64::engine::general_purpose::STANDARD.encode(grantee.verifying_key().as_bytes());
        GrantFixture {
            auth_dir: dir.path().join("authorized_keys"),
            _dir: dir,
            node,
            fingerprint,
            public_key,
        }
    }

    fn granter_fingerprint() -> String {
        format!("fp:{}", "a".repeat(64))
    }

    fn terms_expiring(secs: u64) -> GrantTerms {
        GrantTerms {
            expires_at: GrantExpiry::At(secs),
            authorized_by: AuthorizedBy::principal_request(
                &granter_fingerprint(),
                Some("c".repeat(64)),
            ),
            offline_constraints: Vec::new(),
        }
    }

    const LINK_SCOPE: &str = "ryeos.offline.node.key.link";

    fn link_constraint(equals: &str) -> OfflineConstraint {
        OfflineConstraint {
            scope: LINK_SCOPE.to_owned(),
            argument: "/link/body/key".to_owned(),
            equals: equals.to_owned(),
            max_uses: 1,
            not_after: Some(1_900_000_000),
        }
    }

    fn issue_constrained(
        fx: &GrantFixture,
        scopes: &[String],
        constraints: Vec<OfflineConstraint>,
    ) -> Result<std::path::PathBuf> {
        create_authorized_key_toml(
            &fx.auth_dir,
            &fx.fingerprint,
            &fx.public_key,
            scopes,
            "grantee",
            &granter_fingerprint(),
            "2026-01-01T00:00:00Z",
            &GrantTerms {
                offline_constraints: constraints,
                ..terms_expiring(2_000_000_000)
            },
            fx.node.signing_key(),
        )
    }

    impl GrantFixture {
        fn issue(&self, terms: &GrantTerms) {
            create_authorized_key_toml(
                &self.auth_dir,
                &self.fingerprint,
                &self.public_key,
                &["ryeos.execute.service.vault/list".to_owned()],
                "grantee",
                &granter_fingerprint(),
                "2026-01-01T00:00:00Z",
                terms,
                self.node.signing_key(),
            )
            .unwrap();
        }

        fn write_raw(&self, body: &str) {
            std::fs::create_dir_all(&self.auth_dir).unwrap();
            let signed = lillux::signature::sign_content(body, self.node.signing_key(), "#", None);
            std::fs::write(
                self.auth_dir.join(format!("{}.toml", self.fingerprint)),
                signed,
            )
            .unwrap();
        }

        fn operator_terms(&self) -> GrantTerms {
            GrantTerms::operator(AuthorizedBy::principal_request(&self.fingerprint, None))
        }

        fn write_operator_grant(&self) {
            write_authorized_key_toml(
                &self.auth_dir,
                &self.fingerprint,
                &self.public_key,
                &["*".to_owned()],
                "operator",
                &self.fingerprint,
                "2026-01-01T00:00:00Z",
                &self.operator_terms(),
                self.node.signing_key(),
                WildcardPolicy::AllowBootstrap,
            )
            .unwrap();
        }
    }

    #[test]
    fn grant_records_expiry_and_authorized_by() {
        let fx = grant_fixture();
        fx.issue(&terms_expiring(2_000_000_000));
        let grant = load_verified_authorized_key_at(&fx.fingerprint, &fx.auth_dir, &fx.node, 10)
            .unwrap()
            .unwrap();
        assert_eq!(grant.expires_at, GrantExpiry::At(2_000_000_000));
        assert_eq!(grant.authorized_by.principal, granter_fingerprint());
        assert_eq!(
            grant.authorized_by.request_digest.as_deref(),
            Some("c".repeat(64).as_str())
        );
    }

    #[test]
    fn expired_grant_is_typed_expired_and_only_the_unjudged_loader_reads_it() {
        let fx = grant_fixture();
        fx.issue(&terms_expiring(1_000));
        let error = load_verified_authorized_key_at(&fx.fingerprint, &fx.auth_dir, &fx.node, 1_000)
            .unwrap_err();
        let typed = error.downcast_ref::<AuthorizedKeyError>().unwrap();
        assert_eq!(typed.code(), "grant_expired");
        assert!(matches!(typed, AuthorizedKeyError::Expired { .. }));
        assert!(typed.to_string().contains("renew"), "{typed}");
        // One second earlier it still authenticates.
        load_verified_authorized_key_at(&fx.fingerprint, &fx.auth_dir, &fx.node, 999)
            .unwrap()
            .unwrap();
        let unjudged =
            load_verified_authorized_key_unjudged(&fx.fingerprint, &fx.auth_dir, &fx.node)
                .unwrap()
                .unwrap();
        assert!(unjudged.ensure_unexpired(1_000).is_err());
    }

    #[test]
    fn never_is_written_only_for_the_bootstrap_local_client_grant() {
        let fx = grant_fixture();
        let never = fx.operator_terms();
        let error = write_authorized_key_toml(
            &fx.auth_dir,
            &fx.fingerprint,
            &fx.public_key,
            &["ryeos.execute.service.vault/list".to_owned()],
            "grantee",
            "test",
            "2026-01-01T00:00:00Z",
            &never,
            fx.node.signing_key(),
            WildcardPolicy::Reject,
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("without an expiry"),
            "{error:#}"
        );
        let error = write_authorized_remote_node_key_toml(
            &fx.auth_dir,
            &fx.fingerprint,
            &fx.public_key,
            &["ryeos.execute.service.vault/list".to_owned()],
            "node",
            "test",
            "2026-01-01T00:00:00Z",
            &never,
            "site:source",
            fx.node.signing_key(),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("without an expiry"),
            "{error:#}"
        );
        fx.write_operator_grant();
        let grant = load_verified_authorized_key_unjudged(&fx.fingerprint, &fx.auth_dir, &fx.node)
            .unwrap()
            .unwrap();
        assert_eq!(grant.expires_at, GrantExpiry::Never);
        assert!(grant.ensure_unexpired(u64::MAX).is_ok());
    }

    #[test]
    fn label_is_not_identity() {
        let fx = grant_fixture();
        let other = SigningKey::from_bytes(&[63; 32]);
        let other_fp = lillux::signature::compute_fingerprint(&other.verifying_key());
        let other_key =
            base64::engine::general_purpose::STANDARD.encode(other.verifying_key().as_bytes());
        for (fp, key) in [(&fx.fingerprint, &fx.public_key), (&other_fp, &other_key)] {
            create_authorized_key_toml(
                &fx.auth_dir,
                fp,
                key,
                &["ryeos.execute.service.vault/list".to_owned()],
                "shared label",
                &granter_fingerprint(),
                "2026-01-01T00:00:00Z",
                &terms_expiring(4_000_000_000),
                fx.node.signing_key(),
            )
            .unwrap();
        }
        let first = load_verified_authorized_key_unjudged(&fx.fingerprint, &fx.auth_dir, &fx.node)
            .unwrap()
            .unwrap();
        let second = load_verified_authorized_key_unjudged(&other_fp, &fx.auth_dir, &fx.node)
            .unwrap()
            .unwrap();
        assert_eq!(first.owner, second.owner);
        assert_ne!(first.fingerprint, second.fingerprint);
        assert_ne!(first.public_key, second.public_key);
        assert_eq!(
            cross_node_principal_display(&first.fingerprint, Some("site:a")),
            format!("fp:{}@site:a", first.fingerprint.trim_start_matches("fp:"))
        );
    }

    #[test]
    fn a_schema_2_grant_is_refused_as_stale_naming_the_cure() {
        let fx = grant_fixture();
        fx.write_raw(&format!(
            "schema_version = 2\nprincipal_class = \"local_client\"\nfingerprint = \"{}\"\n\
             public_key = \"ed25519:{}\"\nscopes = [\"ryeos.execute.service.vault/list\"]\n\
             label = \"old\"\ngranted_by = \"test\"\ncreated_at = \"2026-01-01T00:00:00Z\"\n",
            fx.fingerprint, fx.public_key
        ));
        let error =
            load_verified_authorized_key(&fx.fingerprint, &fx.auth_dir, &fx.node).unwrap_err();
        let typed = error.downcast_ref::<AuthorizedKeyError>().unwrap();
        assert_eq!(typed.code(), "grant_schema_stale");
        assert!(
            matches!(
                typed,
                AuthorizedKeyError::StaleSchema {
                    seen: 2,
                    admitted: 3,
                    ..
                }
            ),
            "{typed}"
        );
        assert!(typed.to_string().contains("re-issue"), "{typed}");
    }

    #[test]
    fn a_remote_operator_grant_is_refused_as_a_stale_class_naming_re_admission() {
        let fx = grant_fixture();
        fx.write_raw(&format!(
            "schema_version = 2\nprincipal_class = \"remote_operator\"\n\
             origin_site_id = \"site:source\"\nfingerprint = \"{}\"\n\
             public_key = \"ed25519:{}\"\nscopes = [\"ryeos.execute.service.vault/list\"]\n\
             label = \"old\"\ngranted_by = \"test\"\ncreated_at = \"2026-01-01T00:00:00Z\"\n",
            fx.fingerprint, fx.public_key
        ));
        let error =
            load_verified_authorized_key(&fx.fingerprint, &fx.auth_dir, &fx.node).unwrap_err();
        let typed = error.downcast_ref::<AuthorizedKeyError>().unwrap();
        assert_eq!(typed.code(), "grant_class_stale");
        assert!(typed.to_string().contains("re-admit"), "{typed}");
        let inspected = inspect_authorized_keys(&fx.auth_dir, &fx.node).unwrap();
        assert!(matches!(
            inspected[0].state,
            GrantFileState::Stale(AuthorizedKeyError::StaleClass { .. })
        ));
    }

    #[test]
    fn renewal_by_the_granter_resigns_with_a_new_expiry() {
        let fx = grant_fixture();
        fx.issue(&terms_expiring(1_000));
        let renewer = AuthorizedBy::principal_request(&granter_fingerprint(), Some("d".repeat(64)));
        let renewed = renew_authorized_key_toml(
            &fx.auth_dir,
            &fx.fingerprint,
            &granter_fingerprint(),
            false,
            &GrantTerms {
                expires_at: GrantExpiry::At(5_000),
                authorized_by: renewer,
                offline_constraints: Vec::new(),
            },
            &fx.node,
        )
        .unwrap();
        assert_eq!(renewed.previous_expires_at, GrantExpiry::At(1_000));
        let grant = load_verified_authorized_key_at(&fx.fingerprint, &fx.auth_dir, &fx.node, 2_000)
            .unwrap()
            .unwrap();
        assert_eq!(grant.expires_at, GrantExpiry::At(5_000));
        assert_eq!(grant.granted_by, granter_fingerprint());
        assert_eq!(grant.created_at, "2026-01-01T00:00:00Z");
        assert_eq!(grant.scopes, ["ryeos.execute.service.vault/list"]);
        assert_eq!(
            grant.authorized_by.request_digest.as_deref(),
            Some("d".repeat(64).as_str())
        );
    }

    #[test]
    fn an_offline_constraint_round_trips_through_issue_and_load() {
        let fx = grant_fixture();
        let constraint = link_constraint(&format!("fp:{}", "b".repeat(64)));
        issue_constrained(&fx, &[LINK_SCOPE.to_owned()], vec![constraint.clone()]).unwrap();
        let grant = load_verified_authorized_key(&fx.fingerprint, &fx.auth_dir, &fx.node)
            .unwrap()
            .unwrap();
        assert_eq!(grant.offline_constraints, [constraint]);
    }

    #[test]
    fn a_grant_without_constraints_writes_no_constraint_table() {
        let fx = grant_fixture();
        let path = issue_constrained(&fx, &[LINK_SCOPE.to_owned()], Vec::new()).unwrap();
        assert!(
            !std::fs::read_to_string(path)
                .unwrap()
                .contains("offline_constraints")
        );
        let grant = load_verified_authorized_key(&fx.fingerprint, &fx.auth_dir, &fx.node)
            .unwrap()
            .unwrap();
        assert!(grant.offline_constraints.is_empty());
    }

    #[test]
    fn malformed_offline_constraints_are_refused_at_issue() {
        let fx = grant_fixture();
        let scopes = [LINK_SCOPE.to_owned()];
        let good = link_constraint("fp:x");
        let cases = [
            OfflineConstraint {
                scope: "ryeos.execute.service.vault/list".to_owned(),
                ..good.clone()
            },
            OfflineConstraint {
                scope: "ryeos.offline.node.*".to_owned(),
                ..good.clone()
            },
            OfflineConstraint {
                scope: "ryeos.offline.node.allow-restart".to_owned(),
                ..good.clone()
            },
            OfflineConstraint {
                argument: "link/body/key".to_owned(),
                ..good.clone()
            },
            OfflineConstraint {
                argument: "/a~2".to_owned(),
                ..good.clone()
            },
            OfflineConstraint {
                max_uses: 0,
                ..good.clone()
            },
        ];
        for case in cases {
            assert!(
                issue_constrained(&fx, &scopes, vec![case.clone()]).is_err(),
                "{case:?}"
            );
        }
        assert!(issue_constrained(&fx, &scopes, vec![good.clone(), good]).is_err());
        assert!(!grant_path(&fx).exists());
    }

    #[test]
    fn renewal_keeps_the_offline_constraints() {
        let fx = grant_fixture();
        let constraint = link_constraint(&format!("fp:{}", "b".repeat(64)));
        issue_constrained(&fx, &[LINK_SCOPE.to_owned()], vec![constraint.clone()]).unwrap();
        let issued = load_verified_authorized_key(&fx.fingerprint, &fx.auth_dir, &fx.node)
            .unwrap()
            .unwrap();
        renew_authorized_key_toml(
            &fx.auth_dir,
            &fx.fingerprint,
            &granter_fingerprint(),
            false,
            &terms_expiring(2_100_000_000),
            &fx.node,
        )
        .unwrap();
        let grant = load_verified_authorized_key(&fx.fingerprint, &fx.auth_dir, &fx.node)
            .unwrap()
            .unwrap();
        assert_eq!(grant.expires_at, GrantExpiry::At(2_100_000_000));
        assert_eq!(grant.offline_constraints, [constraint]);
        // The signed issue time a single-use ceiling counts from is carried
        // through renewal, so a renewed grant has the ceiling it had before.
        assert_eq!(grant.created_at, issued.created_at);
    }

    #[test]
    fn renewal_is_refused_for_the_grantee_and_allowed_for_the_operator() {
        let fx = grant_fixture();
        fx.issue(&terms_expiring(1_000));
        let new_terms = terms_expiring(5_000);
        let grantee_principal = format!("fp:{}", fx.fingerprint);
        let error = renew_authorized_key_toml(
            &fx.auth_dir,
            &fx.fingerprint,
            &grantee_principal,
            false,
            &new_terms,
            &fx.node,
        )
        .unwrap_err();
        let typed = error.downcast_ref::<AuthorizedKeyRenewError>().unwrap();
        assert_eq!(typed.code(), "grant_renewal_not_permitted");
        let stranger = format!("fp:{}", "e".repeat(64));
        assert!(
            renew_authorized_key_toml(
                &fx.auth_dir,
                &fx.fingerprint,
                &stranger,
                false,
                &new_terms,
                &fx.node,
            )
            .is_err()
        );
        renew_authorized_key_toml(
            &fx.auth_dir,
            &fx.fingerprint,
            &stranger,
            true,
            &new_terms,
            &fx.node,
        )
        .unwrap();
    }

    #[test]
    fn the_operator_grant_is_not_renewed_and_a_missing_grant_is_not_found() {
        let fx = grant_fixture();
        let error = renew_authorized_key_toml(
            &fx.auth_dir,
            &fx.fingerprint,
            &granter_fingerprint(),
            true,
            &terms_expiring(5_000),
            &fx.node,
        )
        .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<AuthorizedKeyRenewError>()
                .unwrap()
                .code(),
            "grant_not_found"
        );
        fx.write_operator_grant();
        let error = renew_authorized_key_toml(
            &fx.auth_dir,
            &fx.fingerprint,
            &format!("fp:{}", fx.fingerprint),
            true,
            &terms_expiring(5_000),
            &fx.node,
        )
        .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<AuthorizedKeyRenewError>()
                .unwrap()
                .code(),
            "grant_never_expires"
        );
    }

    #[test]
    fn grant_expiry_text_round_trips_and_refuses_other_spellings() {
        for expiry in [GrantExpiry::Never, GrantExpiry::At(1_800_000_000)] {
            assert_eq!(
                GrantExpiry::from_grant_text(&expiry.to_grant_text()).unwrap(),
                expiry
            );
        }
        for text in [
            "",
            "tomorrow",
            "2026-01-01",
            "2026-01-01T00:00:00+13:00",
            "Never",
        ] {
            assert!(GrantExpiry::from_grant_text(text).is_err(), "{text}");
        }
    }

    #[test]
    fn authorized_by_requires_a_fingerprint_principal_and_a_hex_digest() {
        AuthorizedBy::principal_request(&"a".repeat(64), None)
            .validate()
            .unwrap();
        assert!(
            AuthorizedBy {
                principal: "operator".to_owned(),
                request_digest: None
            }
            .validate()
            .is_err()
        );
        assert!(
            AuthorizedBy::principal_request(&"a".repeat(64), Some("xyz".to_owned()))
                .validate()
                .is_err()
        );
    }

    // ── Revocation ──────────────────────────────────────────────────────────

    fn grant_path(fx: &GrantFixture) -> std::path::PathBuf {
        fx.auth_dir.join(format!("{}.toml", fx.fingerprint))
    }

    fn revoke(fx: &GrantFixture, reason: &str) -> Result<RevokedAuthorizedKey> {
        revoke_authorized_key(
            &fx.auth_dir,
            &fx.fingerprint,
            reason,
            &granter_fingerprint(),
            &fx.node,
        )
    }

    #[test]
    fn restored_revoked_grant_is_refused() {
        let fx = grant_fixture();
        fx.issue(&terms_expiring(2_000_000_000));
        let saved = std::fs::read(grant_path(&fx)).unwrap();
        let receipt = revoke(&fx, "laptop lost").unwrap();
        assert!(!receipt.already_revoked);
        assert!(!grant_path(&fx).exists());
        assert!(
            load_verified_authorized_key(&fx.fingerprint, &fx.auth_dir, &fx.node)
                .unwrap()
                .is_none()
        );
        std::fs::write(grant_path(&fx), saved).unwrap();
        let error =
            load_verified_authorized_key(&fx.fingerprint, &fx.auth_dir, &fx.node).unwrap_err();
        let typed = error.downcast_ref::<AuthorizedKeyError>().unwrap();
        assert_eq!(typed.code(), "grant_revoked");
        assert!(typed.to_string().contains("laptop lost"), "{typed}");
        assert!(typed.to_string().contains("authorize-client"), "{typed}");
        assert!(
            load_verified_authorized_key_unjudged(&fx.fingerprint, &fx.auth_dir, &fx.node).is_err(),
            "the unjudged loader refuses a revoked grant too"
        );
    }

    #[test]
    fn regrant_after_revoke_is_a_new_generation() {
        let fx = grant_fixture();
        fx.issue(&terms_expiring(2_000_000_000));
        let first = load_verified_authorized_key(&fx.fingerprint, &fx.auth_dir, &fx.node)
            .unwrap()
            .unwrap()
            .source_file_hash;
        revoke(&fx, "rotated").unwrap();
        fx.issue(&terms_expiring(2_000_000_001));
        let second = load_verified_authorized_key(&fx.fingerprint, &fx.auth_dir, &fx.node)
            .unwrap()
            .expect("a fresh grant authenticates")
            .source_file_hash;
        assert_ne!(first, second);
    }

    #[test]
    fn tombstone_written_before_grant_removed() {
        let fx = grant_fixture();
        fx.issue(&terms_expiring(2_000_000_000));
        // Simulate a crash after the tombstone and before the removal.
        let digest = lillux::sha256_hex(&std::fs::read(grant_path(&fx)).unwrap());
        crate::grant_revocation::write_tombstone(
            &crate::grant_revocation::revocations_dir(&fx.auth_dir),
            &fx.fingerprint,
            &digest,
            &granter_fingerprint(),
            "half done",
            &fx.node,
        )
        .unwrap();
        assert!(grant_path(&fx).exists());
        let error =
            load_verified_authorized_key(&fx.fingerprint, &fx.auth_dir, &fx.node).unwrap_err();
        assert_eq!(
            error.downcast_ref::<AuthorizedKeyError>().unwrap().code(),
            "grant_revoked",
            "a tombstoned grant is refused before its file is removed"
        );
        // Rerunning finishes the removal and keeps the first tombstone.
        let receipt = revoke(&fx, "second attempt").unwrap();
        assert_eq!(receipt.reason, "half done");
        assert!(!grant_path(&fx).exists());
    }

    #[test]
    fn revoke_converges_on_rerun_and_names_an_unknown_fingerprint() {
        let fx = grant_fixture();
        fx.issue(&terms_expiring(2_000_000_000));
        let first = revoke(&fx, "compromised").unwrap();
        let again = revoke(&fx, "compromised").unwrap();
        assert!(again.already_revoked);
        assert_eq!(again.grant_digest, first.grant_digest);
        let other = revoke_authorized_key(
            &fx.auth_dir,
            &"f".repeat(64),
            "x",
            &granter_fingerprint(),
            &fx.node,
        )
        .unwrap_err();
        assert_eq!(
            other
                .downcast_ref::<AuthorizedKeyRevokeError>()
                .unwrap()
                .code(),
            "grant_not_found"
        );
        let blank = revoke(&fx, "  ").unwrap_err();
        assert_eq!(
            blank
                .downcast_ref::<AuthorizedKeyRevokeError>()
                .unwrap()
                .code(),
            "grant_revocation_reason_invalid"
        );
    }

    #[test]
    fn cascade_revokes_delegates_transitively_and_honours_keep_and_protected() {
        let fx = grant_fixture();
        let issue_for = |seed: u8, granted_by: &str| {
            let key = SigningKey::from_bytes(&[seed; 32]);
            let fingerprint = lillux::signature::compute_fingerprint(&key.verifying_key());
            create_authorized_key_toml(
                &fx.auth_dir,
                &fingerprint,
                &base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes()),
                &["ryeos.execute.service.vault/list".to_owned()],
                "delegate",
                granted_by,
                "2026-01-01T00:00:00Z",
                &terms_expiring(2_000_000_000),
                fx.node.signing_key(),
            )
            .unwrap();
            fingerprint
        };
        fx.issue(&terms_expiring(2_000_000_000));
        let child = issue_for(71, &format!("fp:{}", fx.fingerprint));
        let grandchild = issue_for(72, &format!("fp:{child}"));
        let kept = issue_for(73, &format!("fp:{}", fx.fingerprint));
        let unrelated = issue_for(74, &granter_fingerprint());
        let receipts = revoke_authorized_key_cascade(
            &fx.auth_dir,
            &fx.fingerprint,
            "compromised",
            &granter_fingerprint(),
            false,
            std::slice::from_ref(&kept),
            &fx.node,
        )
        .unwrap();
        let revoked: Vec<&str> = receipts.iter().map(|r| r.fingerprint.as_str()).collect();
        assert_eq!(revoked[0], fx.fingerprint);
        assert!(revoked.contains(&child.as_str()));
        assert!(revoked.contains(&grandchild.as_str()));
        assert!(!revoked.contains(&kept.as_str()), "protected stays");
        assert!(!revoked.contains(&unrelated.as_str()), "unrelated stays");
        let cascaded = receipts
            .iter()
            .find(|r| r.fingerprint == grandchild)
            .unwrap();
        assert_eq!(cascaded.cascaded_from.as_deref(), Some(child.as_str()));

        let fx2 = grant_fixture();
        fx2.issue(&terms_expiring(2_000_000_000));
        let receipts = revoke_authorized_key_cascade(
            &fx2.auth_dir,
            &fx2.fingerprint,
            "rotated",
            &granter_fingerprint(),
            true,
            &[],
            &fx2.node,
        )
        .unwrap();
        assert_eq!(receipts.len(), 1);
    }
}
