use std::path::Path;

use anyhow::{Context, Result, bail};
use base64::Engine;
use lillux::crypto::{Ed25519SigningKey, KeySignature, PublicKey};
use serde::{Deserialize, Serialize};

pub use crate::grant_body::{
    GrantCapability, GrantCondition, GrantContent, GrantFieldError, GrantScope, Issuance,
    IssueKind, PrincipalId,
};

/// Load the current node fingerprint through its single canonical key owner.
pub fn node_identity_fingerprint(app_root: &Path) -> Result<String> {
    let key_path = app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("identity")
        .join("private_key.pem");
    let identity = NodeIdentity::load(&key_path).with_context(|| {
        format!(
            "load node identity for node-owned command registration policy from {}",
            key_path.display()
        )
    })?;
    Ok(identity.fingerprint().to_string())
}

/// The node's fingerprint and public key, from its single canonical key owner.
pub fn node_identity_key(app_root: &Path) -> Result<(String, PublicKey)> {
    let key_path = app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("identity")
        .join("private_key.pem");
    let identity = NodeIdentity::load(&key_path)
        .with_context(|| format!("load node identity from {}", key_path.display()))?;
    Ok((
        identity.fingerprint().to_string(),
        identity.verifying_key().clone(),
    ))
}

#[derive(Clone)]
pub struct NodeIdentity {
    // Immutable identity handles share the original secret allocation.
    signing_key: std::sync::Arc<Ed25519SigningKey>,
    verifying_key: PublicKey,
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
    /// The node's label, when it has one. Absent or a valid name, never
    /// `null`, so one document has one encoding. It is under the
    /// self-signature, so a verifier cannot be handed one with it stripped.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::node_name::deserialize_present_name"
    )]
    pub node_name: Option<String>,
    #[serde(rename = "_signature")]
    pub signature: SignatureDoc,
}

/// The bytes a public identity document's self-signature covers. `node_name`
/// is part of them only when the document has one, so a document without a
/// name verifies as it always did.
fn public_identity_payload(
    kind: &str,
    principal_id: &str,
    signing_key: &str,
    created_at: &str,
    node_name: Option<&str>,
) -> Result<Vec<u8>> {
    let mut body = serde_json::json!({
        "kind": kind, "principal_id": principal_id,
        "signing_key": signing_key, "created_at": created_at,
    });
    if let Some(name) = node_name {
        body["node_name"] = serde_json::Value::String(name.to_owned());
    }
    Ok(lillux::canonical_json(&body)?.into_bytes())
}

impl PublicIdentityDoc {
    /// Verify the public document against its actual key, not its editable
    /// principal-id text. This proves the self-signature, not possession by a
    /// running process; live node authentication remains a separate boundary.
    pub fn verified_fingerprint(&self) -> Result<String> {
        Ok(self.verified_key()?.0)
    }

    /// [`Self::verified_fingerprint`] with the verifying key it proved.
    pub fn verified_key(&self) -> Result<(String, PublicKey)> {
        if self.kind != "identity/v1" {
            bail!("public node identity has an unsupported kind");
        }
        // The refusal is the typed RoleKeyRefusal itself.
        let public = lillux::crypto::admit_tagged(&self.signing_key, lillux::crypto::role::NODE)?;
        let key = public.clone();
        let fingerprint = public.fingerprint().to_hex();
        let principal = format!("fp:{fingerprint}");
        if self.principal_id != principal || self.signature.signer != principal {
            bail!("public node identity does not name its actual signing key");
        }
        let signature = KeySignature::from_base64(&self.signature.sig)
            .context("invalid public node identity self-signature")?;
        // Exactly the existing authoring contract in build_public_identity_at;
        // do not introduce a second signature envelope for host supervision.
        if let Some(name) = &self.node_name {
            crate::node_name::validate_node_name(name)?;
        }
        let payload = public_identity_payload(
            &self.kind,
            &self.principal_id,
            &self.signing_key,
            &self.created_at,
            self.node_name.as_deref(),
        )?;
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
    pub fn from_signing_key(signing_key: Ed25519SigningKey) -> Result<Self> {
        let verifying_key = signing_key.public_key();
        let fingerprint = lillux::sha256_hex(verifying_key.raw_bytes());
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
        self.write_named_public_identity_at(path, now, None)
    }

    /// Like [`Self::write_public_identity_at`], with the node's name when it
    /// has one. The name is checked here and signed with the document.
    pub fn write_named_public_identity_at(
        &self,
        path: &Path,
        now: &str,
        node_name: Option<&str>,
    ) -> Result<()> {
        let doc = self.build_public_identity_at(now, now, node_name)?;
        self.publish_public_identity(path, &doc)
    }

    /// Write the document at `path` afresh, carrying over the name the
    /// document already there has, so signing a node's identity again (a
    /// repeated first run) never drops the name its owner chose. A missing
    /// or unreadable document carries no name.
    ///
    /// A document already there that verifies against this identity's own key
    /// is the one to keep: it is left as it is, so a repeated first run (and a
    /// bare one that only lists what it would do) writes nothing.
    pub fn write_public_identity_keeping_name(&self, path: &Path) -> Result<()> {
        let current = Self::load_public_identity(path).ok();
        if current.as_ref().is_some_and(|doc| {
            doc.verified_fingerprint()
                .is_ok_and(|fp| fp == self.fingerprint)
        }) {
            return Ok(());
        }
        let name = current.and_then(|doc| doc.node_name);
        self.write_named_public_identity_at(path, &lillux::time::iso8601_now(), name.as_deref())
    }

    /// Re-sign the document at `path` with `node_name`, keeping its
    /// `created_at`. The document there must already verify against this
    /// identity's own key, so a rename never adopts another node's document.
    /// Returns the name it carried before.
    pub fn write_renamed_public_identity(
        &self,
        path: &Path,
        node_name: &str,
    ) -> Result<Option<String>> {
        let current = Self::load_public_identity(path)?;
        let fingerprint = current.verified_fingerprint()?;
        anyhow::ensure!(
            fingerprint == self.fingerprint,
            "the public identity document at {} belongs to another key",
            path.display()
        );
        let doc = self.build_public_identity_at(
            &current.created_at,
            &lillux::time::iso8601_now(),
            Some(node_name),
        )?;
        self.publish_public_identity(path, &doc)?;
        Ok(current.node_name)
    }

    fn publish_public_identity(&self, path: &Path, doc: &PublicIdentityDoc) -> Result<()> {
        let json = serde_json::to_vec_pretty(doc)?;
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

    fn build_public_identity_at(
        &self,
        created_at: &str,
        signed_at: &str,
        node_name: Option<&str>,
    ) -> Result<PublicIdentityDoc> {
        if let Some(name) = node_name {
            crate::node_name::validate_node_name(name)?;
        }
        let principal_id = format!("fp:{}", self.fingerprint);
        let signing_key_str = format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(self.verifying_key.raw_bytes())
        );
        let payload = public_identity_payload(
            "identity/v1",
            &principal_id,
            &signing_key_str,
            created_at,
            node_name,
        )?;
        let signature = self.signing_key.sign(&payload);
        Ok(PublicIdentityDoc {
            kind: "identity/v1".to_string(),
            principal_id,
            signing_key: signing_key_str,
            created_at: created_at.to_string(),
            node_name: node_name.map(str::to_owned),
            signature: SignatureDoc {
                signer: format!("fp:{}", self.fingerprint),
                sig: base64::engine::general_purpose::STANDARD.encode(signature.as_bytes()),
                signed_at: signed_at.to_string(),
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

    pub fn verifying_key(&self) -> &PublicKey {
        &self.verifying_key
    }

    pub fn signing_key(&self) -> &Ed25519SigningKey {
        &self.signing_key
    }

    pub fn verify_hash(&self, hash_hex: &str, signature: &[u8]) -> Result<()> {
        let key = &self.verifying_key;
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

/// Schema of the node-signed grant body. Version 4 names the identity that
/// holds the grant, its roles, its direct capabilities with their scope, its
/// conditions and how it was issued; the explicit no-expiry is `none`.
pub const AUTHORIZED_KEY_SCHEMA_VERSION: u32 = 4;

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

/// Refuse every scope under the offline-operation prefix. A delegation uses
/// this: offline scopes are grant-only and are never lent.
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

/// The name the shipped `offline-operations/submit` item declares for the
/// stop's capability. Fixtures and the guard that ties them to the item use
/// it; no admission decision reads it, because each judges by what the item
/// declares.
pub const OFFLINE_STOP_SCOPE: &str = "ryeos.execute.service.offline-operations/stop";

/// Whether `scopes` hold `capability` by the one authorizer's exact rule: only
/// an entry that names it meets it, never a wildcard. A capability a service
/// item declares must be named is judged by this call wherever the grant is not
/// the gate's own (a forwarding node's grant, what a delegation lends), so the
/// origin and the remote refuse the same requests.
pub fn holds_named_capability(scopes: &[String], capability: &str) -> bool {
    use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
    Authorizer::new()
        .check_thread(
            &ryeos_runtime::grant_check::ThreadCaps::from_minted(scopes),
            &AuthorizationPolicy::require_all_exact(&[capability]),
        )
        .is_ok()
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

/// Validate the one wire spelling accepted for authenticated ryeos site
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

pub use crate::grant_file::*;

#[cfg(test)]
#[path = "identity_node_name_tests.rs"]
mod node_name_tests;

#[cfg(test)]
#[path = "identity_grant_end_tests.rs"]
mod grant_end_tests;

#[cfg(test)]
#[path = "identity_grant_fields_tests.rs"]
mod grant_fields_tests;

#[cfg(test)]
mod tests {
    use super::*;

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
        let key = Ed25519SigningKey::from_seed(&[41; 32]);
        let node = NodeIdentity::from_signing_key(key).unwrap();
        let client = Ed25519SigningKey::from_seed(&[42; 32]);
        let fingerprint = lillux::signature::compute_fingerprint(&client.public_key());
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(client.public_key().raw_bytes());
        let directory = tempfile::tempdir().unwrap();
        for wildcard in [WildcardPolicy::Reject, WildcardPolicy::AllowBootstrap] {
            let error = write_authorized_key_toml(
                directory.path(),
                &fingerprint,
                &encoded,
                &crate::grant_body::GrantContent::for_tests(
                    "client",
                    &["ryeos.offline.*".to_owned()],
                ),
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
            &crate::grant_body::GrantContent::for_tests(
                "client",
                &["ryeos.offline.node.allow-restart".to_owned()],
            ),
            "2026-01-01T00:00:00Z",
            &GrantTerms::for_tests(),
            node.signing_key(),
            WildcardPolicy::Reject,
        )
        .unwrap();
    }

    #[test]
    fn uppercase_authorized_key_fingerprint_is_refused() {
        let node = NodeIdentity::from_signing_key(Ed25519SigningKey::from_seed(&[26; 32])).unwrap();
        let client = Ed25519SigningKey::from_seed(&[42; 32]);
        let fingerprint = lillux::signature::compute_fingerprint(&client.public_key());
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(client.public_key().raw_bytes());
        let directory = tempfile::tempdir().unwrap();
        let error = write_authorized_key_toml(
            directory.path(),
            &fingerprint.to_ascii_uppercase(),
            &encoded,
            &crate::grant_body::GrantContent::for_tests(
                "client",
                &["ryeos.execute.service.remote/run".to_owned()],
            ),
            "2026-01-01T00:00:00Z",
            &GrantTerms::for_tests(),
            node.signing_key(),
            WildcardPolicy::Reject,
        )
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("authorized-key fingerprint must be a lowercase SHA-256 digest"),
            "{message}"
        );
        assert!(message.contains("64 lowercase hex"), "{message}");
    }

    #[test]
    fn public_identity_checks_key_and_existing_self_signature() {
        let key = Ed25519SigningKey::from_seed(&[27; 32]);
        let node = NodeIdentity::from_signing_key(key).unwrap();
        let mut document = node
            .build_public_identity_at("2026-09-10T00:00:00Z", "2026-09-10T00:00:00Z", None)
            .unwrap();
        assert_eq!(document.verified_fingerprint().unwrap(), node.fingerprint());
        document.principal_id = format!("fp:{}", "b".repeat(64));
        assert!(document.verified_fingerprint().is_err());
        document.principal_id = node.principal_id();
        document.created_at = "2026-09-11T00:00:00Z".to_owned();
        assert!(document.verified_fingerprint().is_err());
    }
    use lillux::crypto::Ed25519SigningKey;

    #[test]
    fn cloned_identity_retains_same_secret_allocation_and_redacted_debug() {
        let original = NodeIdentity::from_signing_key(test_signing_key()).unwrap();
        let clone = original.clone();
        assert!(std::ptr::eq(original.signing_key(), clone.signing_key()));
        assert_eq!(original.fingerprint(), clone.fingerprint());
        assert!(format!("{clone:?}").contains("<redacted>"));
        drop(original);
        let signature = clone.signing_key().sign(b"same original identity");
        clone
            .verifying_key()
            .verify(b"same original identity", &signature)
            .unwrap();
    }

    fn test_signing_key() -> Ed25519SigningKey {
        Ed25519SigningKey::generate()
    }

    #[test]
    fn wildcard_rejected_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let key = test_signing_key();
        let vk = key.public_key();
        let fp = lillux::sha256_hex(vk.raw_bytes());
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.raw_bytes());

        let result = write_authorized_key_toml(
            dir.path(),
            &fp,
            &key_b64,
            &crate::grant_body::GrantContent::for_tests("test", &["*".to_string()]),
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
        let vk = key.public_key();
        let fp = lillux::sha256_hex(vk.raw_bytes());
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.raw_bytes());

        let result = write_authorized_key_toml(
            dir.path(),
            &fp,
            &key_b64,
            &crate::grant_body::GrantContent::for_tests(
                "test",
                &["ryeos.execute.service.*".to_string()],
            ),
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
        let vk = key.public_key();
        let fp = lillux::sha256_hex(vk.raw_bytes());
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.raw_bytes());

        let result = write_authorized_key_toml(
            dir.path(),
            &fp,
            &key_b64,
            &crate::grant_body::GrantContent::for_tests("test", &["*".to_string()]),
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
        let vk = key.public_key();
        let fp = lillux::sha256_hex(vk.raw_bytes());
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.raw_bytes());

        let result = write_authorized_key_toml(
            dir.path(),
            &fp,
            &key_b64,
            &crate::grant_body::GrantContent::for_tests(
                "test",
                &[
                    "ryeos.execute.service.remote/admin".to_string(),
                    "ryeos.execute.service.bundle/install".to_string(),
                ],
            ),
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
        let vk = key.public_key();
        let fp = lillux::sha256_hex(vk.raw_bytes());
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.raw_bytes());

        let path = write_authorized_key_toml(
            dir.path(),
            &fp,
            &key_b64,
            &crate::grant_body::GrantContent::for_tests(
                "test-label",
                &["ryeos.execute.service.remote/admin".to_string()],
            ),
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
        assert!(body.contains("schema_version = 4"));
        assert!(body.contains("principal_class = \"local_client\""));
        assert!(!body.contains("origin_site_id"));
        assert!(body.contains(&format!("fingerprint = \"{fp}\"")));
        assert!(body.contains("ryeos.execute.service.remote/admin"));
        assert!(body.contains("test-label"));
        assert!(body.contains("[issued]"));
        assert!(body.contains("kind = \"admission\""));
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
        let client = test_signing_key().public_key();
        let fingerprint = lillux::signature::compute_fingerprint(&client);
        let public_key = base64::engine::general_purpose::STANDARD.encode(client.raw_bytes());

        let (path, dropped, transition) = reconcile_authorized_key_toml_scopes(
            dir.path(),
            &fingerprint,
            &public_key,
            &crate::grant_body::GrantContent::for_tests(
                "configured operator",
                &["ryeos.execute.service.remote/run".to_owned()],
            ),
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
        let client = test_signing_key().public_key();
        let fingerprint = lillux::signature::compute_fingerprint(&client);
        let public_key = base64::engine::general_purpose::STANDARD.encode(client.raw_bytes());
        let invoke = |origin, wildcard| {
            reconcile_authorized_key_toml_scopes(
                dir.path(),
                &fingerprint,
                &public_key,
                &crate::grant_body::GrantContent::for_tests(
                    "configured operator",
                    &["ryeos.execute.service.remote/run".to_owned()],
                ),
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
        let vk = key.public_key();
        let fp = lillux::sha256_hex(vk.raw_bytes());
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.raw_bytes());
        let path = write_authorized_key_toml(
            dir.path(),
            &fp,
            &key_b64,
            &crate::grant_body::GrantContent::for_tests(
                "operator \"one\"",
                &["ryeos.execute.service.remote/admin".to_string()],
            ),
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
        assert_eq!(parsed["issued"]["kind"].as_str(), Some("admission"));
    }

    #[test]
    fn concurrent_authorized_key_merges_preserve_both_scope_sets() {
        let dir = tempfile::tempdir().unwrap();
        let node = std::sync::Arc::new(NodeIdentity::from_signing_key(test_signing_key()).unwrap());
        let client = test_signing_key().public_key();
        let fingerprint = lillux::signature::compute_fingerprint(&client);
        let public_key = base64::engine::general_purpose::STANDARD.encode(client.raw_bytes());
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
                    &crate::grant_body::GrantContent::for_tests("client", &[scope]),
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
                .gate_scopes()
                .contains(&"ryeos.execute.service.alpha".to_owned())
        );
        assert!(
            grant
                .gate_scopes()
                .contains(&"ryeos.execute.service.beta".to_owned())
        );
    }

    #[test]
    fn online_create_never_replaces_an_existing_remote_grant() {
        let dir = tempfile::tempdir().unwrap();
        let node_key = lillux::crypto::Ed25519SigningKey::from_seed(&[71_u8; 32]);
        let client_key = lillux::crypto::Ed25519SigningKey::from_seed(&[72_u8; 32]);
        let client = client_key.public_key();
        let fingerprint = lillux::signature::compute_fingerprint(&client);
        let public_key = base64::engine::general_purpose::STANDARD.encode(client.raw_bytes());
        let path = write_authorized_remote_node_key_toml(
            dir.path(),
            &fingerprint,
            &public_key,
            &crate::grant_body::GrantContent::for_tests(
                "remote node",
                &["ryeos.execute.service.remote/run".to_owned()],
            ),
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
            &crate::grant_body::GrantContent::for_tests(
                "changed remote node",
                &["ryeos.attest.request.forwarded-operator".to_owned()],
            ),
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
            &crate::grant_body::GrantContent::for_tests(
                "reclassified",
                &["ryeos.execute.service.identity/authorize-key".to_owned()],
            ),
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
        let node_key = lillux::crypto::Ed25519SigningKey::from_seed(&[73_u8; 32]);
        let node = NodeIdentity::from_signing_key(node_key).unwrap();
        let client_key = lillux::crypto::Ed25519SigningKey::from_seed(&[74_u8; 32]);
        let client = client_key.public_key();
        let fingerprint = lillux::signature::compute_fingerprint(&client);
        let public_key = base64::engine::general_purpose::STANDARD.encode(client.raw_bytes());
        reconcile_authorized_key_toml_scopes(
            dir.path(),
            &fingerprint,
            &public_key,
            &crate::grant_body::GrantContent::for_tests(
                "operator",
                &["ryeos.execute.service.remote/run".to_owned()],
            ),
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
            &crate::grant_body::GrantContent::for_tests(
                "operator",
                &["ryeos.execute.service.vault/list".to_owned()],
            ),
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

    #[test]
    fn a_passed_on_grant_naming_a_role_is_refused_at_write() {
        let fixture = grant_fixture();
        let mut content = crate::grant_body::GrantContent::for_tests(
            "grantee",
            &["ryeos.execute.service.vault/list".to_owned()],
        );
        content.roles = vec!["full".to_owned()];
        let error = create_authorized_key_toml(
            &fixture.auth_dir,
            &fixture.fingerprint,
            &fixture.public_key,
            &content,
            "2026-01-01T00:00:00Z",
            &terms_expiring(4_102_444_800),
            fixture.node.signing_key(),
        )
        .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<AuthorizedKeyError>()
                .map(AuthorizedKeyError::code),
            Some("issue_role_not_passable"),
            "{error:#}"
        );
        // The same content admitted rather than passed on may name the role.
        create_authorized_key_toml(
            &fixture.auth_dir,
            &fixture.fingerprint,
            &fixture.public_key,
            &content,
            "2026-01-01T00:00:00Z",
            &GrantTerms {
                issued: Issuance::admission(crate::grant_body::test_identity(), "token"),
                ..terms_expiring(4_102_444_800)
            },
            fixture.node.signing_key(),
        )
        .unwrap();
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
        let node = NodeIdentity::from_signing_key(Ed25519SigningKey::from_seed(&[61; 32])).unwrap();
        let grantee = Ed25519SigningKey::from_seed(&[62; 32]);
        let fingerprint = lillux::signature::compute_fingerprint(&grantee.public_key());
        let public_key =
            base64::engine::general_purpose::STANDARD.encode(grantee.public_key().raw_bytes());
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
            issued: Issuance::passed_on(crate::grant_body::test_identity(), &granter_fingerprint()),
        }
    }

    impl GrantFixture {
        fn issue(&self, terms: &GrantTerms) {
            create_authorized_key_toml(
                &self.auth_dir,
                &self.fingerprint,
                &self.public_key,
                &crate::grant_body::GrantContent::for_tests(
                    "grantee",
                    &["ryeos.execute.service.vault/list".to_owned()],
                ),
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
            GrantTerms {
                expires_at: GrantExpiry::None,
                authorized_by: AuthorizedBy::principal_request(&self.fingerprint, None),
                issued: Issuance::genesis(crate::grant_body::test_identity()),
            }
        }

        fn write_operator_grant(&self) {
            write_authorized_key_toml(
                &self.auth_dir,
                &self.fingerprint,
                &self.public_key,
                &crate::grant_body::GrantContent::for_tests("operator", &["*".to_owned()]),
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
            &crate::grant_body::GrantContent::for_tests(
                "grantee",
                &["ryeos.execute.service.vault/list".to_owned()],
            ),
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
            &crate::grant_body::GrantContent::for_tests(
                "node",
                &["ryeos.execute.service.vault/list".to_owned()],
            ),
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
        assert_eq!(grant.expires_at, GrantExpiry::None);
        assert!(grant.ensure_unexpired(u64::MAX).is_ok());
    }

    #[test]
    fn label_is_not_identity() {
        let fx = grant_fixture();
        let other = Ed25519SigningKey::from_seed(&[63; 32]);
        let other_fp = lillux::signature::compute_fingerprint(&other.public_key());
        let other_key =
            base64::engine::general_purpose::STANDARD.encode(other.public_key().raw_bytes());
        for (fp, key) in [(&fx.fingerprint, &fx.public_key), (&other_fp, &other_key)] {
            create_authorized_key_toml(
                &fx.auth_dir,
                fp,
                key,
                &crate::grant_body::GrantContent::for_tests(
                    "shared label",
                    &["ryeos.execute.service.vault/list".to_owned()],
                ),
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
        assert_eq!(first.label(), second.label());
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
                    admitted: 4,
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
                issued: Issuance::passed_on(crate::grant_body::test_identity(), &"e".repeat(64)),
            },
            &fx.node,
        )
        .unwrap();
        assert_eq!(renewed.previous_expires_at, GrantExpiry::At(1_000));
        let grant = load_verified_authorized_key_at(&fx.fingerprint, &fx.auth_dir, &fx.node, 2_000)
            .unwrap()
            .unwrap();
        assert_eq!(grant.expires_at, GrantExpiry::At(5_000));
        assert!(grant.was_granted_by(&granter_fingerprint()));
        assert_eq!(grant.created_at, "2026-01-01T00:00:00Z");
        assert_eq!(grant.gate_scopes(), ["ryeos.execute.service.vault/list"]);
        assert_eq!(
            grant.authorized_by.request_digest.as_deref(),
            Some("d".repeat(64).as_str())
        );
    }

    /// A grant issued while grants could be narrowed to one request's
    /// arguments still carries an `offline_constraints` table. It is refused
    /// typed, naming the re-issue, and listed as stale.
    #[test]
    fn a_grant_carrying_offline_constraints_is_refused_as_retired() {
        let fx = grant_fixture();
        fx.write_raw(&format!(
            "schema_version = {AUTHORIZED_KEY_SCHEMA_VERSION}\nprincipal_class = \"local_client\"\n\
             fingerprint = \"{}\"\npublic_key = \"ed25519:{}\"\n\
             scopes = [\"ryeos.offline.node.allow-restart\"]\nlabel = \"old\"\n\
             granted_by = \"test\"\ncreated_at = \"2026-01-01T00:00:00Z\"\n\
             expires_at = \"2100-01-01T00:00:00Z\"\n\
             [authorized_by]\nprincipal = \"{}\"\n\
             [[offline_constraints]]\nscope = \"ryeos.offline.node.allow-restart\"\n\
             argument = \"/x\"\nequals = \"y\"\nmax_uses = 1\n",
            fx.fingerprint,
            fx.public_key,
            granter_fingerprint()
        ));
        let error =
            load_verified_authorized_key(&fx.fingerprint, &fx.auth_dir, &fx.node).unwrap_err();
        let typed = error.downcast_ref::<AuthorizedKeyError>().unwrap();
        assert_eq!(typed.code(), "grant_constraints_retired");
        assert!(typed.to_string().contains("authorize-client"), "{typed}");
        let inspected = inspect_authorized_keys(&fx.auth_dir, &fx.node).unwrap();
        assert!(matches!(
            inspected[0].state,
            GrantFileState::Stale(AuthorizedKeyError::StaleConstraints { .. })
        ));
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
        for expiry in [GrantExpiry::None, GrantExpiry::At(1_800_000_000)] {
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
            "never",
            "None",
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
            None,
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
            let key = Ed25519SigningKey::from_seed(&[seed; 32]);
            let fingerprint = lillux::signature::compute_fingerprint(&key.public_key());
            create_authorized_key_toml(
                &fx.auth_dir,
                &fingerprint,
                &base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes()),
                &crate::grant_body::GrantContent::for_tests(
                    "delegate",
                    &["ryeos.execute.service.vault/list".to_owned()],
                ),
                "2026-01-01T00:00:00Z",
                &GrantTerms {
                    issued: Issuance::passed_on(crate::grant_body::test_identity(), granted_by),
                    ..terms_expiring(2_000_000_000)
                },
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

#[cfg(test)]
mod stop_scope_tests {
    use super::*;

    #[test]
    fn only_an_entry_naming_the_stop_holds_it() {
        let own =
            |scopes: &[&str]| -> Vec<String> { scopes.iter().map(|s| (*s).to_owned()).collect() };
        assert!(holds_named_capability(
            &own(&[OFFLINE_STOP_SCOPE]),
            OFFLINE_STOP_SCOPE
        ));
        assert!(holds_named_capability(
            &own(&["a", OFFLINE_STOP_SCOPE]),
            OFFLINE_STOP_SCOPE
        ));
        assert!(!holds_named_capability(&own(&["*"]), OFFLINE_STOP_SCOPE));
        assert!(!holds_named_capability(
            &own(&["ryeos.execute.service.offline-operations/*"]),
            OFFLINE_STOP_SCOPE
        ));
        assert!(!holds_named_capability(
            &own(&["ryeos.execute.service.offline-operations/submit"]),
            OFFLINE_STOP_SCOPE
        ));
        assert!(!holds_named_capability(&[], OFFLINE_STOP_SCOPE));
    }
}
