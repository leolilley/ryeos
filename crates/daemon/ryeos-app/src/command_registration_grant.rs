//! Command-registration grants: operator-issued, node-signed records that
//! give one installed bundle some command-registration capabilities beyond
//! what the node policy names.
//!
//! A grant is bound to the publisher that signed the bundle when the grant
//! was made. If the bundle's current publisher differs, the grant is void: it
//! contributes nothing and callers report it. Grants only ever add caps drawn
//! from the vocabulary the policy's claim rules already require; they never
//! widen the vocabulary itself.
//!
//! Layout below `<app_root>/.ryeos/node/command-registration/`:
//!
//! ```text
//! grants/<grant id>.json            node-signed, one per grant
//! grants/revoked/<grant id>.json    node-signed tombstone
//! ```
//!
//! A tombstone stays in force even if the grant file is put back. Loading
//! fails closed on any grant or tombstone that is unsigned, signed by another
//! key, edited, misnamed or filed in an unknown place.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use lillux::crypto::{SigningKey, VerifyingKey};
use ryeos_engine::trust::{
    MAX_TRUST_DIRECTORY_BYTES, MAX_TRUST_DOCUMENT_BYTES, MAX_TRUST_DOCUMENTS,
    MAX_TRUST_TRAVERSAL_ENTRIES, verify_node_signed_text,
};
use ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority;
use serde::{Deserialize, Serialize};

/// Schema tag of the grant record.
pub const GRANT_SCHEMA: &str = "ryeos/command-registration-grant/v1";
/// Domain separator of the grant id.
const ID_DOMAIN: &str = "ryeos-command-registration-grant-v1";
const STORE_SCHEMA_VERSION: u32 = 1;
/// Directory of the store below `<app_root>/.ai`.
const STORE_DIR: &str = "node/command-registration";
/// Directory of grants inside the store.
const GRANTS_DIR: &str = "grants";
/// Directory of tombstones inside the grants directory.
const REVOKED_DIR: &str = "revoked";
/// Longest revocation reason, in bytes.
pub const MAX_REVOCATION_REASON_BYTES: usize = 1024;

/// `<app_root>/.ryeos/node/command-registration/grants`.
pub fn grants_dir(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join(STORE_DIR)
        .join(GRANTS_DIR)
}

/// Whether a tombstone for `grant_id` is on disk.
pub fn tombstone_exists(app_root: &Path, grant_id: &str) -> bool {
    grants_dir(app_root)
        .join(REVOKED_DIR)
        .join(format!("{grant_id}.json"))
        .is_file()
}

fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_fingerprint(value: &str) -> bool {
    value.strip_prefix("fp:").is_some_and(is_digest)
}

/// Why a grant operation was refused. Every refusal has a stable code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrantRefusal {
    #[error("command_registration_grant_malformed: {0}")]
    Malformed(String),
    #[error(
        "command_registration_cap_unknown: `{cap}` is not a capability any claim rule of the \
         node's command-registration policy requires"
    )]
    CapUnknown { cap: String },
    #[error(
        "command_registration_grant_publisher_unknown: bundle `{bundle}` has no recorded \
         publisher (it is a native or seed bundle, not one pulled from a publication), so a \
         grant cannot be bound to a publisher; the caps of a native bundle come from the \
         node's command_registration policy, set at init"
    )]
    PublisherUnknown { bundle: String },
    #[error(
        "command_registration_grant_bundle_not_active: bundle `{bundle}` is not in the node's \
         startup bundle set; a pulled bundle activates at the next start, and can be granted \
         caps after that"
    )]
    BundleNotActive { bundle: String },
    #[error("command_registration_grant_store: {0}")]
    Store(String),
    #[error("command_registration_grant_record_invalid: {path}: {reason}")]
    RecordInvalid { path: String, reason: String },
}

/// One node-signed command-registration grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandRegistrationGrant {
    pub schema: String,
    /// 32 lowercase hex characters, so two grants of the same pair differ.
    pub nonce: String,
    /// The installed bundle's name.
    pub bundle: String,
    /// `fp:<hex>` of the bundle's publisher at grant time.
    pub publisher: String,
    /// Sorted, unique, non-empty.
    pub caps: Vec<String>,
    /// `fp:<hex>` of the admitted operator key that asked.
    pub granted_by: String,
    /// Digest of the request that carried the grant, for the receipt.
    pub request_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_document_digest: Option<String>,
}

impl CommandRegistrationGrant {
    fn signing_string(&self) -> Result<String, GrantRefusal> {
        let body = serde_json::to_string(self)
            .map_err(|error| GrantRefusal::Malformed(format!("serialize grant: {error}")))?;
        Ok(format!("{ID_DOMAIN}\n{body}"))
    }

    /// The grant id: the digest of the domain-separated body. It names the
    /// file and the tombstone.
    pub fn id(&self) -> Result<String, GrantRefusal> {
        Ok(lillux::sha256_hex(self.signing_string()?.as_bytes()))
    }

    /// Shape checks that need no policy.
    pub fn validate_shape(&self) -> Result<(), GrantRefusal> {
        let malformed = |reason: &str| Err(GrantRefusal::Malformed(reason.to_owned()));
        if self.schema != GRANT_SCHEMA {
            return malformed("unknown schema");
        }
        if self.nonce.len() != 32 || !is_digest(&format!("{}{}", self.nonce, self.nonce)) {
            return malformed("nonce is not 32 lowercase hex characters");
        }
        if self.bundle.is_empty() || self.bundle.contains(['/', '\\', '\0']) {
            return malformed("bundle is not a bundle name");
        }
        if !is_fingerprint(&self.publisher) {
            return malformed("publisher is not a canonical `fp:` key");
        }
        if !is_fingerprint(&self.granted_by) {
            return malformed("granted_by is not a canonical `fp:` key");
        }
        if !is_digest(&self.request_digest) {
            return malformed("request_digest is not a lowercase SHA-256 digest");
        }
        if let Some(document) = &self.request_document_digest
            && !is_digest(document)
        {
            return malformed("request_document_digest is not a lowercase SHA-256 digest");
        }
        if self.caps.is_empty() {
            return malformed("a grant names at least one cap");
        }
        let canonical = self
            .caps
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        if canonical != self.caps || self.caps.iter().any(String::is_empty) {
            return malformed("caps must be sorted, unique and non-empty strings");
        }
        Ok(())
    }
}

/// The evidence that one grant was withdrawn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantTombstone {
    pub schema_version: u32,
    pub grant_id: String,
    pub revoked_at: String,
    /// `fp:<hex>` of the key that asked.
    pub revoked_by: String,
    pub reason: String,
}

/// A grant as the store holds it, with its id inside the signed text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredGrant {
    schema_version: u32,
    id: String,
    grant: CommandRegistrationGrant,
}

/// Every cap a grant may carry: those some claim rule of the policy requires.
pub fn validate_grant_caps(
    policy: &CommandRegistrationAuthority,
    caps: &[String],
) -> Result<(), GrantRefusal> {
    let known: BTreeSet<&str> = policy
        .claim_rules
        .iter()
        .flat_map(|rule| rule.required_caps.iter().map(String::as_str))
        .collect();
    match caps.iter().find(|cap| !known.contains(cap.as_str())) {
        Some(cap) => Err(GrantRefusal::CapUnknown { cap: cap.clone() }),
        None => Ok(()),
    }
}

/// Every cap a grant may carry, sorted: the caps some claim rule requires.
pub fn grantable_caps(policy: &CommandRegistrationAuthority) -> Vec<String> {
    policy
        .claim_rules
        .iter()
        .flat_map(|rule| rule.required_caps.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// `fp:<hex>` of the publisher the node recorded when it registered the
/// bundle. A bundle that is not installed, or that carries no recorded
/// publisher (a native or seed bundle), is refused.
pub fn recorded_publisher(
    bundles: &[ryeos_node_runtime::node_config_source::BundleRecord],
    bundle: &str,
) -> Result<String, GrantRefusal> {
    let record = bundles
        .iter()
        .find(|record| record.name == bundle)
        .ok_or_else(|| GrantRefusal::BundleNotActive {
            bundle: bundle.to_owned(),
        })?;
    match &record.lane {
        Some(lane) => Ok(format!("fp:{}", lane.publisher_fingerprint)),
        None => Err(GrantRefusal::PublisherUnknown {
            bundle: bundle.to_owned(),
        }),
    }
}

/// What an operator asks for when granting.
pub struct GrantAsk<'a> {
    pub bundle: &'a str,
    /// Explicit caps; never inferred from anything the bundle says.
    pub caps: &'a [String],
    /// `fp:<hex>` of the operator key that asked.
    pub granted_by: &'a str,
    pub request_digest: &'a str,
    pub request_document_digest: Option<&'a str>,
}

/// Build a grant for an installed bundle: the publisher is read from the
/// node's own registration of it, the caps are checked against the policy's
/// vocabulary, and a fresh nonce is drawn. Nothing is written.
pub fn build_grant(
    policy: &CommandRegistrationAuthority,
    bundles: &[ryeos_node_runtime::node_config_source::BundleRecord],
    ask: &GrantAsk<'_>,
) -> Result<CommandRegistrationGrant, GrantRefusal> {
    use rand::RngCore;
    let publisher = recorded_publisher(bundles, ask.bundle)?;
    let caps: Vec<String> = ask
        .caps
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if caps.is_empty() {
        return Err(GrantRefusal::Malformed(
            "a grant names at least one cap".to_owned(),
        ));
    }
    validate_grant_caps(policy, &caps)?;
    let mut nonce = [0_u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let grant = CommandRegistrationGrant {
        schema: GRANT_SCHEMA.to_owned(),
        nonce: hex::encode(nonce),
        bundle: ask.bundle.to_owned(),
        publisher,
        caps,
        granted_by: ask.granted_by.to_owned(),
        request_digest: ask.request_digest.to_owned(),
        request_document_digest: ask.request_document_digest.map(str::to_owned),
    };
    grant.validate_shape()?;
    Ok(grant)
}

/// One live grant as a listing shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GrantView {
    pub grant_id: String,
    pub grant: CommandRegistrationGrant,
    /// The bundle's current publisher is not the one the grant was made for
    /// (or the bundle is gone or has none), so the grant contributes nothing.
    pub void: bool,
    /// `command_registration_grant_publisher_changed` when void.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub void_reason: Option<&'static str>,
}

/// Mark each live grant void or in force against the bundles as installed.
pub fn describe_grants(
    policy: &CommandRegistrationAuthority,
    grants: &[CommandRegistrationGrant],
    bundles: &[ryeos_node_runtime::node_config_source::BundleRecord],
) -> Result<Vec<GrantView>, GrantRefusal> {
    let mut views = Vec::with_capacity(grants.len());
    for grant in grants {
        let current = recorded_publisher(bundles, &grant.bundle).ok();
        let effective = effective_bundle_caps(policy, grants, &grant.bundle, current.as_deref())?;
        let grant_id = grant.id()?;
        let void = effective.voided_grant_ids.contains(&grant_id);
        views.push(GrantView {
            grant_id,
            grant: grant.clone(),
            void,
            void_reason: void.then_some("command_registration_grant_publisher_changed"),
        });
    }
    Ok(views)
}

/// What a bundle may register: the policy's caps for it plus the caps of
/// every live grant made for its current publisher.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectiveBundleCaps {
    /// Sorted and unique.
    pub caps: Vec<String>,
    /// Whether the bundle holds at least one live grant for its publisher.
    pub granted: bool,
    /// Ids of grants for this bundle made under another publisher. They are
    /// void; callers report `command_registration_grant_publisher_changed`.
    pub voided_grant_ids: Vec<String>,
}

/// Merge the policy entry for `bundle` with the live grants for it. A grant
/// whose publisher is not `current_publisher` is void, and so is every grant
/// when the publisher is not known.
pub fn effective_bundle_caps(
    policy: &CommandRegistrationAuthority,
    grants: &[CommandRegistrationGrant],
    bundle: &str,
    current_publisher: Option<&str>,
) -> Result<EffectiveBundleCaps, GrantRefusal> {
    let mut caps: BTreeSet<String> = policy
        .bundle_source_caps
        .get(bundle)
        .map(|named| named.iter().cloned().collect())
        .unwrap_or_default();
    let mut granted = false;
    let mut voided = BTreeSet::new();
    for grant in grants.iter().filter(|grant| grant.bundle == bundle) {
        if current_publisher == Some(grant.publisher.as_str()) {
            granted = true;
            caps.extend(grant.caps.iter().cloned());
        } else {
            voided.insert(grant.id()?);
        }
    }
    Ok(EffectiveBundleCaps {
        caps: caps.into_iter().collect(),
        granted,
        voided_grant_ids: voided.into_iter().collect(),
    })
}

// ── Reading the store ───────────────────────────────────────────────

/// Read and verify every document in the store and return the grants in
/// force: recorded and not tombstoned, sorted by id. A missing directory is
/// an empty store.
pub fn load_grants(
    app_root: &Path,
    node_key: &VerifyingKey,
) -> Result<Vec<CommandRegistrationGrant>, GrantRefusal> {
    Ok(load_grant_history(app_root, node_key)?.live)
}

/// Every verified grant record of the store: those in force and those a
/// tombstone withdrew. Built only from documents whose node signature
/// verified; a document that fails verification fails the whole read, so an
/// unsigned or forged record or tombstone is never history.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantHistory {
    /// Grants not tombstoned, sorted by id.
    pub live: Vec<CommandRegistrationGrant>,
    /// Grants a verified tombstone withdrew, as `(grant id, grant)`.
    pub revoked: Vec<(String, CommandRegistrationGrant)>,
}

impl GrantHistory {
    /// Whether any verified record, live or revoked, names `bundle`.
    pub fn names_bundle(&self, bundle: &str) -> bool {
        self.live.iter().any(|grant| grant.bundle == bundle)
            || self.revoked.iter().any(|(_, grant)| grant.bundle == bundle)
    }

    /// Ids of the revoked grants made for `bundle`, sorted.
    pub fn revoked_ids_for(&self, bundle: &str) -> Vec<String> {
        let mut ids: Vec<String> = self
            .revoked
            .iter()
            .filter(|(_, grant)| grant.bundle == bundle)
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort();
        ids
    }
}

/// [`load_grants`] with the withdrawn grants kept as history.
pub fn load_grant_history(
    app_root: &Path,
    node_key: &VerifyingKey,
) -> Result<GrantHistory, GrantRefusal> {
    let root = grants_dir(app_root);
    let invalid = |path: &Path, reason: String| GrantRefusal::RecordInvalid {
        path: path.display().to_string(),
        reason,
    };
    let mut files: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    let mut total = 0_u64;
    lillux::visit_regular_files_no_follow_bounded(
        &root,
        lillux::DirectoryTraversalBudget::new(MAX_TRUST_TRAVERSAL_ENTRIES, 1),
        |_, _| Ok(false),
        |relative, file| {
            if files.len() >= MAX_TRUST_DOCUMENTS {
                anyhow::bail!("the grant store exceeds {MAX_TRUST_DOCUMENTS} documents");
            }
            let bytes = lillux::read_open_regular_file_bounded(file, MAX_TRUST_DOCUMENT_BYTES)?;
            total = total.saturating_add(bytes.len() as u64);
            if total > MAX_TRUST_DIRECTORY_BYTES {
                anyhow::bail!(
                    "the grant store exceeds {MAX_TRUST_DIRECTORY_BYTES} aggregate bytes"
                );
            }
            files.push((root.join(relative), bytes));
            Ok(())
        },
    )
    .map_err(|error| invalid(&root, format!("{error:#}")))?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut grants: Vec<(String, CommandRegistrationGrant)> = Vec::new();
    let mut revoked: BTreeSet<String> = BTreeSet::new();
    for (path, bytes) in files {
        let body = verify_node_signed_text(&path, &bytes, node_key)
            .map_err(|error| invalid(&path, error.to_string()))?;
        let name = path
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or_default()
            .to_owned();
        let parent = path
            .parent()
            .and_then(Path::file_name)
            .and_then(OsStr::to_str)
            .unwrap_or_default()
            .to_owned();
        let Some(id) = name.strip_suffix(".json").filter(|id| is_digest(id)) else {
            return Err(invalid(&path, "is not a `<id>.json` document".to_owned()));
        };
        if parent == REVOKED_DIR {
            let tombstone: GrantTombstone = serde_json::from_str(&body)
                .map_err(|e| invalid(&path, format!("is not a tombstone: {e}")))?;
            if tombstone.schema_version != STORE_SCHEMA_VERSION || tombstone.grant_id != id {
                return Err(invalid(
                    &path,
                    "names a different grant id or an unknown schema".to_owned(),
                ));
            }
            revoked.insert(tombstone.grant_id);
        } else {
            if parent != GRANTS_DIR {
                return Err(invalid(
                    &path,
                    "is filed in an unknown directory".to_owned(),
                ));
            }
            let stored: StoredGrant = serde_json::from_str(&body)
                .map_err(|e| invalid(&path, format!("is not a grant: {e}")))?;
            let computed = stored
                .grant
                .id()
                .map_err(|e| invalid(&path, e.to_string()))?;
            if stored.schema_version != STORE_SCHEMA_VERSION || stored.id != id || computed != id {
                return Err(invalid(
                    &path,
                    "does not match the grant id it is named by".to_owned(),
                ));
            }
            stored
                .grant
                .validate_shape()
                .map_err(|e| invalid(&path, e.to_string()))?;
            grants.push((stored.id, stored.grant));
        }
    }
    grants.sort_by(|a, b| a.0.cmp(&b.0));
    let (withdrawn, live): (Vec<_>, Vec<_>) =
        grants.into_iter().partition(|(id, _)| revoked.contains(id));
    Ok(GrantHistory {
        live: live.into_iter().map(|(_, grant)| grant).collect(),
        revoked: withdrawn,
    })
}

// ── Writing the store ───────────────────────────────────────────────

fn store_error(error: impl std::fmt::Display) -> GrantRefusal {
    GrantRefusal::Store(format!("{error:#}"))
}

fn write_node_signed(
    directory: &lillux::PinnedDirectory,
    name: &str,
    body: &str,
    node_key: &SigningKey,
) -> Result<(), GrantRefusal> {
    let signed = lillux::signature::sign_content(body, node_key, "#", None);
    let _lock = directory.lock_exclusive().map_err(store_error)?;
    directory.ensure_path_binding().map_err(store_error)?;
    let incumbent = directory
        .open_pinned_regular(OsStr::new(name), false)
        .map_err(store_error)?;
    directory
        .replace_pinned_bytes_if_matches_atomic(
            OsStr::new(name),
            incumbent.as_ref(),
            |_| Ok(()),
            signed.as_bytes(),
            0o600,
        )
        .map_err(store_error)
}

/// Pin a grant: write it node-signed under its id and return the id.
/// Idempotent for the same grant. The caller has checked who may grant and
/// that the caps are in the policy's vocabulary; this writes.
pub fn write_grant(
    app_root: &Path,
    node_key: &SigningKey,
    grant: &CommandRegistrationGrant,
) -> Result<String, GrantRefusal> {
    grant.validate_shape()?;
    let id = grant.id()?;
    let stored = StoredGrant {
        schema_version: STORE_SCHEMA_VERSION,
        id: id.clone(),
        grant: grant.clone(),
    };
    let text = serde_json::to_string(&stored).map_err(store_error)?;
    let directory =
        lillux::PinnedDirectory::open_or_create(&grants_dir(app_root)).map_err(store_error)?;
    write_node_signed(&directory, &format!("{id}.json"), &text, node_key)?;
    Ok(id)
}

/// Write the tombstone of a grant. Idempotent: the first revocation counts.
pub fn revoke_grant(
    app_root: &Path,
    node_key: &SigningKey,
    grant_id: &str,
    revoked_by: &str,
    reason: &str,
    now_iso: &str,
) -> Result<(), GrantRefusal> {
    if !is_digest(grant_id) {
        return Err(GrantRefusal::Malformed(
            "the grant id is not a lowercase SHA-256 digest".into(),
        ));
    }
    if !is_fingerprint(revoked_by) {
        return Err(GrantRefusal::Malformed(
            "revoked_by is not a canonical `fp:` key".into(),
        ));
    }
    if reason.len() > MAX_REVOCATION_REASON_BYTES || reason.contains('\0') {
        return Err(GrantRefusal::Malformed(format!(
            "a revocation reason is at most {MAX_REVOCATION_REASON_BYTES} bytes"
        )));
    }
    let tombstone = GrantTombstone {
        schema_version: STORE_SCHEMA_VERSION,
        grant_id: grant_id.to_owned(),
        revoked_at: now_iso.to_owned(),
        revoked_by: revoked_by.to_owned(),
        reason: reason.to_owned(),
    };
    let text = serde_json::to_string(&tombstone).map_err(store_error)?;
    let grants =
        lillux::PinnedDirectory::open_or_create(&grants_dir(app_root)).map_err(store_error)?;
    let directory = grants
        .open_or_create_child(OsStr::new(REVOKED_DIR), 0o700)
        .map_err(store_error)?;
    write_node_signed(&directory, &format!("{grant_id}.json"), &text, node_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32])
    }

    fn fp(byte: char) -> String {
        format!("fp:{}", byte.to_string().repeat(64))
    }

    fn rule(caps: &[&str]) -> ryeos_runtime::CommandRegistrationRule {
        ryeos_runtime::CommandRegistrationRule {
            claim: ryeos_runtime::CommandRegistrationClaimPattern {
                kind: "root".into(),
                value: "x".into(),
            },
            required_caps: caps.iter().map(|c| (*c).to_owned()).collect(),
        }
    }

    fn policy(named: &[(&str, &[&str])]) -> CommandRegistrationAuthority {
        CommandRegistrationAuthority {
            claim_rules: vec![rule(&["cap.a", "cap.b"]), rule(&["cap.c"])],
            system_source_caps: Vec::new(),
            bundle_source_caps: named
                .iter()
                .map(|(name, caps)| {
                    (
                        (*name).to_owned(),
                        caps.iter().map(|c| (*c).to_owned()).collect(),
                    )
                })
                .collect(),
        }
    }

    fn grant(
        bundle: &str,
        publisher: char,
        caps: &[&str],
        nonce: char,
    ) -> CommandRegistrationGrant {
        CommandRegistrationGrant {
            schema: GRANT_SCHEMA.to_owned(),
            nonce: nonce.to_string().repeat(32),
            bundle: bundle.to_owned(),
            publisher: fp(publisher),
            caps: caps.iter().map(|c| (*c).to_owned()).collect(),
            granted_by: fp('9'),
            request_digest: "cd".repeat(32),
            request_document_digest: Some("ef".repeat(32)),
        }
    }

    #[test]
    fn a_grant_round_trips_through_the_store() {
        let node = key(9);
        let root = tempfile::TempDir::new().unwrap();
        let g = grant("tools", 'a', &["cap.a", "cap.b"], '1');
        let id = write_grant(root.path(), &node, &g).unwrap();
        assert_eq!(id, g.id().unwrap());
        // Writing the same grant again changes nothing.
        write_grant(root.path(), &node, &g).unwrap();
        let loaded = load_grants(root.path(), &node.verifying_key()).unwrap();
        assert_eq!(loaded, vec![g]);
    }

    #[test]
    fn history_keeps_a_revoked_grant_and_names_its_bundle() {
        let node = key(9);
        let root = tempfile::TempDir::new().unwrap();
        let g = grant("tools", 'a', &["cap.a"], '1');
        let id = write_grant(root.path(), &node, &g).unwrap();
        revoke_grant(
            root.path(),
            &node,
            &id,
            &fp('9'),
            "withdrawn",
            "2026-12-01T00:00:00Z",
        )
        .unwrap();
        let history = load_grant_history(root.path(), &node.verifying_key()).unwrap();
        assert!(history.live.is_empty());
        assert!(history.names_bundle("tools") && !history.names_bundle("other"));
        assert_eq!(history.revoked_ids_for("tools"), vec![id]);
    }

    #[test]
    fn an_unsigned_tombstone_fails_the_history_read() {
        let node = key(9);
        let root = tempfile::TempDir::new().unwrap();
        let dir = grants_dir(root.path()).join(REVOKED_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        let id = "e".repeat(64);
        std::fs::write(
            dir.join(format!("{id}.json")),
            format!(
                "{{\"schema_version\":1,\"grant_id\":\"{id}\",\"revoked_at\":\"t\",\"revoked_by\":\"{}\",\"reason\":\"x\"}}",
                fp('9')
            ),
        )
        .unwrap();
        assert!(load_grant_history(root.path(), &node.verifying_key()).is_err());
    }

    #[test]
    fn a_missing_store_is_empty() {
        let root = tempfile::TempDir::new().unwrap();
        assert!(
            load_grants(root.path(), &key(9).verifying_key())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_tombstone_survives_a_put_back_file() {
        let node = key(9);
        let root = tempfile::TempDir::new().unwrap();
        let g = grant("tools", 'a', &["cap.a"], '1');
        let id = write_grant(root.path(), &node, &g).unwrap();
        revoke_grant(
            root.path(),
            &node,
            &id,
            &fp('9'),
            "no longer wanted",
            "2026-12-01T00:00:00Z",
        )
        .unwrap();
        write_grant(root.path(), &node, &g).unwrap();
        assert!(
            load_grants(root.path(), &node.verifying_key())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn an_edited_grant_fails_load() {
        let node = key(9);
        let root = tempfile::TempDir::new().unwrap();
        let g = grant("tools", 'a', &["cap.a"], '1');
        let id = write_grant(root.path(), &node, &g).unwrap();
        let path = grants_dir(root.path()).join(format!("{id}.json"));
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace("cap.a", "cap.b")).unwrap();
        let error = load_grants(root.path(), &node.verifying_key()).unwrap_err();
        assert!(
            matches!(error, GrantRefusal::RecordInvalid { .. }),
            "{error}"
        );
    }

    #[test]
    fn a_grant_signed_by_another_key_or_misnamed_fails_load() {
        let root = tempfile::TempDir::new().unwrap();
        let g = grant("tools", 'a', &["cap.a"], '1');
        write_grant(root.path(), &key(8), &g).unwrap();
        assert!(load_grants(root.path(), &key(9).verifying_key()).is_err());

        let node = key(9);
        let other = tempfile::TempDir::new().unwrap();
        let id = write_grant(other.path(), &node, &g).unwrap();
        let from = grants_dir(other.path()).join(format!("{id}.json"));
        let to = grants_dir(other.path()).join(format!("{}.json", "0".repeat(64)));
        std::fs::rename(from, to).unwrap();
        assert!(load_grants(other.path(), &node.verifying_key()).is_err());
    }

    #[test]
    fn an_unknown_cap_is_refused_by_name() {
        let policy = policy(&[]);
        validate_grant_caps(&policy, &["cap.a".into(), "cap.c".into()]).unwrap();
        let error = validate_grant_caps(&policy, &["cap.a".into(), "cap.zzz".into()]).unwrap_err();
        assert_eq!(
            error,
            GrantRefusal::CapUnknown {
                cap: "cap.zzz".into()
            }
        );
        assert!(
            error
                .to_string()
                .contains("command_registration_cap_unknown")
        );
    }

    #[test]
    fn effective_caps_merge_policy_and_grant() {
        let policy = policy(&[("tools", &["cap.c"])]);
        let grants = vec![grant("tools", 'a', &["cap.a"], '1')];
        let fpa = fp('a');
        let merged = effective_bundle_caps(&policy, &grants, "tools", Some(&fpa)).unwrap();
        assert_eq!(merged.caps, vec!["cap.a".to_owned(), "cap.c".to_owned()]);
        assert!(merged.granted && merged.voided_grant_ids.is_empty());
        // Another bundle sees nothing of it.
        let other = effective_bundle_caps(&policy, &grants, "other", Some(&fpa)).unwrap();
        assert!(other.caps.is_empty() && !other.granted);
    }

    #[test]
    fn a_grant_from_a_different_publisher_is_void_and_reported() {
        let policy = policy(&[("tools", &["cap.c"])]);
        let g = grant("tools", 'a', &["cap.a"], '1');
        let grants = vec![g.clone()];
        let changed = fp('b');
        let result = effective_bundle_caps(&policy, &grants, "tools", Some(&changed)).unwrap();
        assert_eq!(result.caps, vec!["cap.c".to_owned()]);
        assert!(!result.granted);
        assert_eq!(result.voided_grant_ids, vec![g.id().unwrap()]);
        // An unknown publisher voids it as well.
        let unknown = effective_bundle_caps(&policy, &grants, "tools", None).unwrap();
        assert!(!unknown.granted && unknown.voided_grant_ids.len() == 1);
    }

    #[test]
    fn an_update_never_widens_and_revoking_removes_exactly_its_caps() {
        let node = key(9);
        let root = tempfile::TempDir::new().unwrap();
        let policy = policy(&[]);
        let first = grant("tools", 'a', &["cap.a"], '1');
        let second = grant("tools", 'a', &["cap.b"], '2');
        write_grant(root.path(), &node, &first).unwrap();
        let second_id = write_grant(root.path(), &node, &second).unwrap();
        let fpa = fp('a');
        let caps = |root: &Path| {
            let grants = load_grants(root, &node.verifying_key()).unwrap();
            effective_bundle_caps(&policy, &grants, "tools", Some(&fpa))
                .unwrap()
                .caps
        };
        assert_eq!(
            caps(root.path()),
            vec!["cap.a".to_owned(), "cap.b".to_owned()]
        );
        revoke_grant(
            root.path(),
            &node,
            &second_id,
            &fp('9'),
            "narrow it",
            "2026-12-01T00:00:00Z",
        )
        .unwrap();
        assert_eq!(caps(root.path()), vec!["cap.a".to_owned()]);
    }
}
