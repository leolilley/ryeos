//! What a retired signer still verifies: the node's holdings record for it.
//!
//! When a signer is retired, the node writes one node-signed record listing
//! the whole-file SHA-256 digests of every piece of content it then held that
//! the retired key signed (bundle items and manifests in its registered
//! bundles, and the bundle-publication attestations behind its active bundle
//! selection). From then on the retired key verifies exactly that content.
//! Anything else it signs, including a file that appears later, is refused,
//! because the retired key's private half may since have become public.
//!
//! ```text
//! <app_root>/.ryeos/node/trust/holdings/<fingerprint>.yaml
//! ```
//!
//! A retired signer whose record is missing, unreadable or not signed by the
//! node holds nothing.
//!
//! Each held file contributes the three digests its content is identified by
//! elsewhere ([`held_content_digests`]): the whole file, the signature-stripped
//! body runtimes parse, and the signed body the signature line commits to.
//! Each of them names exactly that file's content, so recovery can match the
//! digest it captured whichever of the three that was.
//!
//! A key that a pinned principal record retires gets the same kind of record,
//! under its own schema and directory:
//!
//! ```text
//! <app_root>/.ryeos/node/trust/principal-key-holdings/<fingerprint>.yaml
//! ```
//!
//! The node writes it when it pins the record that retires the key: the
//! digests of the content the key signed that the node then held (its
//! registered bundles' files, the publication attestations behind its active
//! bundle selection, and the endorsements it holds by that key). From then on
//! a statement by the retired key stands for its principal only when its
//! digest is listed there or the record vouches it. A retired principal key
//! whose record is missing, unreadable or not signed by the node holds
//! nothing. The two records never share a file: a key can be retired in the
//! signer registry and in a principal record at different moments.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use lillux::crypto::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::registry::{NODE_TRUST_DIR, TrustError, verify_node_signed_text};

pub const RETIRED_HOLDINGS_SCHEMA: &str = "ryeos/trust-retired-holdings/v1";
pub const HOLDINGS_DIR: &str = "holdings";
/// Schema of the holdings record of a key a pinned principal record retired.
pub const PRINCIPAL_KEY_HOLDINGS_SCHEMA: &str = "ryeos/trust-principal-key-holdings/v1";
pub const PRINCIPAL_KEY_HOLDINGS_DIR: &str = "principal-key-holdings";
/// Upper bound on one holdings record. A digest line is under 70 bytes, so
/// this admits well over two hundred thousand held files.
pub const MAX_HOLDINGS_BYTES: u64 = 16 * 1024 * 1024;

/// `<app_root>/.ryeos/node/trust/holdings`.
pub fn holdings_dir(app_root: &Path) -> PathBuf {
    app_root
        .join(crate::AI_DIR)
        .join(NODE_TRUST_DIR)
        .join(HOLDINGS_DIR)
}

/// `<app_root>/.ryeos/node/trust/principal-key-holdings`.
pub fn principal_key_holdings_dir(app_root: &Path) -> PathBuf {
    app_root
        .join(crate::AI_DIR)
        .join(NODE_TRUST_DIR)
        .join(PRINCIPAL_KEY_HOLDINGS_DIR)
}

/// The content a retired signer (or a retired principal key) still verifies
/// on this node. `schema` says which of the two the record is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetiredHoldings {
    pub schema: String,
    /// The retired signer or principal key, bare lowercase hex.
    pub fingerprint: String,
    /// Whole-file SHA-256 digests (lowercase hex) of the content it signed
    /// that the node held when it was retired.
    pub digests: BTreeSet<String>,
}

impl RetiredHoldings {
    pub fn new(fingerprint: &str, digests: BTreeSet<String>) -> Self {
        Self {
            schema: RETIRED_HOLDINGS_SCHEMA.to_string(),
            fingerprint: fingerprint.to_string(),
            digests,
        }
    }

    /// The holdings record of `fingerprint`, a key a pinned principal record
    /// retired.
    pub fn for_principal_key(fingerprint: &str, digests: BTreeSet<String>) -> Self {
        Self {
            schema: PRINCIPAL_KEY_HOLDINGS_SCHEMA.to_string(),
            fingerprint: fingerprint.to_string(),
            digests,
        }
    }

    /// File name inside `holdings/` or `principal-key-holdings/`.
    pub fn file_name(&self) -> String {
        format!("{}.yaml", self.fingerprint)
    }

    /// Render the node-signed on-disk form, signed the way signer records are.
    pub fn render_signed(&self, node_key: &SigningKey) -> Result<String, TrustError> {
        let body = serde_yaml::to_string(self).map_err(|e| TrustError::RecordTampered {
            path: PathBuf::from(self.file_name()),
            reason: format!("cannot serialize holdings record: {e}"),
        })?;
        Ok(lillux::signature::sign_content(&body, node_key, "#", None))
    }
}

/// The digests that identify `content` (a file signed with `envelope`): the
/// whole-file SHA-256 (what item verification judges), the SHA-256 of the
/// signature-stripped body (an item's raw content digest), and the signed
/// body hash after the signature line (what the signature line commits to).
pub fn held_content_digests(
    content: &str,
    envelope: &crate::contracts::SignatureEnvelope,
) -> BTreeSet<String> {
    let mut digests = BTreeSet::new();
    digests.insert(crate::item_resolution::content_hash(content));
    digests.insert(crate::item_resolution::content_hash(
        &lillux::signature::strip_signature_lines_with_envelope(
            content,
            &envelope.prefix,
            envelope.suffix.as_deref(),
        ),
    ));
    if let Some(signed_body) = super::content_hash_after_signature(content, envelope) {
        digests.insert(signed_body);
    }
    digests
}

fn is_lower_hex_digest(value: &str) -> bool {
    lillux::cas::valid_hash(value) && !value.bytes().any(|byte| byte.is_ascii_uppercase())
}

/// Parse and verify one holdings record file for `fingerprint`.
pub fn parse_retired_holdings(
    path: &Path,
    bytes: &[u8],
    node_key: &VerifyingKey,
    fingerprint: &str,
) -> Result<RetiredHoldings, TrustError> {
    parse_holdings(path, bytes, node_key, fingerprint, RETIRED_HOLDINGS_SCHEMA)
}

/// Parse and verify one principal-key holdings record file for
/// `fingerprint`.
pub fn parse_principal_key_holdings(
    path: &Path,
    bytes: &[u8],
    node_key: &VerifyingKey,
    fingerprint: &str,
) -> Result<RetiredHoldings, TrustError> {
    parse_holdings(
        path,
        bytes,
        node_key,
        fingerprint,
        PRINCIPAL_KEY_HOLDINGS_SCHEMA,
    )
}

fn parse_holdings(
    path: &Path,
    bytes: &[u8],
    node_key: &VerifyingKey,
    fingerprint: &str,
    schema: &str,
) -> Result<RetiredHoldings, TrustError> {
    let body = verify_node_signed_text(path, bytes, node_key)?;
    let holdings: RetiredHoldings =
        serde_yaml::from_str(&body).map_err(|e| TrustError::RecordTampered {
            path: path.to_path_buf(),
            reason: format!("does not match the holdings record shape: {e}"),
        })?;
    if holdings.schema != schema {
        return Err(TrustError::RecordSchemaUnsupported {
            path: path.to_path_buf(),
            seen: holdings.schema,
            expected: schema.to_string(),
        });
    }
    if holdings.fingerprint != fingerprint {
        return Err(TrustError::RecordNameMismatch {
            path: path.to_path_buf(),
            reason: format!(
                "lists holdings of signer {}, not of {fingerprint}",
                holdings.fingerprint
            ),
        });
    }
    let actual_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if actual_name != holdings.file_name() {
        return Err(TrustError::RecordNameMismatch {
            path: path.to_path_buf(),
            reason: format!(
                "is named `{actual_name}`; expected `{}`",
                holdings.file_name()
            ),
        });
    }
    if let Some(bad) = holdings
        .digests
        .iter()
        .find(|digest| !is_lower_hex_digest(digest))
    {
        return Err(TrustError::RecordTampered {
            path: path.to_path_buf(),
            reason: format!("lists `{bad}`, which is not a lowercase SHA-256 hex digest"),
        });
    }
    Ok(holdings)
}

/// Read and verify the holdings record of the retired signer `fingerprint`.
pub fn load_retired_holdings(
    app_root: &Path,
    node_key: &VerifyingKey,
    fingerprint: &str,
) -> Result<RetiredHoldings, TrustError> {
    let path = holdings_dir(app_root).join(format!("{fingerprint}.yaml"));
    let bytes = read_holdings_file(&path)?;
    parse_retired_holdings(&path, &bytes, node_key, fingerprint)
}

/// Read and verify the holdings record of `fingerprint`, a key a pinned
/// principal record retired.
pub fn load_principal_key_holdings(
    app_root: &Path,
    node_key: &VerifyingKey,
    fingerprint: &str,
) -> Result<RetiredHoldings, TrustError> {
    let path = principal_key_holdings_path(app_root, fingerprint);
    let bytes = read_holdings_file(&path)?;
    parse_principal_key_holdings(&path, &bytes, node_key, fingerprint)
}

/// Where the holdings record of the retired principal key `fingerprint`
/// lives, whether or not it exists.
pub fn principal_key_holdings_path(app_root: &Path, fingerprint: &str) -> PathBuf {
    principal_key_holdings_dir(app_root).join(format!("{fingerprint}.yaml"))
}

/// What a node holds of a retired principal key's holdings record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrincipalKeyHoldingsState {
    /// The record verifies under the node key; it lists this many digests.
    Held { digests: usize },
    /// No record exists for the key.
    Missing,
    /// A file exists but does not verify; the key holds nothing. `code` is
    /// the trust refusal's own.
    Damaged { code: &'static str, reason: String },
}

/// The state of the holdings record of `fingerprint`, a key a pinned
/// principal record retired, for doctor and for the pin writer.
pub fn principal_key_holdings_state(
    app_root: &Path,
    node_key: &VerifyingKey,
    fingerprint: &str,
) -> PrincipalKeyHoldingsState {
    let directory = principal_key_holdings_dir(app_root);
    let present = lillux::PinnedDirectory::open(&directory).and_then(|opened| match opened {
        Some(opened) => Ok(opened
            .open_pinned_regular(std::ffi::OsStr::new(&format!("{fingerprint}.yaml")), false)?
            .is_some()),
        None => Ok(false),
    });
    match present {
        Ok(false) => return PrincipalKeyHoldingsState::Missing,
        Ok(true) => {}
        Err(error) => {
            let error = TrustError::Unreadable {
                path: principal_key_holdings_path(app_root, fingerprint),
                reason: format!("{error:#}"),
            };
            return PrincipalKeyHoldingsState::Damaged {
                code: error.code(),
                reason: error.to_string(),
            };
        }
    }
    match load_principal_key_holdings(app_root, node_key, fingerprint) {
        Ok(holdings) => PrincipalKeyHoldingsState::Held {
            digests: holdings.digests.len(),
        },
        Err(error) => PrincipalKeyHoldingsState::Damaged {
            code: error.code(),
            reason: error.to_string(),
        },
    }
}

fn read_holdings_file(path: &Path) -> Result<Vec<u8>, TrustError> {
    lillux::open_pinned_regular_file_no_follow(path)
        .and_then(|file| file.read_bounded(MAX_HOLDINGS_BYTES))
        .map_err(|e| TrustError::Unreadable {
            path: path.to_path_buf(),
            reason: format!("{e:#}"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(byte: u8) -> String {
        lillux::cas::sha256_hex(&[byte])
    }

    #[test]
    fn a_holdings_record_round_trips_under_the_node_key() {
        let node = SigningKey::from_bytes(&[5; 32]);
        let holdings = RetiredHoldings::new(&"f".repeat(64), [digest(1), digest(2)].into());
        let path = PathBuf::from(holdings.file_name());
        let signed = holdings.render_signed(&node).unwrap();
        let parsed = parse_retired_holdings(
            &path,
            signed.as_bytes(),
            &node.verifying_key(),
            &"f".repeat(64),
        )
        .unwrap();
        assert_eq!(parsed, holdings);
    }

    #[test]
    fn a_holdings_record_signed_by_another_key_is_refused() {
        let node = SigningKey::from_bytes(&[5; 32]);
        let other = SigningKey::from_bytes(&[6; 32]);
        let holdings = RetiredHoldings::new(&"f".repeat(64), [digest(1)].into());
        let path = PathBuf::from(holdings.file_name());
        let signed = holdings.render_signed(&other).unwrap();
        let error = parse_retired_holdings(
            &path,
            signed.as_bytes(),
            &node.verifying_key(),
            &"f".repeat(64),
        )
        .unwrap_err();
        assert_eq!(error.code(), "trust_record_wrong_signer");
    }
}
