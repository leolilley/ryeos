//! The record of which shipped node profile a node's policy generation was
//! built from, and the digest of that profile's exact bytes at the time.
//!
//! Initialization writes it beside the policy generation, signed by the node
//! key, whenever it installs a generation from a profile. A later upgrade
//! compares the recorded digest with the digest of the profile the new
//! install ships: a difference means the generation was built from content
//! that has since changed. The record is evidence only; it never selects or
//! alters live policy.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use lillux::crypto::{Ed25519SigningKey, PublicKey, Signer as _};
use serde::{Deserialize, Serialize};

use crate::offline_operation::contract::{decode_signature, encode_signature};

/// Schema of the record's body.
pub const POLICY_PROFILE_IDENTITY_SCHEMA_VERSION: &str = "ryeos/policy-profile-identity/v1";

const MAX_RECORD_BYTES: u64 = 16 * 1024;

/// What the record binds: a profile name and the digest of its exact bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyProfileIdentity {
    pub schema: String,
    pub node_profile: String,
    /// `sha256:<lowercase hex>` over the profile file's exact bytes.
    pub profile_digest: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyProfileIdentityDocument {
    body: PolicyProfileIdentity,
    /// `ed25519:<base64>` by the node key over the canonical body.
    signature: String,
}

/// Where the record lives.
pub fn policy_profile_identity_path(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/policy-profile-identity.json")
}

/// `sha256:<hex>` over a profile file's exact bytes.
pub fn profile_file_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", lillux::sha256_hex(bytes))
}

fn validate(identity: &PolicyProfileIdentity) -> Result<()> {
    if identity.schema != POLICY_PROFILE_IDENTITY_SCHEMA_VERSION {
        bail!(
            "unsupported policy profile identity schema `{}`",
            identity.schema
        );
    }
    ryeos_node_runtime::node_policy::generation::validate_init_profile_name(
        &identity.node_profile,
    )?;
    let hex = identity
        .profile_digest
        .strip_prefix("sha256:")
        .context("profile digest must use sha256:<lowercase-hex>")?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("profile digest must use sha256:<lowercase-hex>");
    }
    Ok(())
}

fn canonical_body(identity: &PolicyProfileIdentity) -> Result<String> {
    Ok(lillux::canonical_json(&serde_json::to_value(identity)?)?)
}

/// Write the record for `node_profile` and `profile_digest`, signed by the
/// node key, replacing any earlier record.
pub fn write_policy_profile_identity(
    app_root: &Path,
    node_key: &Ed25519SigningKey,
    node_profile: &str,
    profile_digest: &str,
) -> Result<()> {
    let body = PolicyProfileIdentity {
        schema: POLICY_PROFILE_IDENTITY_SCHEMA_VERSION.to_owned(),
        node_profile: node_profile.to_owned(),
        profile_digest: profile_digest.to_owned(),
    };
    validate(&body)?;
    let signature = encode_signature(&node_key.sign(canonical_body(&body)?.as_bytes()));
    let bytes = serde_json::to_vec_pretty(&PolicyProfileIdentityDocument { body, signature })?;
    let path = policy_profile_identity_path(app_root);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    lillux::atomic_write(&path, &bytes).map_err(|error| {
        anyhow::anyhow!("write policy profile identity {}: {error}", path.display())
    })
}

/// Whether the record path names anything, without following a link: only a
/// missing path is absent, and anything present that is not a regular file
/// (a link, dangling or not, included) is an error.
fn record_present(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => bail!(
            "policy profile identity {} is present and is not a regular file",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error)
            .with_context(|| format!("inspect policy profile identity {}", path.display())),
    }
}

/// The recorded identity, verified under the node's own key; `None` when no
/// record exists. A record that does not parse or whose signature does not
/// verify is an error, never absent.
pub fn load_policy_profile_identity(app_root: &Path) -> Result<Option<PolicyProfileIdentity>> {
    let path = policy_profile_identity_path(app_root);
    if !record_present(&path)? {
        return Ok(None);
    }
    let node_key = ryeos_engine::trust::load_node_verifying_key(app_root)
        .context("load the pinned node key for the policy profile identity")?;
    read_policy_profile_identity(&path, &node_key)
}

fn read_policy_profile_identity(
    path: &Path,
    node_key: &PublicKey,
) -> Result<Option<PolicyProfileIdentity>> {
    let bytes = match lillux::read_regular_file_bounded_no_follow(path, MAX_RECORD_BYTES) {
        Ok(bytes) => bytes,
        Err(_) if !record_present(path)? => return Ok(None),
        Err(error) => {
            return Err(anyhow::anyhow!(
                "read policy profile identity {}: {error}",
                path.display()
            ));
        }
    };
    let document: PolicyProfileIdentityDocument = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse policy profile identity {}", path.display()))?;
    validate(&document.body)?;
    let signature = decode_signature(&document.signature)
        .context("the policy profile identity signature is not readable")?;
    lillux::crypto::verify_ed25519(
        node_key,
        canonical_body(&document.body)?.as_bytes(),
        &signature,
    )
    .context("the policy profile identity is not signed by this node")?;
    Ok(Some(document.body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed(&[seed; 32])
    }

    fn digest() -> String {
        profile_file_digest(b"a profile")
    }

    fn app_root_with_record(signer: &Ed25519SigningKey) -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        write_policy_profile_identity(root.path(), signer, "standard", &digest()).unwrap();
        root
    }

    #[test]
    fn the_record_round_trips_under_the_node_key() {
        let node = key(1);
        let root = app_root_with_record(&node);
        let path = policy_profile_identity_path(root.path());
        let read = read_policy_profile_identity(&path, &node.verifying_key())
            .unwrap()
            .unwrap();
        assert_eq!(read.node_profile, "standard");
        assert_eq!(read.profile_digest, digest());
        assert_eq!(read.schema, POLICY_PROFILE_IDENTITY_SCHEMA_VERSION);
    }

    #[test]
    fn a_planted_signature_is_refused() {
        let node = key(1);
        let root = app_root_with_record(&node);
        let path = policy_profile_identity_path(root.path());
        // Signed by another key, and the right key with a changed body.
        let forged = tempfile::tempdir().unwrap();
        write_policy_profile_identity(forged.path(), &key(2), "standard", &digest()).unwrap();
        std::fs::copy(policy_profile_identity_path(forged.path()), &path).unwrap();
        assert!(read_policy_profile_identity(&path, &node.verifying_key()).is_err());

        write_policy_profile_identity(root.path(), &node, "standard", &digest()).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let other = profile_file_digest(b"another profile");
        std::fs::write(&path, text.replace(&digest(), &other)).unwrap();
        assert!(read_policy_profile_identity(&path, &node.verifying_key()).is_err());
    }

    #[test]
    fn a_record_that_does_not_parse_is_an_error() {
        let node = key(1);
        let root = app_root_with_record(&node);
        let path = policy_profile_identity_path(root.path());
        std::fs::write(&path, b"not json").unwrap();
        assert!(read_policy_profile_identity(&path, &node.verifying_key()).is_err());
    }

    #[test]
    fn a_deleted_record_reads_as_absent() {
        let node = key(1);
        let root = app_root_with_record(&node);
        let path = policy_profile_identity_path(root.path());
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            read_policy_profile_identity(&path, &node.verifying_key()).unwrap(),
            None
        );
        assert_eq!(load_policy_profile_identity(root.path()).unwrap(), None);
    }

    #[test]
    fn a_link_at_the_record_path_is_an_error_not_absent() {
        let node = key(1);
        let root = app_root_with_record(&node);
        let path = policy_profile_identity_path(root.path());
        let real = root.path().join("elsewhere.json");
        std::fs::rename(&path, &real).unwrap();

        // A link to a real record is not followed.
        lillux::tree_entry::test_support::make_symlink(&real, &path).unwrap();
        assert!(read_policy_profile_identity(&path, &node.verifying_key()).is_err());
        assert!(load_policy_profile_identity(root.path()).is_err());

        // A dangling link is present, not absent.
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(&real).unwrap();
        lillux::tree_entry::test_support::make_symlink(&real, &path).unwrap();
        assert!(read_policy_profile_identity(&path, &node.verifying_key()).is_err());
        assert!(load_policy_profile_identity(root.path()).is_err());
    }
}
