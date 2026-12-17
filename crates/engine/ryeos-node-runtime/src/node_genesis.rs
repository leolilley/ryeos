//! The node's genesis record: who holds the first grants, under which role
//! items, and the custody each holder stated for its key.
//!
//! The record is signed by the node key and written once, by the node's
//! first initialization (`ryeos-node`'s init writes it and the grants it
//! names). This module reads it: admission reads the custody a holder stated
//! here for that holder's key only.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use lillux::crypto::{PublicKey, Signature};
use serde::{Deserialize, Serialize};

use crate::condition::KeyCustody;
use crate::grant_body::PrincipalId;

/// Schema of the record's body.
pub const NODE_GENESIS_SCHEMA: &str = "ryeos/node-genesis/v1";

const MAX_RECORD_BYTES: u64 = 64 * 1024;

/// The node's own entry: its identity, its key and the role its key holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisNode {
    pub identity: PrincipalId,
    /// `fp:<sha256 hex>` of the node key.
    pub key: String,
    pub role: String,
}

/// One identity that holds a first grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisHolder {
    pub identity: PrincipalId,
    /// `fp:<sha256 hex>` of the key the grant is written for.
    pub key: String,
    pub role: String,
    /// Where the holder said the key is held.
    pub custody: KeyCustody,
}

/// The record's body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeGenesis {
    pub schema: String,
    pub node: GenesisNode,
    pub holders: Vec<GenesisHolder>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeGenesisDocument {
    pub body: NodeGenesis,
    /// `ed25519:<base64>` by the node key over the canonical body.
    pub signature: String,
}

/// Where the record lives.
pub fn node_genesis_path(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/genesis.json")
}

fn validate_key(key: &str, whose: &str) -> Result<()> {
    let hex = key
        .strip_prefix("fp:")
        .with_context(|| format!("genesis_invalid: the {whose} key must be `fp:<sha256 hex>`"))?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        bail!("genesis_invalid: the {whose} key must be `fp:<sha256 hex>`");
    }
    Ok(())
}

fn validate_role(role: &str, whose: &str) -> Result<()> {
    crate::grant_body::validate_roles(&[role.to_owned()])
        .map_err(|error| anyhow::anyhow!("genesis_invalid: the {whose} role: {error}"))
}

impl NodeGenesis {
    /// Refuse a record that names no holder, a holder whose custody is not a
    /// value this build knows, or a malformed key or role.
    pub fn validate(&self) -> Result<()> {
        if self.schema != NODE_GENESIS_SCHEMA {
            bail!(
                "genesis_invalid: schema `{}` is not {NODE_GENESIS_SCHEMA}",
                self.schema
            );
        }
        validate_key(&self.node.key, "node")?;
        validate_role(&self.node.role, "node")?;
        if self.holders.is_empty() {
            bail!(
                "genesis_no_holder: genesis names no identity to hold the first grant; \
                 a node needs at least one"
            );
        }
        for holder in &self.holders {
            validate_key(&holder.key, "holder")?;
            validate_role(&holder.role, "holder")?;
            if holder.custody == KeyCustody::Unknown {
                bail!(
                    "genesis_holder_custody_missing: holder key {} states no custody this \
                     release knows",
                    holder.key
                );
            }
        }
        Ok(())
    }
}

pub fn canonical_body(genesis: &NodeGenesis) -> Result<String> {
    Ok(lillux::canonical_json(&serde_json::to_value(genesis)?)?)
}

pub fn record_present(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => bail!(
            "genesis_invalid: {} is present and is not a regular file",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("inspect {}", path.display())),
    }
}

/// The recorded genesis, verified under `node_key`; `None` when none exists.
pub fn read_node_genesis(app_root: &Path, node_key: &PublicKey) -> Result<Option<NodeGenesis>> {
    let path = node_genesis_path(app_root);
    if !record_present(&path)? {
        return Ok(None);
    }
    let bytes = lillux::read_regular_file_bounded_no_follow(&path, MAX_RECORD_BYTES)
        .map_err(|error| anyhow::anyhow!("read genesis {}: {error}", path.display()))?;
    let document: NodeGenesisDocument = serde_json::from_slice(&bytes)
        .with_context(|| format!("genesis_invalid: parse {}", path.display()))?;
    document.body.validate()?;
    let signature = decode_signature(&document.signature)
        .context("genesis_invalid: the genesis signature is not readable")?;
    node_key
        .verify(canonical_body(&document.body)?.as_bytes(), &signature)
        .context("genesis_invalid: the genesis is not signed by this node")?;
    Ok(Some(document.body))
}

/// `ed25519:<base64>` of `signature`.
pub fn encode_signature(signature: &lillux::crypto::KeySignature) -> String {
    format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(signature.as_bytes())
    )
}

fn decode_signature(encoded: &str) -> Result<lillux::crypto::KeySignature> {
    let encoded = encoded
        .strip_prefix("ed25519:")
        .context("signature is not `ed25519:<base64>`")?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .context("signature is not base64")?;
    lillux::crypto::KeySignature::from_bytes(&bytes)
        .context("signature is not an Ed25519 signature")
}

/// The custody genesis states for the key `fingerprint` (bare hex), when
/// genesis names that key as a holder's. Any other key, the node's own
/// included, gets nothing from genesis.
pub fn stated_at_genesis(app_root: &Path, fingerprint: &str) -> Result<Option<KeyCustody>> {
    if !record_present(&node_genesis_path(app_root))? {
        return Ok(None);
    }
    let node_key = ryeos_engine::trust::load_node_verifying_key(app_root)
        .map_err(|error| anyhow::anyhow!("genesis_invalid: the node key: {error}"))?;
    let Some(genesis) = read_node_genesis(app_root, &node_key)? else {
        return Ok(None);
    };
    Ok(genesis.holder_custody(fingerprint))
}

impl NodeGenesis {
    /// The custody stated for `fingerprint` (bare hex) when it is a holder's
    /// key; the node's own key is not a holder.
    pub fn holder_custody(&self, fingerprint: &str) -> Option<KeyCustody> {
        let key = format!("fp:{fingerprint}");
        self.holders
            .iter()
            .find(|holder| holder.key == key)
            .map(|holder| holder.custody)
    }
}

#[cfg(test)]
#[path = "node_genesis_tests.rs"]
mod tests;
