//! The node's genesis: who holds the first grants, under which role items.
//!
//! A first initialization writes one record, signed by the node key, naming
//! the node's own identity and key with the role its key holds, and each
//! identity that ran first run with its key, the role it holds and the
//! custody it stated for that key. Init then writes one grant per entry,
//! naming the role and nothing else. Genesis is the only place a first
//! grant comes from; every later grant is issued by an act. The record never
//! changes: an initialization that would write a different one is refused.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use lillux::crypto::{Signer as _, SigningKey, VerifyingKey};
use ryeos_node_runtime::condition::{Condition, KeyCustody};
use ryeos_node_runtime::identity::{
    AuthorizedBy, GrantContent, GrantExpiry, GrantTerms, Issuance, WildcardPolicy,
};
use ryeos_state::principal_id::PrincipalId;
use serde::{Deserialize, Serialize};

use crate::offline_operation::contract::{decode_signature, encode_signature};

/// Schema of the record's body.
pub const NODE_GENESIS_SCHEMA: &str = "ryeos/node-genesis/v1";

const MAX_RECORD_BYTES: u64 = 64 * 1024;

/// The label every genesis grant carries; display text only.
const GENESIS_GRANT_LABEL: &str = "genesis";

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
struct NodeGenesisDocument {
    body: NodeGenesis,
    /// `ed25519:<base64>` by the node key over the canonical body.
    signature: String,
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
    ryeos_node_runtime::grant_body::validate_roles(&[role.to_owned()])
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

fn canonical_body(genesis: &NodeGenesis) -> Result<String> {
    Ok(lillux::canonical_json(&serde_json::to_value(genesis)?)?)
}

fn record_present(path: &Path) -> Result<bool> {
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
pub fn read_node_genesis(app_root: &Path, node_key: &VerifyingKey) -> Result<Option<NodeGenesis>> {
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
    lillux::crypto::verify_ed25519(
        node_key,
        canonical_body(&document.body)?.as_bytes(),
        &signature,
    )
    .context("genesis_invalid: the genesis is not signed by this node")?;
    Ok(Some(document.body))
}

/// Write `genesis`, signed by `node_key`. A record already present that
/// equals it is left as it is; one that differs is refused, and nothing is
/// written.
pub fn write_node_genesis(
    app_root: &Path,
    node_key: &SigningKey,
    genesis: &NodeGenesis,
) -> Result<()> {
    genesis.validate()?;
    if let Some(recorded) = read_node_genesis(app_root, &node_key.verifying_key())? {
        if &recorded == genesis {
            return Ok(());
        }
        bail!(
            "genesis_mismatch: this node's genesis at {} names other holders or roles than \
             this initialization would; a genesis never changes",
            node_genesis_path(app_root).display()
        );
    }
    let signature = encode_signature(&node_key.sign(canonical_body(genesis)?.as_bytes()));
    let bytes = serde_json::to_vec_pretty(&NodeGenesisDocument {
        body: genesis.clone(),
        signature,
    })?;
    let path = node_genesis_path(app_root);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    lillux::atomic_write(&path, &bytes)
        .map_err(|error| anyhow::anyhow!("write genesis {}: {error}", path.display()))
}

/// The grant genesis writes for `identity`'s `key`: the role and nothing
/// else, with any `conditions` the entry records, issued at genesis by the
/// node and never lapsing.
#[allow(clippy::too_many_arguments)]
fn write_genesis_grant(
    authorized_keys_dir: &Path,
    key: &VerifyingKey,
    identity: &PrincipalId,
    role: &str,
    conditions: Vec<Condition>,
    node_identity: &PrincipalId,
    node_key: &SigningKey,
    now: &str,
) -> Result<()> {
    let fingerprint = ryeos_engine::trust::compute_fingerprint(key);
    let key_b64 =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, key.as_bytes());
    ryeos_node_runtime::identity::write_authorized_key_toml(
        authorized_keys_dir,
        &fingerprint,
        &key_b64,
        &GrantContent {
            identity: identity.clone(),
            label: GENESIS_GRANT_LABEL.to_owned(),
            roles: vec![role.to_owned()],
            capabilities: Vec::new(),
            conditions,
        },
        now,
        // Genesis has no signed request: the holder of the first grant asks
        // for it by running first run, and the node admits it.
        &GrantTerms {
            expires_at: GrantExpiry::None,
            authorized_by: AuthorizedBy::principal_request(&fingerprint, None),
            issued: Issuance::genesis(node_identity.clone()),
        },
        node_key,
        WildcardPolicy::Reject,
    )
    .with_context(|| format!("write the genesis grant for key {fingerprint}"))?;
    Ok(())
}

/// Write the grants `genesis` names: one for each holder's key, recording
/// the custody it stated, and one for the node's own key. `holder_keys`
/// gives each holder's public key, in the record's order.
pub fn write_genesis_grants(
    authorized_keys_dir: &Path,
    genesis: &NodeGenesis,
    holder_keys: &[VerifyingKey],
    node_key: &SigningKey,
) -> Result<()> {
    genesis.validate()?;
    if holder_keys.len() != genesis.holders.len() {
        bail!("genesis_invalid: a public key is needed for every holder");
    }
    std::fs::create_dir_all(authorized_keys_dir)
        .with_context(|| format!("create {}", authorized_keys_dir.display()))?;
    let now = lillux::time::iso8601_now();
    for (holder, key) in genesis.holders.iter().zip(holder_keys) {
        let fingerprint = format!("fp:{}", ryeos_engine::trust::compute_fingerprint(key));
        if fingerprint != holder.key {
            bail!(
                "genesis_invalid: the key given for holder {} is {fingerprint}",
                holder.key
            );
        }
        write_genesis_grant(
            authorized_keys_dir,
            key,
            &holder.identity,
            &holder.role,
            vec![Condition::Custody {
                accepted: vec![holder.custody],
            }],
            &genesis.node.identity,
            node_key,
            &now,
        )?;
    }
    write_genesis_grant(
        authorized_keys_dir,
        &node_key.verifying_key(),
        &genesis.node.identity,
        &genesis.node.role,
        Vec::new(),
        &genesis.node.identity,
        node_key,
        &now,
    )
}

#[cfg(test)]
#[path = "genesis_tests.rs"]
mod tests;
