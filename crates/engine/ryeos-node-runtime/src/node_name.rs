//! A node's name: a label chosen by the person who runs it, carried in its
//! signed public identity document. It names nothing for trust: callers judge
//! a node by its fingerprint and site, never by this text.

use anyhow::{Result, bail};
use serde::{Deserialize, Deserializer};

/// Longest name a node may carry.
pub const NODE_NAME_MAX_CHARS: usize = 32;

/// The format rule for a node name: 1 to 32 characters, lowercase letters,
/// digits and hyphens, starting with a letter. A format rule of the signed
/// document, not a policy.
pub fn validate_node_name(name: &str) -> Result<()> {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        bail!("a node name needs at least one character");
    };
    if name.chars().count() > NODE_NAME_MAX_CHARS {
        bail!("a node name is at most {NODE_NAME_MAX_CHARS} characters");
    }
    if !first.is_ascii_lowercase() {
        bail!("a node name starts with a lowercase letter");
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
        bail!("a node name uses only lowercase letters, digits and hyphens");
    }
    Ok(())
}

/// Reads a `node_name` field that is present: a valid name, never `null`.
/// Paired with `#[serde(default)]`, so absence is the only way to say "no
/// name" and a document has one encoding.
pub fn deserialize_present_name<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let name = String::deserialize(deserializer)?;
    validate_node_name(&name).map_err(serde::de::Error::custom)?;
    Ok(Some(name))
}

/// The name in the public identity document at `path`: only a document that
/// verifies against its own key gives one. `None` when the document is
/// missing, unreadable or unverified, or carries no name; a reader that can
/// show no name shows the node's fingerprint.
pub fn read_node_name(path: &std::path::Path) -> Option<String> {
    let doc = crate::identity::NodeIdentity::load_public_identity(path).ok()?;
    doc.verified_fingerprint().ok()?;
    doc.node_name
}
