//! The facts about how a request arrived, or how its key is held, that a
//! grant or a role may require. The kinds of fact are a closed list because
//! each needs its own verification at admission; which of them a grant or a
//! role requires is data.
//!
//! Nothing produces these facts yet, so the check refuses any grant or role
//! capability that names a condition, typed and naming it, rather than
//! ignoring it.

use serde::{Deserialize, Serialize};

pub use ryeos_engine::trust::KeyCustody;

/// One fact a capability requires. A fact with no value is an empty struct
/// variant so that an unknown field beside it is refused too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "fact", rename_all = "snake_case", deny_unknown_fields)]
pub enum Condition {
    /// The request arrived on the node's local socket.
    LocalSocket {},
    /// The request came from this origin site (`site:<name>`).
    OriginSite { site: String },
    /// The request came through a browser session.
    BrowserSession {},
    /// A named node forwarded the request with its co-signature.
    ForwardedBy { node: String },
    /// The request was made under a delegation.
    Delegation {},
    /// The private half of the key is held in one of these custodies.
    Custody { accepted: Vec<KeyCustody> },
    /// The key is of one of these algorithms, by tag (`ed25519`, `p256`).
    Algorithm { accepted: Vec<String> },
}

impl Condition {
    /// The fact's name as data writes it.
    pub fn fact(&self) -> &'static str {
        match self {
            Self::LocalSocket {} => "local_socket",
            Self::OriginSite { .. } => "origin_site",
            Self::BrowserSession {} => "browser_session",
            Self::ForwardedBy { .. } => "forwarded_by",
            Self::Delegation {} => "delegation",
            Self::Custody { .. } => "custody",
            Self::Algorithm { .. } => "algorithm",
        }
    }

    /// Each value the condition names is one this build knows; a list names
    /// at least one value and none twice.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::OriginSite { site } => crate::identity::validate_canonical_site_id(site)
                .map_err(|error| format!("site: {error:#}")),
            Self::ForwardedBy { node } => {
                lillux::crypto::Fingerprint::parse(node.strip_prefix("fp:").unwrap_or(node))
                    .map(|_| ())
                    .map_err(|_| format!("node {node:?} is not a key fingerprint"))
            }
            Self::Custody { accepted } => {
                non_empty_distinct(accepted, "custody")?;
                if accepted.contains(&KeyCustody::Unknown) {
                    return Err("accepted names a custody this node does not know".to_owned());
                }
                Ok(())
            }
            Self::Algorithm { accepted } => {
                non_empty_distinct(accepted, "algorithm")?;
                for tag in accepted {
                    if !KNOWN_ALGORITHMS.contains(&tag.as_str()) {
                        return Err(format!("accepted names unknown algorithm {tag:?}"));
                    }
                }
                Ok(())
            }
            Self::LocalSocket {} | Self::BrowserSession {} | Self::Delegation {} => Ok(()),
        }
    }
}

/// The algorithm tags a key can carry (`lillux::crypto::KeyAlgorithm::tag`).
const KNOWN_ALGORITHMS: [&str; 2] = [
    lillux::crypto::KeyAlgorithm::Ed25519.tag(),
    lillux::crypto::KeyAlgorithm::P256.tag(),
];

fn non_empty_distinct<T: PartialEq>(values: &[T], what: &str) -> Result<(), String> {
    if values.is_empty() {
        return Err(format!("accepted must name at least one {what}"));
    }
    if values
        .iter()
        .enumerate()
        .any(|(index, value)| values[..index].contains(value))
    {
        return Err(format!("accepted names a {what} twice"));
    }
    Ok(())
}

#[cfg(test)]
#[path = "condition_tests.rs"]
mod tests;
