//! The facts about how a request arrived, or how its key is held, that a
//! grant or a role may require. The kinds of fact are a closed list because
//! each needs its own verification at admission; which of them a grant or a
//! role requires is data.
//!
//! Admission produces a request's facts ([`RequestFacts`]); [`Condition::judge`]
//! is the one comparison of a required fact with them, and a refusal names
//! the fact, what was wanted and what was found.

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
    /// The node runs under a host class that enforces what a member's tool
    /// needs (an enforcing backend, required process scopes and the member
    /// tool floor), judged from the isolation policy it booted under.
    HostEnforcesToolLimits {},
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
            Self::HostEnforcesToolLimits {} => "host_enforces_tool_limits",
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
            Self::LocalSocket {}
            | Self::BrowserSession {}
            | Self::Delegation {}
            | Self::HostEnforcesToolLimits {} => Ok(()),
        }
    }
}

/// Who vouches for a key's custody fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustodyProof {
    /// The node found the key file present itself, among the key files its
    /// own config names (its own key, the configured operator's key). It
    /// checks that the file is there, not what it holds.
    FoundByNode,
    /// The key's holder stated it in its principal record; the node cannot
    /// check it.
    StatedByDevice,
    /// The key's holder stated it when it ran the node's first run, and the
    /// node's genesis record holds it; the node cannot check it.
    StatedAtGenesis,
    /// The key's grant records it as stated when the grant was issued (by
    /// the issuer that passed it on, or when a rotation moved a first
    /// holder's grant to a new key); the node cannot check it.
    StatedAtAuthorization,
    /// The node's own record of the key (its genesis or the grant that
    /// passed something on to it) and the key's pinned principal record
    /// state different custodies. Nothing is accepted until one key replaces
    /// the other.
    Conflicting {
        stated: KeyCustody,
        at: NodeStatement,
        record: KeyCustody,
    },
}

/// Where the node itself recorded a custody someone stated for a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeStatement {
    /// The node's genesis record, for a key it names as a holder's.
    Genesis,
    /// The grant passed on to the key, as its issuer stated it.
    Authorization,
}

impl NodeStatement {
    fn says(self) -> &'static str {
        match self {
            Self::Genesis => "genesis states",
            Self::Authorization => "its authorization states",
        }
    }
}

impl CustodyProof {
    pub fn label(self) -> &'static str {
        match self {
            Self::FoundByNode => {
                "found by the node: a key file the node's own config names is present"
            }
            Self::StatedByDevice => "stated by the device",
            Self::StatedAtGenesis => "stated at genesis",
            Self::StatedAtAuthorization => "stated at authorization on its grant",
            Self::Conflicting {
                at: NodeStatement::Genesis,
                ..
            } => "stated differently at genesis and by the device",
            Self::Conflicting {
                at: NodeStatement::Authorization,
                ..
            } => "stated differently at authorization and by the device",
        }
    }
}

/// The verified facts about how one request arrived and how its key is held.
/// Each field is set only by the admission step that verified it; a field
/// left at its default is a fact the request does not carry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestFacts {
    /// It arrived on the node's operator socket.
    pub local_socket: bool,
    /// The origin site the node authenticated (`site:<name>`).
    pub origin_site: Option<String>,
    /// It came through a browser session the node admitted.
    pub browser_session: bool,
    /// The node (bare fingerprint hex) whose co-signature verified.
    pub forwarded_by: Option<String>,
    /// It was made under a delegation that verified.
    pub delegation: bool,
    /// Where the key's private half is held, and who says so.
    pub custody: Option<(KeyCustody, CustodyProof)>,
    /// The key's algorithm tag.
    pub algorithm: Option<String>,
    /// The node's running host class enforces what a member's tool needs.
    /// A fact of the node, set wherever a launch is judged.
    #[serde(default)]
    pub host_enforces_tool_limits: bool,
}

/// A required fact the request does not carry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the request lacks the fact `{fact}` its grant requires: wanted {wanted}, found {found}")]
pub struct ConditionUnmet {
    pub fact: &'static str,
    pub wanted: String,
    pub found: String,
}

impl ConditionUnmet {
    pub fn code(&self) -> &'static str {
        "condition_unmet"
    }
}

impl Condition {
    /// Whether `facts` carry the fact this condition requires.
    pub fn judge(&self, facts: &RequestFacts) -> Result<(), ConditionUnmet> {
        // Destructured so that a fact added to either list must be judged.
        let RequestFacts {
            local_socket,
            origin_site,
            browser_session,
            forwarded_by,
            delegation,
            custody,
            algorithm,
            host_enforces_tool_limits,
        } = facts;
        let unmet = |wanted: String, found: String| ConditionUnmet {
            fact: self.fact(),
            wanted,
            found,
        };
        let flag = |held: bool, wanted: &str| {
            if held {
                Ok(())
            } else {
                Err(unmet(wanted.to_owned(), "none".to_owned()))
            }
        };
        match self {
            Self::LocalSocket {} => flag(*local_socket, "the node's operator socket"),
            Self::BrowserSession {} => flag(*browser_session, "a browser session"),
            Self::Delegation {} => flag(*delegation, "a delegation"),
            Self::OriginSite { site } => match origin_site {
                Some(found) if found == site => Ok(()),
                found => Err(unmet(site.clone(), shown(found.as_deref()))),
            },
            Self::ForwardedBy { node } => {
                let wanted = node.strip_prefix("fp:").unwrap_or(node);
                match forwarded_by {
                    Some(found) if found == wanted => Ok(()),
                    found => Err(unmet(format!("fp:{wanted}"), shown(found.as_deref()))),
                }
            }
            Self::Custody { accepted } => {
                let wanted = accepted
                    .iter()
                    .map(|value| custody_word(*value))
                    .collect::<Vec<_>>()
                    .join(" or ");
                match custody {
                    // Two statements that disagree are refused whatever is
                    // wanted, naming both.
                    Some((_, CustodyProof::Conflicting { stated, at, record })) => Err(unmet(
                        wanted,
                        format!(
                            "custody_conflict ({} {}, the pinned record states {})",
                            at.says(),
                            custody_word(*stated),
                            custody_word(*record)
                        ),
                    )),
                    // A key file on this node's volume counts only when the
                    // node found it; stated, it is never accepted.
                    Some((KeyCustody::NodeVolumeFile, proof))
                        if *proof != CustodyProof::FoundByNode =>
                    {
                        Err(unmet(
                            wanted,
                            format!(
                                "node_volume_file ({}, not found by the node)",
                                proof.label()
                            ),
                        ))
                    }
                    Some((value, _)) if accepted.contains(value) => Ok(()),
                    Some((value, proof)) => Err(unmet(
                        wanted,
                        format!("{} ({})", custody_word(*value), proof.label()),
                    )),
                    None => Err(unmet(wanted, "none stated".to_owned())),
                }
            }
            Self::Algorithm { accepted } => match algorithm {
                Some(found) if accepted.contains(found) => Ok(()),
                found => Err(unmet(accepted.join(" or "), shown(found.as_deref()))),
            },
            Self::HostEnforcesToolLimits {} => {
                if *host_enforces_tool_limits {
                    Ok(())
                } else {
                    Err(unmet(
                        "a host class that enforces a member's tool limits".to_owned(),
                        "absent".to_owned(),
                    ))
                }
            }
        }
    }
}

/// Where the key `fingerprint` (bare hex) is held, as a custody condition
/// judges it. The node finds a key itself only among the key files its own
/// config names: its node key (`node_fingerprint`), and the configured
/// operator's key file under `app_root`, matched by the operator's public
/// identity and the file's presence (no private key is read). Any other
/// custody is stated: by the node's genesis record, for a key it names as a
/// holder's; by the issuer that passed the key's grant on (`authorized`,
/// from that grant); and by the key's principal record in `trust`. The node's
/// own record is genesis, else the grant. Where it and the pinned record both
/// state one and they differ, the answer is a conflict that no condition
/// accepts; a genesis record that does not read is treated the same way. The
/// live admission and a stopped-node call both work custody out here.
pub fn key_custody(
    app_root: &std::path::Path,
    node_fingerprint: &str,
    trust: &ryeos_engine::trust::TrustStore,
    fingerprint: &str,
    authorized: Option<KeyCustody>,
) -> Option<(KeyCustody, CustodyProof)> {
    if fingerprint == node_fingerprint || operator_key_on_volume(app_root, fingerprint) {
        return Some((KeyCustody::NodeVolumeFile, CustodyProof::FoundByNode));
    }
    let record = trust.stated_custody(fingerprint);
    let genesis = match crate::node_genesis::stated_at_genesis(app_root, fingerprint) {
        Ok(genesis) => genesis,
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "the node's genesis does not read");
            return Some((KeyCustody::Unknown, CustodyProof::StatedAtGenesis));
        }
    };
    let node_side = genesis
        .map(|custody| (custody, NodeStatement::Genesis))
        .or(authorized.map(|custody| (custody, NodeStatement::Authorization)));
    stated_custody(node_side, record)
}

/// Why a statement of where a key is held is not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodyRefusal {
    /// The statement names a value this build does not know.
    Unknown,
    /// The node's own records for the key disagree with each other, or its
    /// genesis does not read: no statement can be judged against them.
    RecordsDisagree,
    /// The statement contradicts what the node knows of the key: `known` is
    /// that, and `proof` how the node knows it.
    Conflict {
        known: KeyCustody,
        proof: CustodyProof,
    },
}

/// The custody a grant moving to `key` records. With a statement, it stands
/// unless it contradicts what the node already knows of the key (found on
/// its volume, a pinned record, its genesis), which is a conflict. With none,
/// what the node knows stands, or nothing when it knows nothing. Live pass-on
/// and a key rotation both judge a grant's new key through this one rule.
pub fn judge_stated_custody(
    app_root: &std::path::Path,
    node_fingerprint: &str,
    trust: &ryeos_engine::trust::TrustStore,
    key: &str,
    stated: Option<KeyCustody>,
) -> Result<Option<KeyCustody>, CustodyRefusal> {
    if stated == Some(KeyCustody::Unknown) {
        return Err(CustodyRefusal::Unknown);
    }
    let known = key_custody(app_root, node_fingerprint, trust, key, None);
    match (known, stated) {
        (Some((KeyCustody::Unknown, _)), _) => Err(CustodyRefusal::RecordsDisagree),
        (Some((known, proof)), Some(stated)) if known != stated => {
            Err(CustodyRefusal::Conflict { known, proof })
        }
        (Some((known, _)), None) => Ok(Some(known)),
        (_, stated) => Ok(stated),
    }
}

/// The one answer two custody statements give, the node's own record's and
/// the pinned record's: either alone, both when they agree, a conflict when
/// they differ.
pub fn stated_custody(
    node_side: Option<(KeyCustody, NodeStatement)>,
    record: Option<KeyCustody>,
) -> Option<(KeyCustody, CustodyProof)> {
    let proof = |at| match at {
        NodeStatement::Genesis => CustodyProof::StatedAtGenesis,
        NodeStatement::Authorization => CustodyProof::StatedAtAuthorization,
    };
    match (node_side, record) {
        (Some((stated, at)), Some(record)) if stated != record => Some((
            KeyCustody::Unknown,
            CustodyProof::Conflicting { stated, at, record },
        )),
        (Some((stated, at)), _) => Some((stated, proof(at))),
        (None, Some(record)) => Some((record, CustodyProof::StatedByDevice)),
        (None, None) => None,
    }
}

/// Whether `fingerprint` is the configured operator's, by the operator's
/// public identity, and the operator's key file is present on this node's
/// volume at the path the node's layout names.
fn operator_key_on_volume(app_root: &std::path::Path, fingerprint: &str) -> bool {
    let Ok(operator) = crate::operator_identity::OperatorPublicIdentity::load(app_root) else {
        return false;
    };
    if operator.fingerprint() != fingerprint {
        return false;
    }
    let path =
        ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).operator_signing_key_path();
    std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.file_type().is_file())
}

/// Whether any of `conditions` asks where the key is held, so admission
/// works out custody only when something will judge it.
pub fn names_custody(conditions: &[Condition]) -> bool {
    conditions
        .iter()
        .any(|condition| matches!(condition, Condition::Custody { .. }))
}

/// Judge every condition; the first unmet one refuses.
pub fn judge_all(conditions: &[Condition], facts: &RequestFacts) -> Result<(), ConditionUnmet> {
    conditions
        .iter()
        .try_for_each(|condition| condition.judge(facts))
}

fn shown(found: Option<&str>) -> String {
    found.unwrap_or("none").to_owned()
}

fn custody_word(custody: KeyCustody) -> &'static str {
    match custody {
        KeyCustody::File => "file",
        KeyCustody::HardwareStore => "hardware_store",
        KeyCustody::BrowserNonExtractable => "browser_non_extractable",
        KeyCustody::NodeVolumeFile => "node_volume_file",
        KeyCustody::Unknown => "unknown",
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

#[cfg(test)]
#[path = "condition_judge_tests.rs"]
mod judge_tests;

#[cfg(test)]
mod judge_stated_custody_tests {
    use super::*;

    #[test]
    fn a_genesis_that_does_not_read_is_the_nodes_records_disagreeing() {
        let root = tempfile::tempdir().unwrap();
        let path = ryeos_engine::roots::RuntimeRoot::new(root.path().to_path_buf())
            .operator_genesis_path();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "not a genesis").unwrap();
        let trust = ryeos_engine::trust::TrustStore::empty();
        let key = "a".repeat(64);
        for stated in [None, Some(KeyCustody::File)] {
            assert_eq!(
                judge_stated_custody(root.path(), &"b".repeat(64), &trust, &key, stated),
                Err(CustodyRefusal::RecordsDisagree)
            );
        }
        assert_eq!(
            judge_stated_custody(
                root.path(),
                &"b".repeat(64),
                &trust,
                &key,
                Some(KeyCustody::Unknown)
            ),
            Err(CustodyRefusal::Unknown)
        );
    }
}
