//! Which principal a key speaks for on this node, decided only from the
//! node's own signed signer registry.
//!
//! Two parts:
//! - [`SuccessionGraph`]: the key-succession graph read from the node-signed
//!   records and key-event chain. It states facts (each key's role, status
//!   and the predecessor its `succeeded` event names) and decides nothing.
//!   Every consumer of key succession reads this one graph.
//! - The ownership policy ([`SuccessionGraph::ownership_of`]): a key's owner
//!   is the solo principal of the root of its backward succession chain.
//!   A key whose record is `retired` or `revoked` owns nothing and speaks
//!   for nothing. Revocation is per key: successors recorded before a
//!   revocation keep the principal, because a succession can only be
//!   recorded while the old key is not revoked, needs the operator's signed
//!   request, and the event log order is node-signed. A key with no record
//!   (a stranger, a remote pusher, a browser key, the node key) speaks for
//!   its own solo principal.
//!
//! Capacity reads the same graph with its own, different policy (a revoked
//! link cuts everything after it, because there the question is whether the
//! issuer's signatures verify). The policies are separate functions over
//! the one graph.
//!
//! Inputs are only the loaded node-signed records and event chain. Nothing
//! here takes a request field, a project tree, a remote result, a bundle or
//! an unsigned file. A principal standing never authorizes anything except
//! project ownership: grants, scopes, sessions and thread reads stay per
//! key.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ryeos_state::principal_id::PrincipalId;
use serde::{Deserialize, Serialize};

use super::principal_pin::PrincipalPinEntry;
use super::principal_record::PrincipalKeyState;
use super::registry::{SignerRecord, SignerRole, SignerStatus, TrustEvent, TrustEventKind};

/// One key in the succession graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuccessionNode {
    pub fingerprint: String,
    pub role: SignerRole,
    pub status: SignerStatus,
    /// The key whose succession statement admitted this one, from its
    /// `succeeded` event. `None` for a key pinned any other way.
    pub predecessor: Option<String>,
}

/// The node's key-succession graph.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SuccessionGraph {
    nodes: BTreeMap<String, SuccessionNode>,
    /// Successor fingerprints per predecessor, in event-chain order.
    successors: BTreeMap<String, Vec<String>>,
    /// Principal records the node pinned ([`Self::with_principal_records`]).
    pinned: Vec<PrincipalPinEntry>,
    /// For each key a pinned record retired whose node-signed holdings record
    /// verified: the digests of the content the node held signed by it when
    /// the record retiring it was pinned. A retired key absent here holds
    /// nothing.
    principal_key_holdings: BTreeMap<String, Arc<BTreeSet<String>>>,
}

/// How a key's owner was resolved: exactly three sources, each something the
/// principal itself established (its own key, a recorded succession, or its
/// signed principal record). The payloads are evidence a receipt can carry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OwnerVia {
    /// The key is the root of its own principal.
    Solo,
    /// The key descends by recorded succession from `root`.
    Lineage { root: String },
    /// A pinned principal record names the key as active. `principal_head`
    /// is the digest of the record's last event when it was read.
    Record { principal_head: String },
}

/// A key's owning principal on this node.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedOwner {
    pub principal: PrincipalId,
    pub via: OwnerVia,
}

/// Why a key has no owner on this node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerRefusal {
    /// The key's record is retired or revoked: it no longer acts.
    KeyNotActive { status: SignerStatus },
    /// The value is not a key fingerprint.
    NotAFingerprint(String),
    /// The store has no node registry to resolve against (a store rebuilt
    /// from a launch envelope or built in memory).
    Unavailable,
    /// The succession chain loops through these keys. Valid operations
    /// cannot produce a cycle, so the registry is damaged.
    ChainCorrupt { keys: Vec<String> },
    /// A pinned principal record names the key for a principal other than
    /// the one a second source (another record or a succession lineage)
    /// gives it. A key has one owner, so it has none until the
    /// disagreement is resolved.
    RecordConflict { key: String },
}

impl OwnerRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::KeyNotActive { .. } => "owner_key_not_active",
            Self::NotAFingerprint(_) => "owner_not_a_key_fingerprint",
            Self::Unavailable => "owner_resolution_unavailable",
            Self::ChainCorrupt { .. } => "owner_chain_corrupt",
            Self::RecordConflict { .. } => "owner_record_conflict",
        }
    }
}

impl std::fmt::Display for OwnerRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeyNotActive { status } => write!(
                formatter,
                "owner_key_not_active: the key is {} on this node and owns no project namespace",
                status.as_str()
            ),
            Self::NotAFingerprint(detail) => {
                write!(formatter, "owner_not_a_key_fingerprint: {detail}")
            }
            Self::Unavailable => formatter.write_str(
                "owner_resolution_unavailable: this trust store holds no node registry to resolve a project owner",
            ),
            Self::RecordConflict { key } => write!(
                formatter,
                "owner_record_conflict: key {key} is named by a pinned principal record and \
                 also joined to a different principal by another record or a succession \
                 lineage; unpin one of the records"
            ),
            Self::ChainCorrupt { keys } => write!(
                formatter,
                "owner_chain_corrupt: the key succession chain loops through {}; the signer \
                 registry is damaged; restore it from a backup of the node state",
                keys.join(" -> ")
            ),
        }
    }
}

impl std::error::Error for OwnerRefusal {}

impl SuccessionGraph {
    /// Build the graph from verified records and the verified event chain.
    /// A `succeeded` event names its predecessor; each key has at most one
    /// (the registry writer skips a key that already has a record). If the
    /// chain ever held two for one key, the first in chain order is kept.
    pub fn build(records: &[SignerRecord], chain: &[TrustEvent]) -> Self {
        let mut nodes: BTreeMap<String, SuccessionNode> = records
            .iter()
            .map(|record| {
                (
                    record.fingerprint.clone(),
                    SuccessionNode {
                        fingerprint: record.fingerprint.clone(),
                        role: record.role,
                        status: record.status,
                        predecessor: None,
                    },
                )
            })
            .collect();
        let mut successors: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for event in chain {
            if event.kind != TrustEventKind::Succeeded {
                continue;
            }
            let Some(predecessor) = event.predecessor.as_ref() else {
                continue;
            };
            let Some(node) = nodes.get_mut(&event.signer) else {
                continue;
            };
            if node.predecessor.is_some() || predecessor == &event.signer {
                continue;
            }
            node.predecessor = Some(predecessor.clone());
            successors
                .entry(predecessor.clone())
                .or_default()
                .push(event.signer.clone());
        }
        Self {
            nodes,
            successors,
            pinned: Vec::new(),
            principal_key_holdings: BTreeMap::new(),
        }
    }

    /// This graph with the principal records the node pinned. A record names
    /// the keys that speak for its principal and their states; how it combines
    /// with lineage is decided in [`Self::ownership_of`].
    pub fn with_principal_records(mut self, pins: Vec<PrincipalPinEntry>) -> Self {
        self.pinned = pins;
        self
    }

    /// This graph with `digests` recorded as the holdings of `fingerprint`
    /// (bare hex), a key a pinned record retired. Replaces any holdings it
    /// had.
    pub fn with_principal_key_holdings(
        mut self,
        fingerprint: &str,
        digests: BTreeSet<String>,
    ) -> Self {
        self.principal_key_holdings
            .insert(fingerprint.to_owned(), Arc::new(digests));
        self
    }

    /// Whether the node held the content named by `statement_digest` (bare
    /// hex or `sha256:`-tagged) signed by `fingerprint` when the record
    /// retiring that key was pinned.
    pub fn principal_key_holds(&self, fingerprint: &str, statement_digest: &str) -> bool {
        let bare = statement_digest
            .strip_prefix("sha256:")
            .unwrap_or(statement_digest);
        self.principal_key_holdings
            .get(fingerprint)
            .is_some_and(|held| held.contains(bare))
    }

    /// The pinned principal records, for doctor.
    pub fn principal_records(&self) -> &[PrincipalPinEntry] {
        &self.pinned
    }

    /// The principal and state a pinned record gives `fingerprint` (bare
    /// hex), or `None` when no pinned record names it. If records of two
    /// principals name it, the first in pin order is returned; the resolver
    /// refuses such a key as a conflict.
    pub fn record_state_of(&self, fingerprint: &str) -> Option<(PrincipalId, PrincipalKeyState)> {
        self.record_holds(fingerprint)
            .into_iter()
            .next()
            .map(|(principal, state, _head)| (principal, state))
    }

    /// Every pinned record that names `fingerprint`: its principal, the key's
    /// state in it and the record's head digest.
    fn record_holds(&self, fingerprint: &str) -> Vec<(PrincipalId, PrincipalKeyState, String)> {
        let named = format!("fp:{fingerprint}");
        self.pinned
            .iter()
            .filter_map(|entry| {
                entry.record.key_state(&named).map(|state| {
                    (
                        entry.principal.clone(),
                        state,
                        entry.record.head_digest().to_owned(),
                    )
                })
            })
            .collect()
    }

    /// The key's node, when the registry holds a record for it.
    pub fn node(&self, fingerprint: &str) -> Option<&SuccessionNode> {
        self.nodes.get(fingerprint)
    }

    /// The keys whose succession events name `fingerprint` as predecessor,
    /// in event-chain order.
    pub fn successors(&self, fingerprint: &str) -> impl Iterator<Item = &SuccessionNode> {
        self.successors
            .get(fingerprint)
            .into_iter()
            .flatten()
            .filter_map(|successor| self.nodes.get(successor))
    }

    /// The root of `fingerprint`'s backward chain: follow predecessors until
    /// a key with none (or one the registry holds no record for). A chain
    /// that loops is refused as `owner_chain_corrupt`, naming the keys.
    pub fn root_of(&self, fingerprint: &str) -> Result<String, OwnerRefusal> {
        let mut current = fingerprint.to_owned();
        let mut seen = vec![current.clone()];
        while let Some(predecessor) = self
            .nodes
            .get(&current)
            .and_then(|node| node.predecessor.clone())
        {
            if seen.contains(&predecessor) {
                seen.push(predecessor);
                return Err(OwnerRefusal::ChainCorrupt { keys: seen });
            }
            seen.push(predecessor.clone());
            current = predecessor;
        }
        Ok(current)
    }

    /// The ownership policy. `fingerprint` is `fp:<64 lowercase hex>`
    /// without the prefix (the registry's spelling).
    pub fn ownership_of(&self, fingerprint: &str) -> Result<ResolvedOwner, OwnerRefusal> {
        let solo = |key: &str| {
            PrincipalId::solo(&format!("fp:{key}"))
                .map_err(|error| OwnerRefusal::NotAFingerprint(format!("{error:#}")))
        };
        if let Some(node) = self.nodes.get(fingerprint)
            && node.status != SignerStatus::Active
        {
            return Err(OwnerRefusal::KeyNotActive {
                status: node.status,
            });
        }
        if let Some((principal, state, head)) = self.single_record_hold(fingerprint)? {
            match state {
                PrincipalKeyState::Retired => {
                    return Err(OwnerRefusal::KeyNotActive {
                        status: SignerStatus::Retired,
                    });
                }
                PrincipalKeyState::Revoked => {
                    return Err(OwnerRefusal::KeyNotActive {
                        status: SignerStatus::Revoked,
                    });
                }
                PrincipalKeyState::Active => {}
            }
            self.record_agrees_with_lineage(fingerprint, &principal)?;
            return Ok(ResolvedOwner {
                principal,
                via: OwnerVia::Record {
                    principal_head: head,
                },
            });
        }
        if self.nodes.contains_key(fingerprint) {
            let root = self.root_of(fingerprint)?;
            if root != fingerprint {
                return Ok(ResolvedOwner {
                    principal: solo(&root)?,
                    via: OwnerVia::Lineage { root },
                });
            }
        }
        Ok(ResolvedOwner {
            principal: solo(fingerprint)?,
            via: OwnerVia::Solo,
        })
    }

    /// The one pinned-record hold on `fingerprint`, or `None` when no record
    /// names it. Records of two different principals naming the key are a
    /// conflict.
    fn single_record_hold(
        &self,
        fingerprint: &str,
    ) -> Result<Option<(PrincipalId, PrincipalKeyState, String)>, OwnerRefusal> {
        let holds = self.record_holds(fingerprint);
        let Some(first) = holds.first() else {
            return Ok(None);
        };
        if holds.iter().any(|(other, _, _)| *other != first.0) {
            return Err(OwnerRefusal::RecordConflict {
                key: fingerprint.to_owned(),
            });
        }
        Ok(Some(first.clone()))
    }

    /// The one-owner rule for a key a pinned record names: the registry
    /// lineage root (when the key has a lineage or roots one) must name the
    /// record's principal, or the key is a conflict.
    fn record_agrees_with_lineage(
        &self,
        fingerprint: &str,
        principal: &PrincipalId,
    ) -> Result<(), OwnerRefusal> {
        let conflict = || OwnerRefusal::RecordConflict {
            key: fingerprint.to_owned(),
        };
        if self.nodes.contains_key(fingerprint) {
            let root = self.root_of(fingerprint)?;
            if root != fingerprint || self.successors.contains_key(fingerprint) {
                let root_principal = PrincipalId::solo(&format!("fp:{root}"))
                    .map_err(|error| OwnerRefusal::NotAFingerprint(format!("{error:#}")))?;
                if root_principal != *principal {
                    return Err(conflict());
                }
            }
        }
        Ok(())
    }

    /// The principal a signature by `fingerprint` speaks for when it is
    /// verified, for judging signed items (`own:` scopes) and stored
    /// statements (endorsements), never for acting: acting goes through
    /// [`Self::ownership_of`].
    ///
    /// A key the registry holds revoked speaks for no one; a record's vouch
    /// never revives it. When a pinned principal record names the key it
    /// decides the principal (after the one-owner rule: a lineage naming a
    /// different principal is `owner_record_conflict`): an active key speaks
    /// for the record's principal; a key the record revoked does only for a
    /// statement whose digest the record vouches (`statement_digest`; `None`
    /// vouches for nothing); a key the record retired does for a statement
    /// whose digest the node held signed by it when the retiring record was
    /// pinned (its principal-key holdings) or the record vouches, and for no
    /// other, so a statement made with the key after it left the principal's
    /// hands speaks for no one. With `None` for a retired key the question
    /// is only whose key it was (for display and launch scoping), and the
    /// record's principal is the answer. With no
    /// record naming the key, an active or retired registry key speaks for
    /// the solo principal of its chain root and a key with no registry
    /// record for none.
    pub fn signing_principal_of(
        &self,
        fingerprint: &str,
        statement_digest: Option<&str>,
    ) -> Result<Option<PrincipalId>, OwnerRefusal> {
        if let Some(node) = self.nodes.get(fingerprint)
            && node.status == SignerStatus::Revoked
        {
            return Ok(None);
        }
        if let Some((principal, state, _)) = self.single_record_hold(fingerprint)? {
            self.record_agrees_with_lineage(fingerprint, &principal)?;
            let named = format!("fp:{fingerprint}");
            let vouched = |digest: &str| {
                self.pinned.iter().any(|entry| {
                    entry.principal == principal && entry.record.is_vouched(&named, digest)
                })
            };
            return Ok(match state {
                PrincipalKeyState::Active => Some(principal),
                PrincipalKeyState::Retired => match statement_digest {
                    None => Some(principal),
                    Some(digest) => (self.principal_key_holds(fingerprint, digest)
                        || vouched(digest))
                    .then_some(principal),
                },
                PrincipalKeyState::Revoked => {
                    statement_digest.is_some_and(vouched).then_some(principal)
                }
            });
        }
        if !self.nodes.contains_key(fingerprint) {
            return Ok(None);
        }
        let root = self.root_of(fingerprint)?;
        PrincipalId::solo(&format!("fp:{root}"))
            .map(Some)
            .map_err(|error| OwnerRefusal::NotAFingerprint(format!("{error:#}")))
    }

    /// The content a pinned principal record still lets `fingerprint` (bare
    /// hex) stand behind, as bare hex digests, or `None` when no record limits
    /// it. This is [`Self::signing_principal_of`] with a digest, written out
    /// as a set so a store without the graph (a launched runtime, a config
    /// loader) can judge the same way: a key the record retired stands for
    /// its principal-key holdings and every digest the record vouches for it;
    /// a key the record revoked stands only for vouched digests; a key named
    /// by records of two principals, or by a record its lineage disagrees
    /// with, stands for nothing (`owner_record_conflict` for any digest). An
    /// active key, and a key no record names, is not limited by records.
    pub fn principal_standing_digests(&self, fingerprint: &str) -> Option<BTreeSet<String>> {
        let (principal, state) = match self.single_record_hold(fingerprint) {
            Ok(Some((principal, state, _))) => (principal, state),
            Ok(None) => return None,
            Err(_) => return Some(BTreeSet::new()),
        };
        match self.record_agrees_with_lineage(fingerprint, &principal) {
            Ok(()) => {}
            Err(OwnerRefusal::RecordConflict { .. }) => return Some(BTreeSet::new()),
            // Any other failure answers no principal and refuses nothing,
            // exactly as the digest form does.
            Err(_) => return None,
        }
        if state == PrincipalKeyState::Active {
            return None;
        }
        let named = format!("fp:{fingerprint}");
        let mut digests: BTreeSet<String> = self
            .pinned
            .iter()
            .filter(|entry| entry.principal == principal)
            .flat_map(|entry| entry.record.vouched_bare_digests(&named))
            .collect();
        if state == PrincipalKeyState::Retired
            && let Some(held) = self.principal_key_holdings.get(fingerprint)
        {
            digests.extend(held.iter().cloned());
        }
        Some(digests)
    }

    /// Keys whose succession chain is corrupt (loops), for doctor.
    pub fn corrupt_chains(&self) -> Vec<OwnerRefusal> {
        self.nodes
            .keys()
            .filter_map(|key| self.root_of(key).err())
            .collect()
    }

    /// Every principal some key in this registry roots, with its root key
    /// and the currently active keys that speak for it. For doctor and
    /// `trust list`, so an operator can read `pid:v1:` scopes.
    pub fn principals(&self) -> Vec<PrincipalSummary> {
        let mut by_root: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for node in self.nodes.values() {
            let Ok(root) = self.root_of(&node.fingerprint) else {
                continue;
            };
            let entry = by_root.entry(root).or_default();
            if node.status == SignerStatus::Active {
                entry.push(node.fingerprint.clone());
            }
        }
        let mut summaries: Vec<PrincipalSummary> = by_root
            .into_iter()
            .filter_map(|(root, current_keys)| {
                Some(PrincipalSummary {
                    principal: PrincipalId::solo(&format!("fp:{root}")).ok()?,
                    root_key: root,
                    current_keys,
                })
            })
            .collect();
        for entry in &self.pinned {
            let bare = |fp: &str| fp.strip_prefix("fp:").unwrap_or(fp).to_owned();
            let active: Vec<String> = entry
                .record
                .keys()
                .filter(|(_, state)| *state == PrincipalKeyState::Active)
                .map(|(fp, _)| bare(fp))
                .collect();
            if let Some(existing) = summaries
                .iter_mut()
                .find(|summary| summary.principal == entry.principal)
            {
                for key in active {
                    if !existing.current_keys.contains(&key) {
                        existing.current_keys.push(key);
                    }
                }
            } else if let Some((root, _)) = entry.record.keys().next() {
                summaries.push(PrincipalSummary {
                    principal: entry.principal.clone(),
                    root_key: bare(root),
                    current_keys: active,
                });
            }
        }
        summaries
    }
}

/// One principal as the registry sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalSummary {
    pub principal: PrincipalId,
    pub root_key: String,
    pub current_keys: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::trust::registry::SignerScope;

    fn fp(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn record(byte: u8, role: SignerRole, status: SignerStatus) -> SignerRecord {
        let key = lillux::crypto::SigningKey::from_bytes(&[byte; 32]).verifying_key();
        let mut record = SignerRecord::new(
            &key,
            &format!("k{byte}"),
            role,
            SignerScope::operator_default(),
            status,
        );
        record.fingerprint = fp(byte);
        record
    }

    fn succeeded(seq: u64, signer: u8, predecessor: u8) -> TrustEvent {
        TrustEvent {
            schema: "x".into(),
            seq,
            previous: None,
            kind: TrustEventKind::Succeeded,
            signer: fp(signer),
            record_digest: String::new(),
            request_digest: String::new(),
            operator: String::new(),
            predecessor: Some(fp(predecessor)),
        }
    }

    fn solo(byte: u8) -> PrincipalId {
        PrincipalId::solo(&format!("fp:{}", fp(byte))).unwrap()
    }

    #[test]
    fn a_key_with_no_record_speaks_for_its_own_solo_principal() {
        let graph = SuccessionGraph::build(&[], &[]);
        let owner = graph.ownership_of(&fp(9)).unwrap();
        assert_eq!(owner.principal, solo(9));
        assert_eq!(owner.via, OwnerVia::Solo);
    }

    #[test]
    fn a_rotated_successor_keeps_the_root_principal_and_the_retired_root_owns_nothing() {
        let records = [
            record(1, SignerRole::Operator, SignerStatus::Retired),
            record(2, SignerRole::Operator, SignerStatus::Active),
        ];
        let graph = SuccessionGraph::build(&records, &[succeeded(1, 2, 1)]);
        let owner = graph.ownership_of(&fp(2)).unwrap();
        assert_eq!(owner.principal, solo(1));
        assert_eq!(owner.via, OwnerVia::Lineage { root: fp(1) });
        assert_eq!(
            graph.ownership_of(&fp(1)).unwrap_err(),
            OwnerRefusal::KeyNotActive {
                status: SignerStatus::Retired
            }
        );
    }

    #[test]
    fn revoking_a_retired_root_keeps_the_successor_principal() {
        let records = [
            record(1, SignerRole::Operator, SignerStatus::Revoked),
            record(2, SignerRole::Operator, SignerStatus::Active),
        ];
        let graph = SuccessionGraph::build(&records, &[succeeded(1, 2, 1)]);
        assert_eq!(graph.ownership_of(&fp(2)).unwrap().principal, solo(1));
        assert_eq!(
            graph.ownership_of(&fp(1)).unwrap_err().code(),
            "owner_key_not_active"
        );
    }

    #[test]
    fn a_revoked_successor_owns_nothing() {
        let records = [
            record(1, SignerRole::Operator, SignerStatus::Retired),
            record(2, SignerRole::Operator, SignerStatus::Revoked),
            record(3, SignerRole::Operator, SignerStatus::Active),
        ];
        let graph = SuccessionGraph::build(&records, &[succeeded(1, 2, 1), succeeded(2, 3, 2)]);
        assert!(graph.ownership_of(&fp(2)).is_err());
        assert_eq!(graph.ownership_of(&fp(3)).unwrap().principal, solo(1));
    }

    #[test]
    fn branching_successors_both_resolve_to_the_root() {
        let records = [
            record(1, SignerRole::Operator, SignerStatus::Retired),
            record(2, SignerRole::Operator, SignerStatus::Active),
            record(3, SignerRole::Operator, SignerStatus::Active),
        ];
        let graph = SuccessionGraph::build(&records, &[succeeded(1, 2, 1), succeeded(2, 3, 1)]);
        assert_eq!(graph.ownership_of(&fp(2)).unwrap().principal, solo(1));
        assert_eq!(graph.ownership_of(&fp(3)).unwrap().principal, solo(1));
        let successors: Vec<_> = graph
            .successors(&fp(1))
            .map(|node| node.fingerprint.clone())
            .collect();
        assert_eq!(successors, [fp(2), fp(3)]);
    }

    #[test]
    fn continuity_covers_every_signer_role() {
        for role in [
            SignerRole::Operator,
            SignerRole::Publisher,
            SignerRole::ProjectAuthor,
            SignerRole::Authoring,
        ] {
            let records = [
                record(1, role, SignerStatus::Retired),
                record(2, role, SignerStatus::Active),
            ];
            let graph = SuccessionGraph::build(&records, &[succeeded(1, 2, 1)]);
            assert_eq!(graph.ownership_of(&fp(2)).unwrap().principal, solo(1));
        }
    }

    #[test]
    fn a_cycle_in_a_corrupt_chain_is_refused_by_name() {
        let records = [
            record(1, SignerRole::Operator, SignerStatus::Active),
            record(2, SignerRole::Operator, SignerStatus::Active),
        ];
        // Each key names the other; the first event per key wins, so 2 has
        // predecessor 1 and 1 has predecessor 2.
        let graph = SuccessionGraph::build(&records, &[succeeded(1, 2, 1), succeeded(2, 1, 2)]);
        // A loop means a damaged registry: refused, naming the keys.
        for key in [fp(1), fp(2)] {
            assert_eq!(
                graph.ownership_of(&key).unwrap_err().code(),
                "owner_chain_corrupt"
            );
            assert_eq!(
                graph.signing_principal_of(&key, None).unwrap_err().code(),
                "owner_chain_corrupt"
            );
        }
        assert_eq!(graph.corrupt_chains().len(), 2);
        assert!(graph.principals().is_empty());
    }

    #[test]
    fn a_retired_key_still_stands_behind_its_statements_and_a_revoked_one_does_not() {
        let records = [
            record(1, SignerRole::Operator, SignerStatus::Retired),
            record(2, SignerRole::Operator, SignerStatus::Revoked),
            record(3, SignerRole::Operator, SignerStatus::Active),
        ];
        let graph = SuccessionGraph::build(&records, &[succeeded(1, 2, 1), succeeded(2, 3, 2)]);
        assert_eq!(
            graph.signing_principal_of(&fp(1), None).unwrap(),
            Some(solo(1))
        );
        assert_eq!(graph.signing_principal_of(&fp(2), None).unwrap(), None);
        assert_eq!(
            graph.signing_principal_of(&fp(3), None).unwrap(),
            Some(solo(1))
        );
        assert_eq!(graph.signing_principal_of(&fp(9), None).unwrap(), None);
        // Acting is separate: the retired key still owns nothing.
        assert!(graph.ownership_of(&fp(1)).is_err());
    }

    #[test]
    fn principals_list_root_and_current_keys() {
        let records = [
            record(1, SignerRole::Operator, SignerStatus::Retired),
            record(2, SignerRole::Operator, SignerStatus::Active),
            record(5, SignerRole::Publisher, SignerStatus::Active),
        ];
        let graph = SuccessionGraph::build(&records, &[succeeded(1, 2, 1)]);
        let principals = graph.principals();
        assert_eq!(principals.len(), 2);
        let operator = principals.iter().find(|p| p.root_key == fp(1)).unwrap();
        assert_eq!(operator.principal, solo(1));
        assert_eq!(operator.current_keys, [fp(2)]);
    }

    // ── Pinned principal records ───────────────────────────────────

    use super::super::principal_pin::PrincipalPinEntry;
    use super::super::principal_record::PrincipalEventKind;
    use super::super::principal_record::principal_record_vouching_for_tests;

    fn sk(byte: u8) -> lillux::crypto::SigningKey {
        lillux::crypto::SigningKey::from_bytes(&[byte; 32])
    }

    fn bare(key: &lillux::crypto::SigningKey) -> String {
        lillux::signature::compute_fingerprint(&key.verifying_key())
    }

    /// A pinned record rooted at `root` that adds each of `added`, then
    /// applies `later` as (kind, subject), all signed by the root.
    fn pinned(
        root: &lillux::crypto::SigningKey,
        added: &[&lillux::crypto::SigningKey],
        later: &[(PrincipalEventKind, &lillux::crypto::SigningKey)],
    ) -> PrincipalPinEntry {
        pinned_vouching(root, added, later, &[])
    }

    /// [`pinned`] whose `vouch` events carry `vouched`.
    fn pinned_vouching(
        root: &lillux::crypto::SigningKey,
        added: &[&lillux::crypto::SigningKey],
        later: &[(PrincipalEventKind, &lillux::crypto::SigningKey)],
        vouched: &[String],
    ) -> PrincipalPinEntry {
        let mut events: Vec<(
            PrincipalEventKind,
            &lillux::crypto::SigningKey,
            &lillux::crypto::SigningKey,
        )> = added
            .iter()
            .map(|key| (PrincipalEventKind::AddKey, root, *key))
            .collect();
        events.extend(later.iter().map(|(kind, key)| (*kind, root, *key)));
        let record = principal_record_vouching_for_tests(root, &events, vouched);
        let verified = record.verify().unwrap();
        PrincipalPinEntry {
            principal: verified.principal().clone(),
            pin_id: "pin".into(),
            record: verified,
        }
    }

    fn solo_of(key: &lillux::crypto::SigningKey) -> PrincipalId {
        PrincipalId::solo(&format!("fp:{}", bare(key))).unwrap()
    }

    fn reg(key: &lillux::crypto::SigningKey, status: SignerStatus) -> SignerRecord {
        SignerRecord::new(
            &key.verifying_key(),
            "k",
            SignerRole::Operator,
            SignerScope::operator_default(),
            status,
        )
    }

    fn succ(
        signer: &lillux::crypto::SigningKey,
        predecessor: &lillux::crypto::SigningKey,
    ) -> TrustEvent {
        TrustEvent {
            schema: "x".into(),
            seq: 1,
            previous: None,
            kind: TrustEventKind::Succeeded,
            signer: bare(signer),
            record_digest: String::new(),
            request_digest: String::new(),
            operator: String::new(),
            predecessor: Some(bare(predecessor)),
        }
    }

    #[test]
    fn a_pinned_record_makes_its_added_key_resolve_to_the_principal_via_the_record() {
        let (root, k2) = (sk(1), sk(2));
        let pin = pinned(&root, &[&k2], &[]);
        let head = pin.record.head_digest().to_owned();
        let graph = SuccessionGraph::build(&[], &[]).with_principal_records(vec![pin]);
        let owner = graph.ownership_of(&bare(&k2)).unwrap();
        assert_eq!(owner.principal, solo_of(&root));
        assert_eq!(
            owner.via,
            OwnerVia::Record {
                principal_head: head
            }
        );
        // The root resolves to the same principal.
        assert_eq!(
            graph.ownership_of(&bare(&root)).unwrap().principal,
            solo_of(&root)
        );
        // A key in no record is unchanged.
        let stranger = sk(7);
        let owner = graph.ownership_of(&bare(&stranger)).unwrap();
        assert_eq!(owner.principal, solo_of(&stranger));
        assert_eq!(owner.via, OwnerVia::Solo);
        assert_eq!(
            graph.record_state_of(&bare(&k2)),
            Some((solo_of(&root), PrincipalKeyState::Active))
        );
        assert_eq!(graph.record_state_of(&bare(&stranger)), None);
        // Doctor sees the principal and its active keys.
        let summary = graph.principals();
        assert_eq!(summary.len(), 1);
        assert_eq!(summary[0].principal, solo_of(&root));
        assert!(summary[0].current_keys.contains(&bare(&k2)));
    }

    #[test]
    fn a_retired_or_revoked_key_in_a_record_owns_nothing() {
        let (root, k2) = (sk(1), sk(2));
        for (kind, status) in [
            (PrincipalEventKind::RetireKey, SignerStatus::Retired),
            (PrincipalEventKind::RevokeKey, SignerStatus::Revoked),
        ] {
            let pin = pinned(&root, &[&k2], &[(kind, &k2)]);
            let graph = SuccessionGraph::build(&[], &[]).with_principal_records(vec![pin]);
            assert_eq!(
                graph.ownership_of(&bare(&k2)).unwrap_err(),
                OwnerRefusal::KeyNotActive { status }
            );
        }
    }

    #[test]
    fn two_records_naming_one_key_are_a_conflict() {
        let (root_a, root_b, shared) = (sk(1), sk(3), sk(2));
        let graph = SuccessionGraph::build(&[], &[]).with_principal_records(vec![
            pinned(&root_a, &[&shared], &[]),
            pinned(&root_b, &[&shared], &[]),
        ]);
        let refusal = graph.ownership_of(&bare(&shared)).unwrap_err();
        assert_eq!(refusal.code(), "owner_record_conflict");
        assert!(refusal.to_string().starts_with("owner_record_conflict"));
        // Each root alone still resolves.
        assert!(graph.ownership_of(&bare(&root_a)).is_ok());
    }

    #[test]
    fn a_record_against_the_lineage_of_another_principal_is_a_conflict() {
        let (root, k2) = (sk(1), sk(2));
        // k2 descends from another root by registry succession.
        let other = sk(5);
        let records = [
            reg(&other, SignerStatus::Retired),
            reg(&k2, SignerStatus::Active),
        ];
        let graph = SuccessionGraph::build(&records, &[succ(&k2, &other)])
            .with_principal_records(vec![pinned(&root, &[&k2], &[])]);
        assert_eq!(
            graph.ownership_of(&bare(&k2)).unwrap_err().code(),
            "owner_record_conflict"
        );
        // A lineage that leads to the record's own principal agrees.
        let records = [
            reg(&root, SignerStatus::Retired),
            reg(&k2, SignerStatus::Active),
        ];
        let graph = SuccessionGraph::build(&records, &[succ(&k2, &root)])
            .with_principal_records(vec![pinned(&root, &[&k2], &[])]);
        assert_eq!(
            graph.ownership_of(&bare(&k2)).unwrap().principal,
            solo_of(&root)
        );
    }

    #[test]
    fn a_registry_key_that_is_not_active_stays_not_active_whatever_a_record_says() {
        let (root, k2) = (sk(1), sk(2));
        let records = [reg(&k2, SignerStatus::Revoked)];
        let graph = SuccessionGraph::build(&records, &[]).with_principal_records(vec![pinned(
            &root,
            &[&k2],
            &[],
        )]);
        assert_eq!(
            graph.ownership_of(&bare(&k2)).unwrap_err(),
            OwnerRefusal::KeyNotActive {
                status: SignerStatus::Revoked
            }
        );
    }

    fn digest_of(n: u8) -> String {
        lillux::sha256_hex(&[n])
    }

    #[test]
    fn a_record_decides_the_signing_principal_by_key_state() {
        let (root, k2) = (sk(1), sk(2));
        let stated = digest_of(1);
        let other = digest_of(2);
        // (events after the add, speaks for an unvouched digest, speaks with
        // no digest, speaks for the vouched digest). Only a `vouch` event
        // carries the vouched digest here; no key has holdings.
        type Case<'a> = (
            Vec<(PrincipalEventKind, &'a lillux::crypto::SigningKey)>,
            bool,
            bool,
            bool,
        );
        let cases: [Case<'_>; 5] = [
            (vec![], true, true, true),
            (
                vec![(PrincipalEventKind::RetireKey, &k2)],
                false,
                true,
                false,
            ),
            (
                vec![
                    (PrincipalEventKind::RetireKey, &k2),
                    (PrincipalEventKind::Vouch, &k2),
                ],
                false,
                true,
                true,
            ),
            (
                vec![(PrincipalEventKind::RevokeKey, &k2)],
                false,
                false,
                false,
            ),
            (
                vec![
                    (PrincipalEventKind::RevokeKey, &k2),
                    (PrincipalEventKind::Vouch, &k2),
                ],
                false,
                false,
                true,
            ),
        ];
        let speaks = |found: Option<PrincipalId>, expected: bool| {
            assert_eq!(found, expected.then(|| solo_of(&root)));
        };
        for (later, unvouched, none, vouched) in &cases {
            let pin = pinned_vouching(&root, &[&k2], later, std::slice::from_ref(&stated));
            let graph = SuccessionGraph::build(&[], &[]).with_principal_records(vec![pin]);
            speaks(
                graph
                    .signing_principal_of(&bare(&k2), Some(&other))
                    .unwrap(),
                *unvouched,
            );
            speaks(graph.signing_principal_of(&bare(&k2), None).unwrap(), *none);
            speaks(
                graph
                    .signing_principal_of(&bare(&k2), Some(&stated))
                    .unwrap(),
                *vouched,
            );
        }
    }

    #[test]
    fn a_retired_key_speaks_only_for_its_holdings_or_a_vouched_digest() {
        let (root, k2) = (sk(1), sk(2));
        let (held, vouched, later) = (digest_of(1), digest_of(2), digest_of(3));
        let pin = pinned_vouching(
            &root,
            &[&k2],
            &[
                (PrincipalEventKind::RetireKey, &k2),
                (PrincipalEventKind::Vouch, &k2),
            ],
            std::slice::from_ref(&vouched),
        );
        let graph = SuccessionGraph::build(&[], &[])
            .with_principal_records(vec![pin])
            .with_principal_key_holdings(&bare(&k2), [held.clone()].into());
        let principal_for = |digest: &str| graph.signing_principal_of(&bare(&k2), Some(digest));
        // Held at the retire, bare or tagged.
        assert_eq!(principal_for(&held).unwrap(), Some(solo_of(&root)));
        assert_eq!(
            principal_for(&format!("sha256:{held}")).unwrap(),
            Some(solo_of(&root))
        );
        // Vouched by the record, not held.
        assert_eq!(principal_for(&vouched).unwrap(), Some(solo_of(&root)));
        // Signed after the retire: neither held nor vouched.
        assert_eq!(principal_for(&later).unwrap(), None);
        // Holdings never revive a revoked key or speak for an active one's
        // absence: they are read only for a retired key.
        let revoked = SuccessionGraph::build(&[], &[])
            .with_principal_records(vec![pinned_vouching(
                &root,
                &[&k2],
                &[(PrincipalEventKind::RevokeKey, &k2)],
                &[],
            )])
            .with_principal_key_holdings(&bare(&k2), [held.clone()].into());
        assert_eq!(
            revoked
                .signing_principal_of(&bare(&k2), Some(&held))
                .unwrap(),
            None
        );
    }

    #[test]
    fn a_registry_revoked_key_speaks_for_no_one_even_when_a_record_vouches() {
        let (root, k2) = (sk(1), sk(2));
        let stated = digest_of(1);
        let pin = pinned_vouching(
            &root,
            &[&k2],
            &[
                (PrincipalEventKind::RevokeKey, &k2),
                (PrincipalEventKind::Vouch, &k2),
            ],
            std::slice::from_ref(&stated),
        );
        let graph = SuccessionGraph::build(&[reg(&k2, SignerStatus::Revoked)], &[])
            .with_principal_records(vec![pin]);
        assert_eq!(
            graph
                .signing_principal_of(&bare(&k2), Some(&stated))
                .unwrap(),
            None
        );
    }

    #[test]
    fn signing_principal_refuses_a_record_that_conflicts_with_a_lineage() {
        let (root, k2, other) = (sk(1), sk(2), sk(5));
        let records = [
            reg(&other, SignerStatus::Retired),
            reg(&k2, SignerStatus::Active),
        ];
        let graph = SuccessionGraph::build(&records, &[succ(&k2, &other)])
            .with_principal_records(vec![pinned(&root, &[&k2], &[])]);
        assert_eq!(
            graph
                .signing_principal_of(&bare(&k2), None)
                .unwrap_err()
                .code(),
            "owner_record_conflict"
        );
        // A lineage to the record's own principal agrees.
        let records = [
            reg(&root, SignerStatus::Retired),
            reg(&k2, SignerStatus::Active),
        ];
        let graph = SuccessionGraph::build(&records, &[succ(&k2, &root)])
            .with_principal_records(vec![pinned(&root, &[&k2], &[])]);
        assert_eq!(
            graph.signing_principal_of(&bare(&k2), None).unwrap(),
            Some(solo_of(&root))
        );
    }

    /// The owner resolver has exactly three sources. The match names every
    /// variant with no wildcard, so a fourth source does not compile here
    /// until this test is changed with it; the text check catches a variant
    /// added behind a `#[cfg]`.
    #[test]
    fn the_owner_resolver_has_exactly_three_sources() {
        fn source(via: &OwnerVia) -> &'static str {
            match via {
                OwnerVia::Solo => "solo",
                OwnerVia::Lineage { root: _ } => "lineage",
                OwnerVia::Record { principal_head: _ } => "record",
            }
        }
        let (root, k2, stranger) = (sk(1), sk(2), sk(7));
        let records = [
            reg(&root, SignerStatus::Retired),
            reg(&k2, SignerStatus::Active),
        ];
        let lineage = SuccessionGraph::build(&records, &[succ(&k2, &root)]);
        let record = SuccessionGraph::build(&[], &[]).with_principal_records(vec![pinned(
            &root,
            &[&k2],
            &[],
        )]);
        assert_eq!(
            source(&lineage.ownership_of(&bare(&stranger)).unwrap().via),
            "solo"
        );
        assert_eq!(
            source(&lineage.ownership_of(&bare(&k2)).unwrap().via),
            "lineage"
        );
        assert_eq!(
            source(&record.ownership_of(&bare(&k2)).unwrap().via),
            "record"
        );

        let text = include_str!("ownership.rs");
        let start = text
            .find("pub enum OwnerVia {")
            .expect("OwnerVia is declared");
        let body = &text[start..start + text[start..].find("\n}").expect("OwnerVia ends")];
        let variants: Vec<&str> = body
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("//"))
            .collect();
        assert_eq!(
            variants,
            [
                "Solo,",
                "Lineage { root: String },",
                "Record { principal_head: String },"
            ],
            "OwnerVia holds exactly the three owner sources"
        );
    }
}
