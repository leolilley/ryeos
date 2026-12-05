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

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use ryeos_state::principal_id::PrincipalId;
use serde::{Deserialize, Serialize};

use super::key_link::KeyLinkEntry;
use super::principal_pin::PrincipalPinEntry;
use super::principal_record::PrincipalKeyState;
use super::registry::{SignerRecord, SignerRole, SignerStatus, TrustEvent, TrustEventKind};

/// The principal records a node pins, held so a pin written on a live node
/// takes effect for the next decision.
///
/// Clones share one holder. [`Self::current_pins`] is the one accessor: it
/// returns the whole current set as one immutable snapshot, so a decision that
/// takes one snapshot sees the old set or the new set whole, never a mix, and
/// nothing may keep the snapshot past the decision.
///
/// Only the node's pin writers (in `principal_pin`) replace the set, and they
/// do it under the one pin lock, after the pin is on disk. A registry load
/// reads and verifies the pins under that lock but only fills a holder that
/// has never been filled (the first load in the process), so a load racing a
/// writer cannot put an older set back.
#[derive(Debug, Clone, Default)]
pub struct PrincipalPinView {
    slot: Arc<RwLock<Option<Arc<Vec<PrincipalPinEntry>>>>>,
}

impl PrincipalPinView {
    /// A holder of its own, holding `pins`.
    pub fn new(pins: Vec<PrincipalPinEntry>) -> Self {
        Self {
            slot: Arc::new(RwLock::new(Some(Arc::new(pins)))),
        }
    }

    /// The holder every store loaded from `app_root` shares, so one swap
    /// reaches the engine's stores, the executor's copies and every reader of
    /// this node's trust. The map is keyed by the canonical form of the root
    /// (the root as given when it cannot be canonicalised, for instance before
    /// it exists), so every spelling of one root reaches one holder.
    pub fn shared_for(app_root: &Path) -> Self {
        static SHARED: Mutex<BTreeMap<PathBuf, PrincipalPinView>> = Mutex::new(BTreeMap::new());
        let key = std::fs::canonicalize(app_root).unwrap_or_else(|_| app_root.to_path_buf());
        let mut shared = SHARED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        shared.entry(key).or_default().clone()
    }

    /// The one accessor: the current pins as one snapshot.
    pub fn current_pins(&self) -> Arc<Vec<PrincipalPinEntry>> {
        let slot = self
            .slot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slot.clone().unwrap_or_default()
    }

    /// Replace the pins. Only a pin writer under the pin lock calls this.
    /// Readers already holding a snapshot keep it.
    pub(super) fn swap(&self, pins: Vec<PrincipalPinEntry>) {
        let mut slot = self
            .slot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = Some(Arc::new(pins));
    }

    /// Fill a holder that has never held a set; leave a filled one alone.
    /// Only the registry load under the pin lock calls this.
    pub(super) fn fill_if_unset(&self, pins: Vec<PrincipalPinEntry>) {
        let mut slot = self
            .slot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(Arc::new(pins));
        }
    }
}

impl PartialEq for PrincipalPinView {
    fn eq(&self, other: &Self) -> bool {
        *self.current_pins() == *other.current_pins()
    }
}

impl Eq for PrincipalPinView {}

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
    /// Key links in force, by the added key's bare fingerprint. A second
    /// owner source read after succession ([`Self::with_links`]).
    links: BTreeMap<String, Vec<KeyLinkEntry>>,
    /// Principal records the node pinned ([`Self::with_principal_records`]).
    pinned: PrincipalPinView,
}

/// How a key's owner was resolved. Callers match on it to decide what the
/// key may do: for example a key joined only by a key link (`Linked`) may not
/// vouch for further links, while `Solo`, `Lineage` and `Record` all mean the
/// key acts for the principal through something the principal itself
/// established. The payloads are evidence a receipt can carry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OwnerVia {
    /// The key is the root of its own principal.
    Solo,
    /// The key descends by recorded succession from `root`.
    Lineage { root: String },
    /// The key was joined to the principal by the node-pinned key link `id`.
    Linked { id: String },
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
    /// Two live key links join the key to different principals. A key has
    /// one owner, so it has none until one link is revoked.
    LinkConflict { key: String },
    /// A pinned principal record names the key for a principal other than
    /// the one a second source (another record, a succession lineage or a
    /// live key link) gives it. A key has one owner, so it has none until the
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
            Self::LinkConflict { .. } => "owner_link_conflict",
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
            Self::LinkConflict { key } => write!(
                formatter,
                "owner_link_conflict: key {key} is joined to two different principals by \
                 live key links; revoke one with `ryeos node key unlink`"
            ),
            Self::RecordConflict { key } => write!(
                formatter,
                "owner_record_conflict: key {key} is named by a pinned principal record and \
                 also joined to a different principal by another record, a succession lineage \
                 or a live key link; unpin the record or withdraw the link"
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
            links: BTreeMap::new(),
            pinned: PrincipalPinView::default(),
        }
    }

    /// This graph with the key links in force. A link joins only a key that
    /// has no succession lineage; whether it applies is judged when an owner
    /// is resolved, so expiry needs no rebuild.
    pub fn with_links(mut self, links: Vec<KeyLinkEntry>) -> Self {
        self.links.clear();
        for link in links {
            self.links.entry(link.key.clone()).or_default().push(link);
        }
        self
    }

    /// This graph with the principal records the node pinned. A record names
    /// the keys that speak for its principal and their states; how it combines
    /// with lineage and links is decided in [`Self::ownership_of_at`].
    pub fn with_principal_records(mut self, pins: Vec<PrincipalPinEntry>) -> Self {
        self.pinned = PrincipalPinView::new(pins);
        self
    }

    /// This graph reading the pins `view` holds, so a swap of the view
    /// reaches it.
    pub fn with_pin_view(mut self, view: PrincipalPinView) -> Self {
        self.pinned = view;
        self
    }

    /// The holder of the pinned principal records.
    pub fn principal_pin_view(&self) -> PrincipalPinView {
        self.pinned.clone()
    }

    /// The pinned principal records now, as one snapshot, for doctor and for a
    /// decision that judges several facts against one set of pins.
    pub fn current_pins(&self) -> Arc<Vec<PrincipalPinEntry>> {
        self.pinned.current_pins()
    }

    /// The principal and state a pinned record gives `fingerprint` (bare
    /// hex), or `None` when no pinned record names it. If records of two
    /// principals name it, the first in pin order is returned; the resolver
    /// refuses such a key as a conflict.
    pub fn record_state_of(&self, fingerprint: &str) -> Option<(PrincipalId, PrincipalKeyState)> {
        Self::record_state_in(&self.pinned.current_pins(), fingerprint)
    }

    /// [`Self::record_state_of`] against `pins`, one snapshot a caller took.
    pub fn record_state_in(
        pins: &[PrincipalPinEntry],
        fingerprint: &str,
    ) -> Option<(PrincipalId, PrincipalKeyState)> {
        Self::record_holds(pins, fingerprint)
            .into_iter()
            .next()
            .map(|(principal, state, _head)| (principal, state))
    }

    /// Every pinned record that names `fingerprint`: its principal, the key's
    /// state in it and the record's head digest.
    fn record_holds(
        pins: &[PrincipalPinEntry],
        fingerprint: &str,
    ) -> Vec<(PrincipalId, PrincipalKeyState, String)> {
        let named = format!("fp:{fingerprint}");
        pins.iter()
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

    /// Every key link recorded in this graph, for doctor.
    pub fn links(&self) -> impl Iterator<Item = &KeyLinkEntry> {
        self.links.values().flatten()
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
    /// without the prefix (the registry's spelling). Key links are judged at
    /// the current time.
    pub fn ownership_of(&self, fingerprint: &str) -> Result<ResolvedOwner, OwnerRefusal> {
        self.ownership_of_at(fingerprint, lillux::time::unix_secs_now())
    }

    /// [`Self::ownership_of`] judging key links at `now_secs`.
    pub fn ownership_of_at(
        &self,
        fingerprint: &str,
        now_secs: u64,
    ) -> Result<ResolvedOwner, OwnerRefusal> {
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
        let pins = self.pinned.current_pins();
        if let Some((principal, state, head)) = Self::single_record_hold(&pins, fingerprint)? {
            match state {
                // A key link never brings back a key its principal retired
                // or revoked.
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
            self.record_agrees_with_lineage_and_links(fingerprint, &principal, now_secs)?;
            return Ok(ResolvedOwner {
                principal,
                via: OwnerVia::Record {
                    principal_head: head,
                },
            });
        }
        if !self.nodes.contains_key(fingerprint) {
            return self.linked_or_solo(fingerprint, now_secs);
        }
        let root = self.root_of(fingerprint)?;
        if root != fingerprint {
            // Lineage wins: a key with a predecessor takes no link.
            return Ok(ResolvedOwner {
                principal: solo(&root)?,
                via: OwnerVia::Lineage { root },
            });
        }
        if self.successors.contains_key(fingerprint) {
            // The root of a lineage is its own principal, and takes no link.
            return Ok(ResolvedOwner {
                principal: solo(&root)?,
                via: OwnerVia::Solo,
            });
        }
        self.linked_or_solo(fingerprint, now_secs)
    }

    /// The one pinned-record hold on `fingerprint`, or `None` when no record
    /// names it. Records of two different principals naming the key are a
    /// conflict.
    fn single_record_hold(
        pins: &[PrincipalPinEntry],
        fingerprint: &str,
    ) -> Result<Option<(PrincipalId, PrincipalKeyState, String)>, OwnerRefusal> {
        let holds = Self::record_holds(pins, fingerprint);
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
    /// lineage root (when the key has a lineage or roots one) and every live
    /// key link must name the record's principal, or the key is a conflict.
    fn record_agrees_with_lineage_and_links(
        &self,
        fingerprint: &str,
        principal: &PrincipalId,
        now_secs: u64,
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
        if self
            .live_links(fingerprint, now_secs)
            .any(|link| link.principal != *principal)
        {
            return Err(conflict());
        }
        Ok(())
    }

    /// The key links in force for `fingerprint` at `now_secs`.
    fn live_links(&self, fingerprint: &str, now_secs: u64) -> impl Iterator<Item = &KeyLinkEntry> {
        self.links
            .get(fingerprint)
            .into_iter()
            .flatten()
            .filter(move |link| link.not_after_secs > now_secs && link.created_at_secs <= now_secs)
    }

    /// The principal a live key link joins `fingerprint` to, or its own solo
    /// principal when it has none. Two live links to different principals
    /// leave the key with no owner.
    fn linked_or_solo(
        &self,
        fingerprint: &str,
        now_secs: u64,
    ) -> Result<ResolvedOwner, OwnerRefusal> {
        let mut live = self.live_links(fingerprint, now_secs);
        if let Some(first) = live.next() {
            if live.any(|other| other.principal != first.principal) {
                return Err(OwnerRefusal::LinkConflict {
                    key: fingerprint.to_owned(),
                });
            }
            return Ok(ResolvedOwner {
                principal: first.principal.clone(),
                via: OwnerVia::Linked {
                    id: first.id.clone(),
                },
            });
        }
        Ok(ResolvedOwner {
            principal: PrincipalId::solo(&format!("fp:{fingerprint}"))
                .map_err(|error| OwnerRefusal::NotAFingerprint(format!("{error:#}")))?,
            via: OwnerVia::Solo,
        })
    }

    /// The principal a signature by `fingerprint` speaks for when it is
    /// verified, for judging signed items (`own:` scopes) and stored
    /// statements (endorsements), never for acting: acting goes through
    /// [`Self::ownership_of`].
    ///
    /// A key the registry holds revoked speaks for no one; a record's vouch
    /// never revives it. When a pinned principal record names the key it
    /// decides the principal (after the one-owner rule: a lineage or live
    /// link naming a different principal is `owner_record_conflict`): an
    /// active or retired key speaks for the record's principal, and a key
    /// the record revoked does only for a statement whose digest the record
    /// vouches (`statement_digest`; `None` vouches for nothing). With no
    /// record naming the key, an active or retired registry key speaks for
    /// the solo principal of its chain root and a key with no registry
    /// record for none.
    pub fn signing_principal_of(
        &self,
        fingerprint: &str,
        statement_digest: Option<&str>,
    ) -> Result<Option<PrincipalId>, OwnerRefusal> {
        self.signing_principal_in(&self.pinned.current_pins(), fingerprint, statement_digest)
    }

    /// [`Self::signing_principal_of`] against `pins`, one snapshot a caller
    /// took.
    pub fn signing_principal_in(
        &self,
        pins: &[PrincipalPinEntry],
        fingerprint: &str,
        statement_digest: Option<&str>,
    ) -> Result<Option<PrincipalId>, OwnerRefusal> {
        if let Some(node) = self.nodes.get(fingerprint)
            && node.status == SignerStatus::Revoked
        {
            return Ok(None);
        }
        if let Some((principal, state, _)) = Self::single_record_hold(pins, fingerprint)? {
            self.record_agrees_with_lineage_and_links(
                fingerprint,
                &principal,
                lillux::time::unix_secs_now(),
            )?;
            return Ok(match state {
                PrincipalKeyState::Active | PrincipalKeyState::Retired => Some(principal),
                PrincipalKeyState::Revoked => {
                    let named = format!("fp:{fingerprint}");
                    let vouched = statement_digest.is_some_and(|digest| {
                        pins.iter().any(|entry| {
                            entry.principal == principal && entry.record.is_vouched(&named, digest)
                        })
                    });
                    vouched.then_some(principal)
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
        let pins = self.pinned.current_pins();
        for entry in pins.iter() {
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

    fn link(id: &str, key: u8, principal: u8, not_after: u64) -> KeyLinkEntry {
        KeyLinkEntry {
            id: id.to_owned(),
            principal: solo(principal),
            key: fp(key),
            linked_by: fp(principal),
            created_at_secs: 1_000,
            not_after_secs: not_after,
        }
    }

    #[test]
    fn a_linked_key_speaks_for_the_principal_it_was_joined_to_until_the_link_ends() {
        let records = [record(1, SignerRole::Operator, SignerStatus::Active)];
        let graph = SuccessionGraph::build(&records, &[]).with_links(vec![link("l1", 7, 1, 5_000)]);
        let owner = graph.ownership_of_at(&fp(7), 2_000).unwrap();
        assert_eq!(owner.principal, solo(1));
        assert_eq!(owner.via, OwnerVia::Linked { id: "l1".into() });
        // Before it starts and after it ends the key is its own principal.
        for now in [500, 5_000, 9_000] {
            let owner = graph.ownership_of_at(&fp(7), now).unwrap();
            assert_eq!(owner.principal, solo(7), "at {now}");
            assert_eq!(owner.via, OwnerVia::Solo);
        }
        // The operator's own key is unaffected.
        assert_eq!(
            graph.ownership_of_at(&fp(1), 2_000).unwrap().principal,
            solo(1)
        );
    }

    #[test]
    fn a_key_with_a_lineage_takes_no_link() {
        let records = [
            record(1, SignerRole::Operator, SignerStatus::Retired),
            record(2, SignerRole::Operator, SignerStatus::Active),
            record(3, SignerRole::Operator, SignerStatus::Active),
        ];
        let graph = SuccessionGraph::build(&records, &[succeeded(1, 2, 1)])
            .with_links(vec![link("l1", 2, 3, 5_000), link("l2", 1, 3, 5_000)]);
        // The successor keeps its lineage's principal; the link is ignored.
        let owner = graph.ownership_of_at(&fp(2), 2_000).unwrap();
        assert_eq!(owner.principal, solo(1));
        assert_eq!(owner.via, OwnerVia::Lineage { root: fp(1) });
        // The retired root owns nothing, linked or not.
        assert!(graph.ownership_of_at(&fp(1), 2_000).is_err());
    }

    #[test]
    fn a_retired_or_revoked_key_owns_nothing_even_with_a_live_link() {
        for status in [SignerStatus::Retired, SignerStatus::Revoked] {
            let records = [record(4, SignerRole::Operator, status)];
            let graph =
                SuccessionGraph::build(&records, &[]).with_links(vec![link("l1", 4, 1, 5_000)]);
            assert_eq!(
                graph.ownership_of_at(&fp(4), 2_000).unwrap_err().code(),
                "owner_key_not_active"
            );
        }
    }

    #[test]
    fn two_live_links_to_different_principals_leave_the_key_with_no_owner() {
        let graph = SuccessionGraph::build(&[], &[])
            .with_links(vec![link("l1", 7, 1, 5_000), link("l2", 7, 2, 5_000)]);
        assert_eq!(
            graph.ownership_of_at(&fp(7), 2_000).unwrap_err().code(),
            "owner_link_conflict"
        );
        // Two links to the same principal are not a conflict.
        let graph = SuccessionGraph::build(&[], &[])
            .with_links(vec![link("l1", 7, 1, 5_000), link("l2", 7, 1, 6_000)]);
        assert_eq!(
            graph.ownership_of_at(&fp(7), 2_000).unwrap().principal,
            solo(1)
        );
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

    fn live_link(key: &lillux::crypto::SigningKey, principal: &PrincipalId) -> KeyLinkEntry {
        KeyLinkEntry {
            id: "l1".into(),
            principal: principal.clone(),
            key: bare(key),
            linked_by: fp(1),
            created_at_secs: 1_000,
            not_after_secs: 5_000,
        }
    }

    #[test]
    fn a_pinned_record_makes_its_added_key_resolve_to_the_principal_via_the_record() {
        let (root, k2) = (sk(1), sk(2));
        let pin = pinned(&root, &[&k2], &[]);
        let head = pin.record.head_digest().to_owned();
        let graph = SuccessionGraph::build(&[], &[]).with_principal_records(vec![pin]);
        let owner = graph.ownership_of_at(&bare(&k2), 2_000).unwrap();
        assert_eq!(owner.principal, solo_of(&root));
        assert_eq!(
            owner.via,
            OwnerVia::Record {
                principal_head: head
            }
        );
        // The root resolves to the same principal.
        assert_eq!(
            graph
                .ownership_of_at(&bare(&root), 2_000)
                .unwrap()
                .principal,
            solo_of(&root)
        );
        // A key in no record is unchanged.
        let stranger = sk(7);
        let owner = graph.ownership_of_at(&bare(&stranger), 2_000).unwrap();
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
    fn a_retired_or_revoked_key_in_a_record_owns_nothing_even_with_a_live_link() {
        let (root, k2) = (sk(1), sk(2));
        for (kind, status) in [
            (PrincipalEventKind::RetireKey, SignerStatus::Retired),
            (PrincipalEventKind::RevokeKey, SignerStatus::Revoked),
        ] {
            let pin = pinned(&root, &[&k2], &[(kind, &k2)]);
            let graph = SuccessionGraph::build(&[], &[])
                .with_principal_records(vec![pin])
                .with_links(vec![live_link(&k2, &solo_of(&root))]);
            assert_eq!(
                graph.ownership_of_at(&bare(&k2), 2_000).unwrap_err(),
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
        let refusal = graph.ownership_of_at(&bare(&shared), 2_000).unwrap_err();
        assert_eq!(refusal.code(), "owner_record_conflict");
        assert!(refusal.to_string().starts_with("owner_record_conflict"));
        // Each root alone still resolves.
        assert!(graph.ownership_of_at(&bare(&root_a), 2_000).is_ok());
    }

    #[test]
    fn a_record_against_the_lineage_or_a_live_link_of_another_principal_is_a_conflict() {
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
            graph.ownership_of_at(&bare(&k2), 2_000).unwrap_err().code(),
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
            graph.ownership_of_at(&bare(&k2), 2_000).unwrap().principal,
            solo_of(&root)
        );

        // A live link to another principal.
        let graph = SuccessionGraph::build(&[], &[])
            .with_principal_records(vec![pinned(&root, &[&k2], &[])])
            .with_links(vec![live_link(&k2, &solo_of(&other))]);
        assert_eq!(
            graph.ownership_of_at(&bare(&k2), 2_000).unwrap_err().code(),
            "owner_record_conflict"
        );
        // A link to the record's own principal agrees; an expired one is ignored.
        let graph = SuccessionGraph::build(&[], &[])
            .with_principal_records(vec![pinned(&root, &[&k2], &[])])
            .with_links(vec![live_link(&k2, &solo_of(&root))]);
        assert!(matches!(
            graph.ownership_of_at(&bare(&k2), 2_000).unwrap().via,
            OwnerVia::Record { .. }
        ));
        let graph = SuccessionGraph::build(&[], &[])
            .with_principal_records(vec![pinned(&root, &[&k2], &[])])
            .with_links(vec![live_link(&k2, &solo_of(&other))]);
        assert!(graph.ownership_of_at(&bare(&k2), 9_000).is_ok());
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
            graph.ownership_of_at(&bare(&k2), 2_000).unwrap_err(),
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
        let cases: [(Vec<(PrincipalEventKind, &lillux::crypto::SigningKey)>, bool); 4] = [
            (vec![], true),
            (vec![(PrincipalEventKind::RetireKey, &k2)], true),
            (vec![(PrincipalEventKind::RevokeKey, &k2)], false),
            (
                vec![
                    (PrincipalEventKind::RevokeKey, &k2),
                    (PrincipalEventKind::Vouch, &k2),
                ],
                false,
            ),
        ];
        for (index, (later, speaks_unvouched)) in cases.iter().enumerate() {
            let pin = pinned_vouching(&root, &[&k2], later, std::slice::from_ref(&stated));
            let graph = SuccessionGraph::build(&[], &[]).with_principal_records(vec![pin]);
            let unvouched = graph
                .signing_principal_of(&bare(&k2), Some(&other))
                .unwrap();
            let none = graph.signing_principal_of(&bare(&k2), None).unwrap();
            let vouched = graph
                .signing_principal_of(&bare(&k2), Some(&stated))
                .unwrap();
            if *speaks_unvouched {
                assert_eq!(unvouched, Some(solo_of(&root)));
                assert_eq!(none, Some(solo_of(&root)));
                assert_eq!(vouched, Some(solo_of(&root)));
            } else {
                assert_eq!(unvouched, None);
                assert_eq!(none, None);
                // Only the last case vouches.
                assert_eq!(vouched.is_some(), index == 3);
                if index == 3 {
                    assert_eq!(vouched, Some(solo_of(&root)));
                }
            }
        }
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
    fn signing_principal_refuses_a_record_that_conflicts_with_a_lineage_or_link() {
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
        // A live link to another principal conflicts. Links are judged now,
        // so the fixture link spans all time.
        let mut forever = live_link(&k2, &solo_of(&other));
        forever.created_at_secs = 0;
        forever.not_after_secs = u64::MAX;
        let graph = SuccessionGraph::build(&[], &[])
            .with_principal_records(vec![pinned(&root, &[&k2], &[])])
            .with_links(vec![forever]);
        assert_eq!(
            graph
                .signing_principal_of(&bare(&k2), None)
                .unwrap_err()
                .code(),
            "owner_record_conflict"
        );
    }
    // ── The live pin holder ────────────────────────────────────────

    #[test]
    fn a_pin_swap_reaches_every_clone_of_the_graph_at_once() {
        let (root, k2, k3) = (sk(1), sk(2), sk(3));
        let graph = SuccessionGraph::build(&[], &[]).with_principal_records(vec![pinned(
            &root,
            &[&k2],
            &[],
        )]);
        let clone = graph.clone();
        let principal = solo_of(&root);
        assert_eq!(graph.ownership_of(&bare(&k2)).unwrap().principal, principal);
        assert_eq!(
            graph.ownership_of(&bare(&k3)).unwrap().principal,
            solo_of(&k3),
            "a key no record names is its own principal"
        );
        // A key the pinned record revokes stops resolving, and one it adds
        // starts, through a clone that was made before the swap.
        graph.principal_pin_view().swap(vec![pinned(
            &root,
            &[&k2, &k3],
            &[(PrincipalEventKind::RevokeKey, &k2)],
        )]);
        for reader in [&graph, &clone] {
            assert_eq!(
                reader.ownership_of(&bare(&k2)).unwrap_err().code(),
                "owner_key_not_active"
            );
            assert_eq!(
                reader.ownership_of(&bare(&k3)).unwrap().principal,
                principal
            );
        }
    }

    #[test]
    fn a_concurrent_reader_sees_the_old_pins_or_the_new_whole_never_a_mix() {
        let (root, k2, k3) = (sk(1), sk(2), sk(3));
        let old = vec![pinned(&root, &[&k2], &[])];
        let new = vec![pinned(&root, &[&k2, &k3], &[])];
        let view = PrincipalPinView::new(old.clone());
        let writer = {
            let (view, old, new) = (view.clone(), old.clone(), new.clone());
            std::thread::spawn(move || {
                for round in 0..2_000 {
                    view.swap(if round % 2 == 0 {
                        new.clone()
                    } else {
                        old.clone()
                    });
                }
            })
        };
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let (view, old, new) = (view.clone(), old.clone(), new.clone());
                std::thread::spawn(move || {
                    for _ in 0..2_000 {
                        let seen = view.current_pins();
                        assert!(*seen == old || *seen == new, "a mix of two pin sets");
                    }
                })
            })
            .collect();
        writer.join().unwrap();
        for reader in readers {
            reader.join().unwrap();
        }
    }
}
