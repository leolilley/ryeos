//! The only writer of the node signer registry.
//!
//! Records live in `<app_root>/.ryeos/node/trust/signers/<fingerprint>.yaml` and
//! key events in `<app_root>/.ryeos/node/trust/events/`. Every file is signed
//! with the node key. A caller proves it holds the node state lock by passing
//! it; nothing else in the process writes these directories.
//!
//! A change appends one hash-chained event per record it alters, writing the
//! event first and the record second. A request that died between the two is
//! finished by running it again: the event carries the request digest, so the
//! rerun finds it and completes only the missing record.
//!
//! A step that retires a signer (`retire`, or `succeed` retiring the old key)
//! first writes that signer's holdings record under
//! `<app_root>/.ryeos/node/trust/holdings/`: the digests of everything it signed
//! that the node holds at that moment, which is all a retired key verifies
//! from then on. The record is written before the retiring event, so a
//! retirement whose holdings cannot be recorded is not made.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use lillux::crypto::{SigningKey, VerifyingKey};
use ryeos_engine::trust::{
    RetiredHoldings, RuntimeAuthorityKind, SignerRecord, SignerRole, SignerScope, SignerStatus,
    SuccessionStatement, TRUST_EVENT_SCHEMA, TrustEvent, TrustEventKind, TrustStore,
    cross_check_records_against_events, events_dir, holdings_dir, key_pinned_at,
    load_event_chain_timed, load_node_verifying_key, load_signer_records, registry_digest,
    signers_dir,
};
use ryeos_node_runtime::state_lock::{StateLock, default_lock_path};

/// Stable refusal codes of the trust operations.
#[derive(Debug)]
pub enum TrustChangeError {
    NodeRunning,
    Unknown {
        fingerprint: String,
    },
    ExistsDifferentScope {
        fingerprint: String,
    },
    Retired {
        fingerprint: String,
    },
    NodeKey {
        fingerprint: String,
    },
    ScopeInvalid {
        reason: String,
    },
    SuccessionInvalid {
        reason: String,
    },
    AuthoringScopeRetired {
        fingerprint: String,
    },
    SuccessionFromPublicKey {
        fingerprint: String,
    },
    /// The key's algorithm is not admitted for the signer role it would
    /// take; the refusal carries `key_algorithm_not_admitted_for_role`.
    KeyNotAdmitted {
        refusal: lillux::crypto::RoleKeyRefusal,
    },
    SuccessionOldKeyNotActive {
        fingerprint: String,
    },
    SuccessionReplacementNotNew {
        fingerprint: String,
    },
    /// A namespace the change claims is already held by the record of another
    /// publisher, in any state: active, retired or revoked.
    NamespaceClaimedByOther {
        segment: String,
        holder: String,
    },
    /// A release names a segment the record does not hold.
    NamespaceNotHeld {
        fingerprint: String,
        segment: String,
    },
    /// The record was retired by a succession: its namespaces moved to the
    /// successor and the record keeps them only as that holder's history, so
    /// it takes no scope change and no release.
    Superseded {
        fingerprint: String,
        successor: String,
    },
    /// The change removes a namespace or runtime-authority kind that
    /// installed bundles of this publisher rely on.
    PinNarrowsInstalled {
        fingerprint: String,
        bundles: Vec<String>,
    },
}

impl std::fmt::Display for TrustChangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TrustChangeError::NodeRunning => write!(
                f,
                "node_running_trust_change: the node is running and holds its state lock, so \
                 its signer registry cannot change. Stop the node, or submit the request with \
                 `ryeos node offline-operation submit --stop`"
            ),
            TrustChangeError::Unknown { fingerprint } => write!(
                f,
                "trust_signer_unknown: no signer {fingerprint} is pinned. List signers with \
                 `ryeos trust list`"
            ),
            TrustChangeError::ExistsDifferentScope { fingerprint } => write!(
                f,
                "trust_signer_exists_different_scope: signer {fingerprint} is already pinned \
                 with a different role or scope. Change its scope with \
                 `ryeos trust scope {fingerprint} ...`"
            ),
            TrustChangeError::Retired { fingerprint } => write!(
                f,
                "trust_signer_retired: signer {fingerprint} is retired and cannot be pinned \
                 again. Inspect it with `ryeos trust show {fingerprint}` and pin a new key instead"
            ),
            TrustChangeError::NodeKey { fingerprint } => write!(
                f,
                "trust_key_is_node_key: {fingerprint} is this node's own key, the implicit \
                 root of trust; it has no record and cannot be pinned"
            ),
            TrustChangeError::ScopeInvalid { reason } => {
                write!(f, "trust_scope_invalid: {reason}")
            }
            TrustChangeError::SuccessionInvalid { reason } => {
                write!(f, "trust_succession_invalid: {reason}")
            }
            TrustChangeError::NamespaceClaimedByOther { segment, holder } => write!(
                f,
                "bundle_namespace_claimed_by_other: namespace `{segment}` is already claimed by \
                 the record of publisher {holder}, whatever its state. A segment has one \
                 publisher on this node, and a claim outlives retirement and revocation: it is \
                 released only by an explicit release of that segment from {holder}'s record, \
                 or choose another segment"
            ),
            TrustChangeError::NamespaceNotHeld {
                fingerprint,
                segment,
            } => write!(
                f,
                "trust_namespace_not_held: {fingerprint} does not claim namespace `{segment}`, \
                 so there is nothing to release"
            ),
            TrustChangeError::Superseded {
                fingerprint,
                successor,
            } => write!(
                f,
                "trust_signer_superseded: signer {fingerprint} was succeeded by {successor}, \
                 which now holds its namespaces; the retired record keeps them only as \
                 history and takes no scope change or release. Change the successor's pin \
                 with `ryeos trust scope {successor} ...` or release a segment from it"
            ),
            TrustChangeError::PinNarrowsInstalled {
                fingerprint,
                bundles,
            } => write!(
                f,
                "trust_pin_narrows_installed: the change narrows the pin of {fingerprint} while \
                 installed bundles [{}] fall under the removed scope. Remove those bundles \
                 first, or keep every namespace and runtime authority they use",
                bundles.join(", ")
            ),
            TrustChangeError::AuthoringScopeRetired { fingerprint } => write!(
                f,
                "trust_authoring_scope_retired: an authoring key holds only the authoring \
                 scope (project space, no kinds) and its registry scope never decides trust. \
                 What signer {fingerprint} signs is trusted through `ryeos endorse`. Run \
                 `ryeos trust scope {fingerprint}` with no scope flags to restore the \
                 authoring scope"
            ),
            TrustChangeError::KeyNotAdmitted { refusal } => write!(f, "{refusal}"),
            TrustChangeError::SuccessionFromPublicKey { fingerprint } => write!(
                f,
                "trust_succession_from_public_key: signer {fingerprint} is a key whose private \
                 half is published, so anyone could have signed a succession statement from \
                 it. Pin the intended key directly with `ryeos trust pin` and retire or revoke \
                 {fingerprint}"
            ),
            TrustChangeError::SuccessionOldKeyNotActive { fingerprint } => write!(
                f,
                "trust_succession_old_key_not_active: signer {fingerprint} is not active, so it \
                 cannot be succeeded: a key is succeeded at most once, and a retired key \
                 already has its holdings recorded. Pin the intended key directly with \
                 `ryeos trust pin`"
            ),
            TrustChangeError::SuccessionReplacementNotNew { fingerprint } => write!(
                f,
                "trust_succession_replacement_not_new: signer {fingerprint} is already retired, \
                 so it cannot be the replacement. Name a key the registry has not retired"
            ),
        }
    }
}

impl std::error::Error for TrustChangeError {}

/// One installed bundle as the narrowing check reads it: the bundle id, the
/// fingerprint of the publisher that signed its manifest, and the
/// runtime-authority kinds that manifest declares.
#[derive(Debug, Clone)]
pub struct InstalledBundleClaim {
    pub bundle_id: String,
    pub signer: String,
    pub runtime_authority: Vec<RuntimeAuthorityKind>,
}

impl TrustChangeError {
    pub fn code(&self) -> &'static str {
        match self {
            TrustChangeError::NodeRunning => "node_running_trust_change",
            TrustChangeError::Unknown { .. } => "trust_signer_unknown",
            TrustChangeError::ExistsDifferentScope { .. } => "trust_signer_exists_different_scope",
            TrustChangeError::Retired { .. } => "trust_signer_retired",
            TrustChangeError::NodeKey { .. } => "trust_key_is_node_key",
            TrustChangeError::ScopeInvalid { .. } => "trust_scope_invalid",
            TrustChangeError::SuccessionInvalid { .. } => "trust_succession_invalid",
            TrustChangeError::AuthoringScopeRetired { .. } => "trust_authoring_scope_retired",
            TrustChangeError::NamespaceClaimedByOther { .. } => "bundle_namespace_claimed_by_other",
            TrustChangeError::NamespaceNotHeld { .. } => "trust_namespace_not_held",
            TrustChangeError::Superseded { .. } => "trust_signer_superseded",
            TrustChangeError::PinNarrowsInstalled { .. } => "trust_pin_narrows_installed",
            TrustChangeError::SuccessionFromPublicKey { .. } => "trust_succession_from_public_key",
            TrustChangeError::KeyNotAdmitted { refusal } => refusal.code(),
            TrustChangeError::SuccessionOldKeyNotActive { .. } => {
                "trust_succession_old_key_not_active"
            }
            TrustChangeError::SuccessionReplacementNotNew { .. } => {
                "trust_succession_replacement_not_new"
            }
        }
    }
}

/// Refuse a trust change while a node holds the state lock.
pub fn refuse_while_running(app_root: &Path) -> Result<(), TrustChangeError> {
    match StateLock::acquire(&default_lock_path(app_root)) {
        Ok(_lock) => Ok(()),
        Err(_) => Err(TrustChangeError::NodeRunning),
    }
}

/// Who asked and under which request.
pub struct Actor<'a> {
    pub node_key: &'a SigningKey,
    /// Fingerprint of the operator who signed the request.
    pub operator: &'a str,
    /// Offline request digest, or the init digest.
    pub request_digest: &'a str,
}

/// One requested change.
pub enum Change {
    Pin {
        key: VerifyingKey,
        label: String,
        role: SignerRole,
        scope: SignerScope,
    },
    Scope {
        fingerprint: String,
        scope: SignerScope,
    },
    Retire {
        fingerprint: String,
    },
    Revoke {
        fingerprint: String,
    },
    Succeed {
        old_fingerprint: String,
        statement: String,
    },
    /// Release one namespace segment from a publisher's record, whatever the
    /// record's state. This is the only way a claim ends: retiring or
    /// revoking a key keeps its claims. The release is recorded as a scope
    /// change event naming the operator.
    ReleaseNamespace {
        fingerprint: String,
        segment: String,
    },
}

/// What a change did.
#[derive(Debug)]
pub struct Outcome {
    /// Records as they stand after the change, one per record it touches.
    pub records: Vec<SignerRecord>,
    /// Events this call wrote; empty when the registry already held the
    /// requested state.
    pub events_written: usize,
    /// Registry digest after the change.
    pub registry_digest: String,
    /// The publishers a re-run init widened, each with exactly what it gained.
    /// Empty for every other change.
    pub widened: Vec<PublisherWidening>,
}

/// One publisher pin a re-run init widened to the claims of the trust
/// documents it installs: exactly the namespaces and runtime-authority kinds
/// added, never the whole scope.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PublisherWidening {
    pub fingerprint: String,
    /// The record's owner label.
    pub owner: String,
    pub added_namespaces: Vec<String>,
    /// Kinds added per namespace, the namespace's existing kinds left out.
    pub added_runtime_authority: BTreeMap<String, Vec<RuntimeAuthorityKind>>,
}

impl PublisherWidening {
    /// One line for an operator: who gained what.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.added_namespaces.is_empty() {
            parts.push(format!(
                "now also claims: {}",
                self.added_namespaces.join(", ")
            ));
        }
        if !self.added_runtime_authority.is_empty() {
            parts.push(format!(
                "runtime authority: {}",
                self.added_runtime_authority
                    .iter()
                    .map(|(segment, kinds)| format!(
                        "{segment}={}",
                        kinds
                            .iter()
                            .map(|kind| kind.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    ))
                    .collect::<Vec<_>>()
                    .join("; ")
            ));
        }
        format!(
            "publisher {} (fp:{}) {}",
            self.owner,
            self.fingerprint,
            parts.join("; ")
        )
    }
}

/// The registry as the trust verbs read it: records plus the verified chain.
pub struct RegistryView {
    pub records: Vec<SignerRecord>,
    pub chain: Vec<TrustEvent>,
    /// Signing time of each chain event, as written in its signature line;
    /// same length and order as `chain`.
    pub signed_at: Vec<String>,
    pub registry_digest: String,
}

impl RegistryView {
    /// When a signer's key first entered the registry.
    pub fn pinned_at(&self, fingerprint: &str) -> Option<String> {
        let timed: Vec<(TrustEvent, String)> = self
            .chain
            .iter()
            .cloned()
            .zip(self.signed_at.iter().cloned())
            .collect();
        key_pinned_at(&timed, fingerprint)
    }
}

/// Load and cross-check the registry. Fails with the typed engine error on
/// any bad record, a broken chain, or a record that names an event that does
/// not commit to it.
pub fn load_view(app_root: &Path) -> Result<RegistryView> {
    let node_key = load_node_verifying_key(app_root)?;
    let records = load_signer_records(&signers_dir(app_root), &node_key)?;
    let (chain, signed_at): (Vec<TrustEvent>, Vec<String>) =
        load_event_chain_timed(&events_dir(app_root), &node_key)?
            .into_iter()
            .unzip();
    cross_check_records_against_events(&records, &chain)?;
    let digest = registry_digest(records.iter());
    Ok(RegistryView {
        records,
        chain,
        signed_at,
        registry_digest: digest,
    })
}

/// Digest of the registry records as `TrustStore::digest` reports it.
pub fn current_digest(app_root: &Path) -> Result<String> {
    Ok(TrustStore::load_node_registry(app_root)?.digest())
}

fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let directory = lillux::PinnedDirectory::open_or_create(dir)
        .with_context(|| format!("establish trust directory {}", dir.display()))?;
    let _lock = directory
        .lock_exclusive()
        .with_context(|| format!("lock trust directory {}", dir.display()))?;
    let name = OsStr::new(name);
    let expected = directory.open_pinned_regular(name, false)?;
    directory
        .atomic_write_pinned_if_same(
            name,
            expected.as_ref(),
            bytes,
            0o600,
            crate::NODE_TEMP_PURPOSE,
        )
        .with_context(|| format!("publish {}", dir.join(name).display()))?;
    Ok(())
}

#[derive(Debug)]
struct Step {
    kind: TrustEventKind,
    record: SignerRecord,
    /// The key a `succeeded` step replaces.
    predecessor: Option<String>,
}

fn replaced(
    current: &SignerRecord,
    scope: Option<SignerScope>,
    status: Option<SignerStatus>,
) -> SignerRecord {
    let mut next = current.clone();
    if let Some(scope) = scope {
        next.scope = scope;
    }
    if let Some(status) = status {
        next.status = status;
    }
    next
}

fn find<'a>(records: &'a [SignerRecord], fingerprint: &str) -> Option<&'a SignerRecord> {
    records.iter().find(|r| r.fingerprint == fingerprint)
}

fn require_valid_scope(scope: &SignerScope) -> Result<(), TrustChangeError> {
    scope
        .validate()
        .map_err(|reason| TrustChangeError::ScopeInvalid { reason })
}

/// A publisher pin names namespaces; no other role carries bundle claims.
/// `claims_required` is true for every operator-made change. Only the signers
/// `ryeos init` records may be pinned with no namespace at all: the official
/// publisher, when no verified claims document names any, is pinned empty and
/// admits no bundle.
fn require_role_claims(
    role: SignerRole,
    scope: &SignerScope,
    claims_required: bool,
) -> Result<(), TrustChangeError> {
    let checked = if role == SignerRole::Publisher && claims_required {
        scope.validate_publisher()
    } else if role == SignerRole::Publisher {
        scope.validate()
    } else if scope.namespaces.is_empty() && scope.runtime_authority.is_empty() {
        Ok(())
    } else {
        Err("namespaces and runtime authority are claims of a publisher pin".to_string())
    };
    checked.map_err(|reason| TrustChangeError::ScopeInvalid { reason })
}

/// The retired records a succession moved their claims away from, each
/// mapped to the successor the chain's `succeeded` event names. A succession
/// moves a publisher's namespaces in one step: the successor holds them, and
/// the predecessor's record keeps the list only as the history of the same
/// holder. Such a record is never a claimant.
fn superseded_records(records: &[SignerRecord], chain: &[TrustEvent]) -> BTreeMap<String, String> {
    chain
        .iter()
        .filter(|event| event.kind == TrustEventKind::Succeeded)
        .filter_map(|event| {
            let predecessor = event.predecessor.as_ref()?;
            let record = find(records, predecessor)?;
            (record.status == SignerStatus::Retired)
                .then(|| (predecessor.clone(), event.signer.clone()))
        })
        .collect()
}

/// Refuse a claim on a segment another publisher's record holds. Active,
/// retired and revoked records all hold their claims, except a record for
/// which `not_claimant` is true: a predecessor a succession retired, whose
/// claims its successor now holds.
fn require_namespaces_unclaimed(
    records: &[SignerRecord],
    fingerprint: &str,
    scope: &SignerScope,
    not_claimant: &dyn Fn(&str) -> bool,
) -> Result<(), TrustChangeError> {
    for segment in &scope.namespaces {
        if let Some(holder) = records.iter().find(|record| {
            record.fingerprint != fingerprint
                && record.role == SignerRole::Publisher
                && !not_claimant(&record.fingerprint)
                && record.scope.namespaces.contains(segment)
        }) {
            return Err(TrustChangeError::NamespaceClaimedByOther {
                segment: segment.clone(),
                holder: holder.fingerprint.clone(),
            });
        }
    }
    Ok(())
}

/// Refuse a scope that no longer admits an installed bundle the current scope
/// admits. `installed` is read only when a publisher's scope actually changes.
fn require_no_installed_narrowing(
    existing: &SignerRecord,
    next: &SignerScope,
    installed: &dyn Fn() -> Result<Vec<InstalledBundleClaim>>,
) -> Result<(), anyhow::Error> {
    if existing.role != SignerRole::Publisher {
        return Ok(());
    }
    let mut falling: Vec<String> = installed()?
        .into_iter()
        .filter(|bundle| bundle.signer == existing.fingerprint)
        .filter(|bundle| {
            ryeos_engine::trust::admit_bundle_under_pin(
                &existing.scope,
                &bundle.bundle_id,
                &bundle.runtime_authority,
            )
            .is_ok()
                && ryeos_engine::trust::admit_bundle_under_pin(
                    next,
                    &bundle.bundle_id,
                    &bundle.runtime_authority,
                )
                .is_err()
        })
        .map(|bundle| bundle.bundle_id)
        .collect();
    falling.sort();
    falling.dedup();
    if falling.is_empty() {
        return Ok(());
    }
    Err(TrustChangeError::PinNarrowsInstalled {
        fingerprint: existing.fingerprint.clone(),
        bundles: falling,
    }
    .into())
}

fn candidate_fingerprint(key: &VerifyingKey) -> String {
    ryeos_engine::trust::compute_fingerprint(key)
}

/// An authoring key holds exactly the authoring scope. Its registry scope
/// does not decide trust (endorsements do), so no other scope may be pinned
/// or set for it.
fn require_authoring_scope(
    role: SignerRole,
    scope: &SignerScope,
    fingerprint: &str,
) -> Result<(), TrustChangeError> {
    if role == SignerRole::Authoring && *scope != SignerScope::authoring_default() {
        return Err(TrustChangeError::AuthoringScopeRetired {
            fingerprint: fingerprint.to_owned(),
        });
    }
    Ok(())
}

/// Derive the steps a change needs from the current records. An empty list is
/// an idempotent no-op.
///
/// `principal_pins` are the principal records the node pinned: a key one of
/// them retired is not registered anew, whatever the registry holds.
/// `superseded` maps each predecessor a succession retired to its successor
/// (see [`superseded_records`]).
fn plan(
    change: &Change,
    records: &[SignerRecord],
    superseded: &BTreeMap<String, String>,
    node_fingerprint: &str,
    principal_pins: &[ryeos_engine::trust::PrincipalPinEntry],
    installed: &dyn Fn() -> Result<Vec<InstalledBundleClaim>>,
) -> Result<Vec<Step>, anyhow::Error> {
    plan_claims(
        change,
        records,
        superseded,
        node_fingerprint,
        principal_pins,
        installed,
        true,
    )
}

/// [`plan`] with the choice of whether a publisher pin must name a namespace.
fn plan_claims(
    change: &Change,
    records: &[SignerRecord],
    superseded: &BTreeMap<String, String>,
    node_fingerprint: &str,
    principal_pins: &[ryeos_engine::trust::PrincipalPinEntry],
    installed: &dyn Fn() -> Result<Vec<InstalledBundleClaim>>,
    claims_required: bool,
) -> Result<Vec<Step>, anyhow::Error> {
    let retired_in_record = |fingerprint: &str| {
        let named = format!("fp:{fingerprint}");
        principal_pins.iter().any(|entry| {
            entry.record.key_state(&named) == Some(ryeos_engine::trust::PrincipalKeyState::Retired)
        })
    };
    let revoked = |r: &SignerRecord| {
        anyhow!(ryeos_engine::trust::TrustError::SignerRevoked {
            fingerprint: r.fingerprint.clone(),
            label: r.label.clone(),
        })
    };
    let is_superseded = |fingerprint: &str| superseded.contains_key(fingerprint);
    let refuse_superseded = |record: &SignerRecord| match superseded.get(&record.fingerprint) {
        Some(successor) => Err(TrustChangeError::Superseded {
            fingerprint: record.fingerprint.clone(),
            successor: successor.clone(),
        }),
        None => Ok(()),
    };
    match change {
        Change::Pin {
            key,
            label,
            role,
            scope,
        } => {
            require_valid_scope(scope)?;
            require_role_claims(*role, scope, claims_required)?;
            require_authoring_scope(*role, scope, &candidate_fingerprint(key))?;
            if *role == SignerRole::Publisher {
                require_namespaces_unclaimed(
                    records,
                    &candidate_fingerprint(key),
                    scope,
                    &is_superseded,
                )?;
            }
            let candidate =
                SignerRecord::new(key, label, *role, scope.clone(), SignerStatus::Active);
            if candidate.fingerprint == node_fingerprint {
                return Err(TrustChangeError::NodeKey {
                    fingerprint: candidate.fingerprint,
                }
                .into());
            }
            match find(records, &candidate.fingerprint) {
                None if retired_in_record(&candidate.fingerprint) => {
                    Err(TrustChangeError::Retired {
                        fingerprint: candidate.fingerprint.clone(),
                    }
                    .into())
                }
                None => Ok(vec![Step {
                    predecessor: None,
                    kind: TrustEventKind::Pinned,
                    record: candidate,
                }]),
                Some(existing) if existing.status == SignerStatus::Revoked => {
                    Err(revoked(existing))
                }
                Some(existing) if existing.status == SignerStatus::Retired => {
                    Err(TrustChangeError::Retired {
                        fingerprint: existing.fingerprint.clone(),
                    }
                    .into())
                }
                Some(existing) if existing.role == *role && existing.scope == *scope => Ok(vec![]),
                Some(existing) => {
                    require_no_installed_narrowing(existing, scope, installed)?;
                    Err(TrustChangeError::ExistsDifferentScope {
                        fingerprint: existing.fingerprint.clone(),
                    }
                    .into())
                }
            }
        }
        Change::Scope { fingerprint, scope } => {
            require_valid_scope(scope)?;
            let existing = find(records, fingerprint).ok_or_else(|| TrustChangeError::Unknown {
                fingerprint: fingerprint.clone(),
            })?;
            if existing.status == SignerStatus::Revoked {
                return Err(revoked(existing));
            }
            refuse_superseded(existing)?;
            require_authoring_scope(existing.role, scope, &existing.fingerprint)?;
            require_role_claims(existing.role, scope, claims_required)?;
            if existing.scope == *scope {
                return Ok(vec![]);
            }
            if existing.role == SignerRole::Publisher {
                require_namespaces_unclaimed(
                    records,
                    &existing.fingerprint,
                    scope,
                    &is_superseded,
                )?;
            }
            require_no_installed_narrowing(existing, scope, installed)?;
            Ok(vec![Step {
                predecessor: None,
                kind: TrustEventKind::ScopeChanged,
                record: replaced(existing, Some(scope.clone()), None),
            }])
        }
        Change::ReleaseNamespace {
            fingerprint,
            segment,
        } => {
            let existing = find(records, fingerprint).ok_or_else(|| TrustChangeError::Unknown {
                fingerprint: fingerprint.clone(),
            })?;
            refuse_superseded(existing)?;
            if existing.role != SignerRole::Publisher
                || !existing.scope.namespaces.contains(segment)
            {
                return Err(TrustChangeError::NamespaceNotHeld {
                    fingerprint: fingerprint.clone(),
                    segment: segment.clone(),
                }
                .into());
            }
            let mut scope = existing.scope.clone();
            scope.namespaces.retain(|held| held != segment);
            scope.runtime_authority.remove(segment);
            require_no_installed_narrowing(existing, &scope, installed)?;
            Ok(vec![Step {
                predecessor: None,
                kind: TrustEventKind::ScopeChanged,
                record: replaced(existing, Some(scope), None),
            }])
        }
        Change::Retire { fingerprint } => {
            let existing = find(records, fingerprint).ok_or_else(|| TrustChangeError::Unknown {
                fingerprint: fingerprint.clone(),
            })?;
            match existing.status {
                SignerStatus::Revoked => Err(revoked(existing)),
                SignerStatus::Retired => Ok(vec![]),
                SignerStatus::Active => Ok(vec![Step {
                    predecessor: None,
                    kind: TrustEventKind::Retired,
                    record: replaced(existing, None, Some(SignerStatus::Retired)),
                }]),
            }
        }
        Change::Revoke { fingerprint } => {
            let existing = find(records, fingerprint).ok_or_else(|| TrustChangeError::Unknown {
                fingerprint: fingerprint.clone(),
            })?;
            if existing.status == SignerStatus::Revoked {
                return Ok(vec![]);
            }
            Ok(vec![Step {
                predecessor: None,
                kind: TrustEventKind::Revoked,
                record: replaced(existing, None, Some(SignerStatus::Revoked)),
            }])
        }
        Change::Succeed {
            old_fingerprint,
            statement,
        } => {
            let old = find(records, old_fingerprint).ok_or_else(|| TrustChangeError::Unknown {
                fingerprint: old_fingerprint.clone(),
            })?;
            if old.status == SignerStatus::Revoked {
                return Err(revoked(old));
            }
            if ryeos_engine::trust::is_known_public(&old.fingerprint) {
                return Err(TrustChangeError::SuccessionFromPublicKey {
                    fingerprint: old.fingerprint.clone(),
                }
                .into());
            }
            if old.status != SignerStatus::Active {
                return Err(TrustChangeError::SuccessionOldKeyNotActive {
                    fingerprint: old.fingerprint.clone(),
                }
                .into());
            }
            // The successor key enters the old key's signer role: judge its
            // algorithm from the key-role table before anything else.
            let named = SuccessionStatement::parse_unverified(statement)
                .map_err(|reason| TrustChangeError::SuccessionInvalid { reason })?;
            lillux::crypto::admit_tagged(&named.new_public_key, old.role.as_str())
                .map_err(|refusal| TrustChangeError::KeyNotAdmitted { refusal })?;
            let parsed = SuccessionStatement::parse_and_verify(statement, old)
                .map_err(|reason| TrustChangeError::SuccessionInvalid { reason })?;
            let new_key = parsed
                .new_verifying_key(old.role)
                .map_err(|reason| TrustChangeError::SuccessionInvalid { reason })?;
            let new_record = SignerRecord::new(
                &new_key,
                &old.label,
                old.role,
                if old.role == SignerRole::Authoring {
                    SignerScope::authoring_default()
                } else {
                    old.scope.clone()
                },
                SignerStatus::Active,
            );
            if new_record.fingerprint == node_fingerprint {
                return Err(TrustChangeError::NodeKey {
                    fingerprint: new_record.fingerprint,
                }
                .into());
            }
            // The claim moves in this one step: the old record, retired here,
            // stops being a claimant, so the successor's claims are judged
            // against every other record.
            if new_record.role == SignerRole::Publisher {
                require_namespaces_unclaimed(
                    records,
                    &new_record.fingerprint,
                    &new_record.scope,
                    &|holder: &str| holder == old.fingerprint.as_str() || is_superseded(holder),
                )?;
            }
            let mut steps = Vec::new();
            match find(records, &new_record.fingerprint) {
                None => steps.push(Step {
                    predecessor: Some(old.fingerprint.clone()),
                    kind: TrustEventKind::Succeeded,
                    record: new_record,
                }),
                Some(existing) if existing.status == SignerStatus::Revoked => {
                    return Err(revoked(existing));
                }
                Some(existing) if existing.status == SignerStatus::Retired => {
                    return Err(TrustChangeError::SuccessionReplacementNotNew {
                        fingerprint: existing.fingerprint.clone(),
                    }
                    .into());
                }
                Some(_) => {}
            }
            steps.push(Step {
                predecessor: None,
                kind: TrustEventKind::Retired,
                record: replaced(old, None, Some(SignerStatus::Retired)),
            });
            Ok(steps)
        }
    }
}

/// Whether `change` is a succession the registry already recorded: the old
/// key is retired and the chain holds the `succeeded` event that admitted
/// the statement's new key from it. Applying the same statement again then
/// writes nothing, so an offline operation converges on rerun; a different
/// successor for the same old key is not this case and is refused.
fn succession_already_recorded(view: &RegistryView, change: &Change) -> bool {
    let Change::Succeed {
        old_fingerprint,
        statement,
    } = change
    else {
        return false;
    };
    let Some(old) = find(&view.records, old_fingerprint) else {
        return false;
    };
    if old.status != SignerStatus::Retired {
        return false;
    }
    let Ok(parsed) = SuccessionStatement::parse_and_verify(statement, old) else {
        return false;
    };
    view.chain.iter().any(|event| {
        event.kind == TrustEventKind::Succeeded
            && event.signer == parsed.new_fingerprint
            && event.predecessor.as_deref() == Some(old_fingerprint.as_str())
    })
}

/// Apply one change under the node state lock.
pub fn apply_change(
    app_root: &Path,
    _lock: &StateLock,
    actor: &Actor<'_>,
    change: &Change,
) -> Result<Outcome> {
    let view = load_view(app_root)?;
    let node_key = load_node_verifying_key(app_root)?;
    let node_fingerprint = ryeos_engine::trust::compute_fingerprint(&node_key);
    refuse_known_public_pin_on_mixed_node(app_root, change)?;
    let pins = ryeos_engine::trust::load_principal_pins(app_root, &node_key)?;
    let steps = if succession_already_recorded(&view, change) {
        Vec::new()
    } else {
        plan(
            change,
            &view.records,
            &superseded_records(&view.records, &view.chain),
            &node_fingerprint,
            &pins,
            &|| installed_bundle_claims(app_root, &node_key, &view.records),
        )?
    };
    write_steps(app_root, actor, view, steps)
}

/// The bundles installed on this node, read the way the node reads them: the
/// registrations under `node/bundles`, each bundle's signed manifest verified
/// against the registry as it stands. A node with no registrations has no
/// installed bundles. A bundle whose manifest no longer verifies runs under
/// no pin and is left out.
pub fn installed_bundle_claims(
    app_root: &Path,
    node_key: &VerifyingKey,
    records: &[SignerRecord],
) -> Result<Vec<InstalledBundleClaim>> {
    let registrations_dir = app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("bundles");
    if !registrations_dir.is_dir() {
        return Ok(Vec::new());
    }
    let trust_store = TrustStore::from_registry(*node_key, records.to_vec())?;
    let loader = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
        app_root,
        trust_store: &trust_store,
    };
    let registered = match loader.load_registrations() {
        Ok(registered) => registered,
        Err(error)
            if ryeos_node_runtime::bundle_bootstrap::BundleRegistrationRefusal::find(&error)
                .is_some_and(|refusal| {
                    refusal.code == ryeos_node_runtime::bundle_bootstrap::BUNDLE_REGISTRATIONS_EMPTY
                }) =>
        {
            return Ok(Vec::new());
        }
        Err(error) => return Err(error).context("read the installed bundle registrations"),
    };
    let mut claims = Vec::new();
    for record in registered {
        let Ok(verified) = ryeos_bundle::manifest::load_verified_manifest(
            &record.path.join(ryeos_engine::AI_DIR),
            &record.name,
            &trust_store,
        ) else {
            continue;
        };
        claims.push(InstalledBundleClaim {
            bundle_id: record.name,
            signer: verified.signer_fingerprint,
            runtime_authority: verified.manifest.runtime_authority.declared_pin_kinds(),
        });
    }
    Ok(claims)
}

/// Pinning a known-public key (the development publisher key) on a node whose
/// registered bundles are signed by an official publisher key would make it a
/// mixed node: refused with the same code the start and doctor judgments use.
/// A bundle signer that cannot be read refuses the pin too
/// (`known_public_trust_unjudgeable`).
fn refuse_known_public_pin_on_mixed_node(app_root: &Path, change: &Change) -> Result<()> {
    let Change::Pin { key, .. } = change else {
        return Ok(());
    };
    let fingerprint = ryeos_engine::trust::compute_fingerprint(key);
    if !ryeos_engine::trust::is_known_public(&fingerprint) {
        return Ok(());
    }
    let store = ryeos_engine::trust::TrustStore::load_node_registry(app_root)?;
    ryeos_node_runtime::bundle_bootstrap::judge_installed_node(
        app_root,
        &store,
        Some(&fingerprint),
    )?;
    Ok(())
}

/// [`apply_change`], running `before_write` once the change is known to be
/// valid and before any record or event is written. A refused change runs
/// nothing; a change that writes nothing (already in force) still runs it,
/// so an effect that `before_write` completes converges on rerun.
pub fn apply_change_with<T>(
    app_root: &Path,
    _lock: &StateLock,
    actor: &Actor<'_>,
    change: &Change,
    before_write: impl FnOnce() -> Result<T>,
) -> Result<(Outcome, T)> {
    let view = load_view(app_root)?;
    let node_key = load_node_verifying_key(app_root)?;
    let node_fingerprint = ryeos_engine::trust::compute_fingerprint(&node_key);
    refuse_known_public_pin_on_mixed_node(app_root, change)?;
    let pins = ryeos_engine::trust::load_principal_pins(app_root, &node_key)?;
    let steps = if succession_already_recorded(&view, change) {
        Vec::new()
    } else {
        plan(
            change,
            &view.records,
            &superseded_records(&view.records, &view.chain),
            &node_fingerprint,
            &pins,
            &|| installed_bundle_claims(app_root, &node_key, &view.records),
        )?
    };
    let effect = before_write()?;
    Ok((write_steps(app_root, actor, view, steps)?, effect))
}

/// The claims `requested` adds to an existing publisher scope: `existing`
/// with every namespace and runtime-authority kind of `requested` it lacks
/// added, and what was added, or `None` when it already holds them all.
/// Nothing is removed.
fn widened_publisher_scope(
    existing: &SignerScope,
    requested: &SignerScope,
) -> Option<(
    SignerScope,
    Vec<String>,
    BTreeMap<String, Vec<RuntimeAuthorityKind>>,
)> {
    let mut next = existing.clone();
    let mut added_namespaces = Vec::new();
    for segment in &requested.namespaces {
        if !next.namespaces.contains(segment) {
            next.namespaces.push(segment.clone());
            added_namespaces.push(segment.clone());
        }
    }
    let mut added_runtime_authority = BTreeMap::new();
    for (segment, kinds) in &requested.runtime_authority {
        let held = next.runtime_authority.entry(segment.clone()).or_default();
        let added: Vec<RuntimeAuthorityKind> = kinds
            .iter()
            .copied()
            .filter(|kind| !held.contains(kind))
            .collect();
        held.extend(added.iter().copied());
        if !added.is_empty() {
            added_runtime_authority.insert(segment.clone(), added);
        }
    }
    (next != *existing).then_some((next, added_namespaces, added_runtime_authority))
}

/// Record the signers a fresh or re-run `ryeos init` pins. A key with no
/// record is pinned with its requested scope. An existing record is kept,
/// except that an active publisher record gains the namespaces and
/// runtime authority its requested scope (the claims of the trust documents
/// this init installs) holds and the record lacks: a re-run init, a profile
/// switch included, judges its seed bundles against the claims of the
/// documents it installs. A record is never narrowed here. A revoked key is
/// refused.
pub fn record_init_signers(
    app_root: &Path,
    lock: &StateLock,
    actor: &Actor<'_>,
    signers: &[(VerifyingKey, String, SignerRole, SignerScope)],
) -> Result<Outcome> {
    let mut combined = Outcome {
        records: Vec::new(),
        events_written: 0,
        registry_digest: String::new(),
        widened: Vec::new(),
    };
    for (key, label, role, scope) in signers {
        let view = load_view(app_root)?;
        let fingerprint = ryeos_engine::trust::compute_fingerprint(key);
        if let Some(existing) = find(&view.records, &fingerprint) {
            if existing.status == SignerStatus::Revoked {
                return Err(anyhow!(ryeos_engine::trust::TrustError::SignerRevoked {
                    fingerprint,
                    label: existing.label.clone(),
                }));
            }
            let widened = (existing.status == SignerStatus::Active
                && existing.role == SignerRole::Publisher
                && *role == SignerRole::Publisher)
                .then(|| widened_publisher_scope(&existing.scope, scope))
                .flatten();
            let Some((widened, added_namespaces, added_runtime_authority)) = widened else {
                combined.records.push(existing.clone());
                continue;
            };
            let widening = PublisherWidening {
                fingerprint: fingerprint.clone(),
                owner: existing.label.clone(),
                added_namespaces,
                added_runtime_authority,
            };
            let node_key = load_node_verifying_key(app_root)?;
            let node_fingerprint = ryeos_engine::trust::compute_fingerprint(&node_key);
            let steps = plan_claims(
                &Change::Scope {
                    fingerprint: fingerprint.clone(),
                    scope: widened,
                },
                &view.records,
                &superseded_records(&view.records, &view.chain),
                &node_fingerprint,
                &ryeos_engine::trust::load_principal_pins(app_root, &node_key)?,
                &|| Ok(Vec::new()),
                false,
            )?;
            // The init's own request digest already names this key's pin
            // event; the widening is its own request, named by the init and
            // the record it produces, so a rerun converges on it.
            let widening_digest = lillux::sha256_hex(
                format!(
                    "ryeos/init-trust-widen/v1:{}:{}",
                    actor.request_digest,
                    steps
                        .first()
                        .map(|step| step.record.content_digest())
                        .unwrap_or_default()
                )
                .as_bytes(),
            );
            let widening_actor = Actor {
                node_key: actor.node_key,
                operator: actor.operator,
                request_digest: &widening_digest,
            };
            let outcome = write_steps(app_root, &widening_actor, view, steps)?;
            combined.events_written += outcome.events_written;
            combined.records.extend(outcome.records);
            combined.widened.push(widening);
            continue;
        }
        let node_key = load_node_verifying_key(app_root)?;
        let node_fingerprint = ryeos_engine::trust::compute_fingerprint(&node_key);
        let steps = plan_claims(
            &Change::Pin {
                key: *key,
                label: label.clone(),
                role: *role,
                scope: scope.clone(),
            },
            &view.records,
            &superseded_records(&view.records, &view.chain),
            &node_fingerprint,
            &ryeos_engine::trust::load_principal_pins(app_root, &node_key)?,
            &|| Ok(Vec::new()),
            false,
        )?;
        let _ = lock;
        let outcome = write_steps(app_root, actor_for_init(actor), view, steps)?;
        combined.events_written += outcome.events_written;
        combined.records.extend(outcome.records);
    }
    combined.registry_digest = current_digest(app_root)?;
    Ok(combined)
}

fn actor_for_init<'a, 'b>(actor: &'b Actor<'a>) -> &'b Actor<'a> {
    actor
}

fn write_steps(
    app_root: &Path,
    actor: &Actor<'_>,
    view: RegistryView,
    steps: Vec<Step>,
) -> Result<Outcome> {
    let signers = signers_dir(app_root);
    let events = events_dir(app_root);
    let mut chain = view.chain;
    let mut outcome_records = Vec::new();
    let mut written = 0;
    for step in steps {
        let fingerprint = step.record.fingerprint.clone();
        let content_digest = step.record.content_digest();
        let already = chain
            .iter()
            .find(|e| e.request_digest == actor.request_digest && e.signer == fingerprint)
            .cloned();
        let mut record = step.record;
        match already {
            Some(event) => {
                // The event for this request was written before a crash; only
                // the record can be missing.
                if event.record_digest != content_digest {
                    return Err(anyhow!(
                        "trust_event_chain_broken: event {} for this request commits to a \
                         different record than the one the request now produces",
                        event.digest()
                    ));
                }
                record.event = event.digest();
            }
            None => {
                if step.kind == TrustEventKind::Retired && record.retirement_binds_holdings() {
                    write_retired_holdings(app_root, actor.node_key, &fingerprint)?;
                }
                let event = TrustEvent {
                    schema: TRUST_EVENT_SCHEMA.to_string(),
                    seq: chain.len() as u64 + 1,
                    previous: chain.last().map(TrustEvent::digest),
                    kind: step.kind,
                    signer: fingerprint.clone(),
                    record_digest: content_digest,
                    request_digest: actor.request_digest.to_string(),
                    operator: actor.operator.to_string(),
                    predecessor: step.predecessor.clone(),
                };
                write_file(
                    &events,
                    &event.file_name(),
                    event.render_signed(actor.node_key)?.as_bytes(),
                )?;
                record.event = event.digest();
                chain.push(event);
                written += 1;
            }
        }
        write_file(
            &signers,
            &record.file_name(),
            record.render_signed(actor.node_key)?.as_bytes(),
        )?;
        outcome_records.push(record);
    }
    Ok(Outcome {
        records: outcome_records,
        events_written: written,
        registry_digest: current_digest(app_root)?,
        widened: Vec::new(),
    })
}

/// Write the holdings record of `fingerprint`, which the step being applied
/// retires: everything it signed that the node holds now ([`held_by`]),
/// signed by the node key like every registry record, mode 0600.
fn write_retired_holdings(app_root: &Path, node_key: &SigningKey, fingerprint: &str) -> Result<()> {
    let digests = held_by(app_root, fingerprint)
        .with_context(|| format!("record what retired signer {fingerprint} still verifies"))?;
    let holdings = RetiredHoldings::new(fingerprint, digests);
    write_file(
        &holdings_dir(app_root),
        &holdings.file_name(),
        holdings.render_signed(node_key)?.as_bytes(),
    )
}

/// The digests of the content signed by `fingerprint` that this node holds:
/// every manifest, kind schema, item, route and command in the trees of its
/// registered bundles (and no other tree), and the bundle-publication
/// attestations behind its active bundle selection, when it has one.
pub fn held_by(app_root: &Path, fingerprint: &str) -> Result<BTreeSet<String>> {
    let trust_store =
        TrustStore::load_node_registry(app_root).context("load the node signer registry")?;
    let mut held = BTreeSet::new();

    let loader = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
        app_root,
        trust_store: &trust_store,
    };
    let registrations = match loader.load_registrations() {
        Ok(registrations) => registrations,
        // A node with no registration holds no bundle content.
        Err(error)
            if ryeos_node_runtime::bundle_bootstrap::BundleRegistrationRefusal::find(&error)
                .is_some_and(|refusal| {
                    refusal.code
                        == ryeos_node_runtime::bundle_bootstrap::BUNDLE_REGISTRATIONS_MISSING
                        || refusal.code
                            == ryeos_node_runtime::bundle_bootstrap::BUNDLE_REGISTRATIONS_EMPTY
                }) =>
        {
            Vec::new()
        }
        Err(error) => return Err(error.context("read the node's bundle registrations")),
    };
    if !registrations.is_empty() {
        // Kinds come from the natively registered bundles, as the node's own
        // kind registry does.
        let schema_roots: Vec<_> = registrations
            .iter()
            .filter(|registration| registration.lane.is_none())
            .map(|registration| {
                registration
                    .path
                    .join(ryeos_engine::AI_DIR)
                    .join(ryeos_engine::KIND_SCHEMAS_DIR)
            })
            .filter(|dir| dir.is_dir())
            .collect();
        let kinds =
            ryeos_engine::kind_registry::KindRegistry::load_base(&schema_roots, &trust_store)
                .map_err(|error| anyhow!("load the registered bundles' kind schemas: {error}"))?;
        for registration in &registrations {
            held.extend(
                ryeos_bundle::preflight::signed_file_digests(
                    &registration.path,
                    &kinds,
                    fingerprint,
                )
                .with_context(|| {
                    format!(
                        "read registered bundle '{}' at {}",
                        registration.name,
                        registration.path.display()
                    )
                })?,
            );
        }
    }

    held.extend(held_publication_attestations(app_root, fingerprint)?);
    Ok(held)
}

/// The hashes of the publication attestations `fingerprint` issued that back
/// the node's active bundle selection: each catalog publication at the
/// node's high-water, the curated set, every generation in the set and its
/// substrate release. Empty when the node has no active selection.
fn held_publication_attestations(app_root: &Path, fingerprint: &str) -> Result<BTreeSet<String>> {
    let mut held = BTreeSet::new();
    if ryeos_app::bundle_set_transaction::ActiveBundleSelectionStore::new(app_root)
        .load()?
        .is_none()
    {
        return Ok(held);
    }
    let cas = crate::bundle_set_update::open_stopped_bundle_cas(app_root)?;
    let Some((active, selection, set)) =
        crate::bundle_set_update::load_active_published_set(app_root, &cas)?
    else {
        return Ok(held);
    };
    let candidates = active
        .catalog_high_water
        .values()
        .map(|position| position.publication_attestation_hash.clone())
        .chain(selection.curated_set_attestation_hash.clone())
        .chain(
            set.entries
                .iter()
                .map(|entry| entry.publisher_attestation_hash.clone()),
        )
        .chain(std::iter::once(
            set.substrate_release_attestation_hash.clone(),
        ));
    for hash in candidates {
        let Some(value) = cas.get_object(&hash)? else {
            continue;
        };
        let attestation = ryeos_state::objects::Attestation::from_value(&value)
            .with_context(|| format!("held publication attestation {hash} is invalid"))?;
        if attestation.issuer_fingerprint()? == fingerprint {
            // The CAS key and the identity the consumer recomputes from the
            // parsed attestation name the same object; both are held.
            held.insert(
                ryeos_app::bundle_publication::consumer::publication_attestation_hash(
                    &attestation,
                )?,
            );
            held.insert(hash);
        }
    }
    Ok(held)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node_setup() -> (tempfile::TempDir, SigningKey) {
        use base64::Engine as _;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join(".ryeos/node/identity");
        std::fs::create_dir_all(&dir).unwrap();
        let node = lillux::crypto::create_signing_key(&dir.join("private_key.pem")).unwrap();
        let node_vk = node.verifying_key();
        let doc = serde_json::json!({
            "kind": "identity/v1",
            "principal_id": format!("fp:{}", ryeos_engine::trust::compute_fingerprint(&node_vk)),
            "signing_key": format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD.encode(node_vk.as_bytes())
            ),
        });
        std::fs::write(dir.join("public-identity.json"), doc.to_string()).unwrap();
        (root, node)
    }

    fn actor<'a>(node: &'a SigningKey, request: &'a str) -> Actor<'a> {
        Actor {
            node_key: node,
            operator: "op",
            request_digest: request,
        }
    }

    fn lock(root: &Path) -> StateLock {
        StateLock::acquire(&default_lock_path(root)).unwrap()
    }

    fn pin(vk: VerifyingKey, scope: SignerScope) -> Change {
        Change::Pin {
            key: vk,
            label: "t".into(),
            role: SignerRole::ProjectAuthor,
            scope,
        }
    }

    fn project_scope(p: &str) -> SignerScope {
        SignerScope {
            spaces: vec![ryeos_engine::trust::SignerSpace::Project],
            kinds: vec!["*".into()],
            projects: vec![p.parse().unwrap()],
            namespaces: Vec::new(),
            runtime_authority: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn a_key_its_principal_retired_is_not_pinned_anew() {
        use ryeos_engine::trust::{
            PrincipalEventKind, PrincipalPinEntry, principal_record_for_tests,
        };
        let root_key = SigningKey::from_bytes(&[5u8; 32]);
        let vk = SigningKey::from_bytes(&[9u8; 32]);
        let entry_for = |later: &[PrincipalEventKind]| {
            let mut events = vec![(PrincipalEventKind::AddKey, &root_key, &vk)];
            events.extend(later.iter().map(|kind| (*kind, &root_key, &vk)));
            let record = principal_record_for_tests(&root_key, &events)
                .verify()
                .unwrap();
            PrincipalPinEntry {
                principal: record.principal().clone(),
                pin_id: "pin".into(),
                record,
            }
        };
        let change = pin(vk.verifying_key(), project_scope("own:p"));
        let Err(refused) = plan(
            &change,
            &[],
            &BTreeMap::new(),
            "x",
            &[entry_for(&[PrincipalEventKind::RetireKey])],
            &|| Ok(Vec::new()),
        ) else {
            panic!("a key its pinned record retired must not be pinned anew");
        };
        assert!(
            refused.to_string().contains("trust_signer_retired"),
            "{refused}"
        );
        // A key its record holds active is pinned as before.
        assert_eq!(
            plan(
                &change,
                &[],
                &BTreeMap::new(),
                "x",
                &[entry_for(&[])],
                &|| Ok(Vec::new())
            )
            .unwrap()
            .len(),
            1
        );
    }

    /// Install one bundle whose manifest is signed by `publisher`, registered
    /// under the node key.
    fn install_bundle_signed_by(
        root: &Path,
        node: &SigningKey,
        name: &str,
        publisher: &SigningKey,
    ) {
        let bundle = root.join(".ryeos/bundles").join(name);
        std::fs::create_dir_all(bundle.join(".ryeos")).unwrap();
        std::fs::write(
            bundle.join(".ryeos/manifest.yaml"),
            lillux::signature::sign_content(&format!("name: {name}\n"), publisher, "#", None),
        )
        .unwrap();
        let registrations = root.join(".ryeos/node/bundles");
        std::fs::create_dir_all(&registrations).unwrap();
        let body = serde_json::json!({ "kind": "node", "path": bundle });
        std::fs::write(
            registrations.join(format!("{name}.yaml")),
            lillux::signature::sign_content(
                &serde_yaml::to_string(&body).unwrap(),
                node,
                "#",
                None,
            ),
        )
        .unwrap();
    }

    fn development_key() -> SigningKey {
        lillux::crypto::load_signing_key(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../.dev-keys/PUBLISHER_DEV.pem")
                .canonicalize()
                .unwrap(),
        )
        .unwrap()
    }

    fn pin_publisher(vk: VerifyingKey) -> Change {
        Change::Pin {
            key: vk,
            label: "development".into(),
            role: SignerRole::Publisher,
            scope: SignerScope::everywhere().with_publisher_claims(&["core"], &[]),
        }
    }

    #[test]
    fn pinning_the_development_key_beside_an_official_bundle_is_refused_on_both_paths() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let official = SigningKey::from_bytes(&[11u8; 32]);
        let _official = ryeos_engine::trust::treat_as_official(
            &ryeos_engine::trust::compute_fingerprint(&official.verifying_key()),
        );
        install_bundle_signed_by(root.path(), &node, "core", &official);
        let change = pin_publisher(development_key().verifying_key());

        let error = apply_change(root.path(), &l, &actor(&node, "r1"), &change).unwrap_err();
        assert!(
            format!("{error:#}").contains("known_public_trust_in_mixed_node"),
            "{error:#}"
        );
        let mut ran = false;
        let error = apply_change_with(root.path(), &l, &actor(&node, "r2"), &change, || {
            ran = true;
            Ok(())
        })
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("known_public_trust_in_mixed_node"),
            "{error:#}"
        );
        assert!(!ran, "a refused pin runs nothing before the write");
        let store = TrustStore::load_node_registry(root.path()).unwrap();
        assert!(!store.is_trusted(&ryeos_engine::trust::compute_fingerprint(
            &development_key().verifying_key()
        )));
    }

    #[test]
    fn a_broken_registration_beside_an_official_bundle_refuses_the_development_key_pin() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let official = SigningKey::from_bytes(&[13u8; 32]);
        let _official = ryeos_engine::trust::treat_as_official(
            &ryeos_engine::trust::compute_fingerprint(&official.verifying_key()),
        );
        install_bundle_signed_by(root.path(), &node, "core", &official);
        std::fs::write(
            root.path().join(".ryeos/node/bundles/broken.yaml"),
            "not a signed registration\n",
        )
        .unwrap();
        let error = apply_change(
            root.path(),
            &l,
            &actor(&node, "r1"),
            &pin_publisher(development_key().verifying_key()),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("known_public_trust_unjudgeable"),
            "{error:#}"
        );
        let store = TrustStore::load_node_registry(root.path()).unwrap();
        assert!(!store.is_trusted(&ryeos_engine::trust::compute_fingerprint(
            &development_key().verifying_key()
        )));
    }

    #[test]
    fn pinning_the_development_key_beside_a_third_party_bundle_is_allowed() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        install_bundle_signed_by(
            root.path(),
            &node,
            "own",
            &SigningKey::from_bytes(&[12u8; 32]),
        );
        let out = apply_change(
            root.path(),
            &l,
            &actor(&node, "r1"),
            &pin_publisher(development_key().verifying_key()),
        )
        .unwrap();
        assert_eq!(out.events_written, 1);
    }

    #[test]
    fn pinning_the_development_key_on_an_all_development_node_is_allowed() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        install_bundle_signed_by(root.path(), &node, "core", &development_key());
        let out = apply_change(
            root.path(),
            &l,
            &actor(&node, "r1"),
            &pin_publisher(development_key().verifying_key()),
        )
        .unwrap();
        assert_eq!(out.events_written, 1);
    }

    #[test]
    fn trust_pin_writes_signed_record_and_event() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let vk = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        let out = apply_change(
            root.path(),
            &l,
            &actor(&node, "r1"),
            &pin(vk, project_scope("own:p")),
        )
        .unwrap();
        assert_eq!(out.events_written, 1);
        let store = TrustStore::load_node_registry(root.path()).unwrap();
        assert!(store.is_trusted(&ryeos_engine::trust::compute_fingerprint(&vk)));
    }

    #[test]
    fn an_authoring_key_holds_only_the_authoring_scope() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let vk = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        let fp = ryeos_engine::trust::compute_fingerprint(&vk);
        let pin_authoring = |scope: SignerScope| Change::Pin {
            key: vk,
            label: "authoring".into(),
            role: SignerRole::Authoring,
            scope,
        };

        let wide = SignerScope {
            spaces: vec![ryeos_engine::trust::SignerSpace::Project],
            kinds: vec!["knowledge".into()],
            projects: Vec::new(),
            namespaces: Vec::new(),
            runtime_authority: std::collections::BTreeMap::new(),
        };
        let error = apply_change(
            root.path(),
            &l,
            &actor(&node, "r1"),
            &pin_authoring(wide.clone()),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("trust_authoring_scope_retired"),
            "{error:#}"
        );

        apply_change(
            root.path(),
            &l,
            &actor(&node, "r2"),
            &pin_authoring(SignerScope::authoring_default()),
        )
        .unwrap();
        let error = apply_change(
            root.path(),
            &l,
            &actor(&node, "r3"),
            &Change::Scope {
                fingerprint: fp.clone(),
                scope: wide,
            },
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("trust_authoring_scope_retired"),
            "{error:#}"
        );

        let reset = apply_change(
            root.path(),
            &l,
            &actor(&node, "r4"),
            &Change::Scope {
                fingerprint: fp,
                scope: SignerScope::authoring_default(),
            },
        )
        .unwrap();
        assert_eq!(reset.events_written, 0, "already the authoring scope");
    }

    #[test]
    fn trust_pin_is_idempotent_for_same_key_role_scope() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let vk = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        apply_change(
            root.path(),
            &l,
            &actor(&node, "r1"),
            &pin(vk, project_scope("own:p")),
        )
        .unwrap();
        let again = apply_change(
            root.path(),
            &l,
            &actor(&node, "r2"),
            &pin(vk, project_scope("own:p")),
        )
        .unwrap();
        assert_eq!(again.events_written, 0);
    }

    #[test]
    fn trust_pin_refuses_existing_different_scope() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let vk = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        apply_change(
            root.path(),
            &l,
            &actor(&node, "r1"),
            &pin(vk, project_scope("own:p")),
        )
        .unwrap();
        let err = apply_change(
            root.path(),
            &l,
            &actor(&node, "r2"),
            &pin(vk, project_scope("own:q")),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("trust_signer_exists_different_scope")
        );
        assert!(err.to_string().contains("ryeos trust scope"));
    }

    #[test]
    fn trust_revoke_is_terminal_and_retire_then_pin_is_refused() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let vk = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        let fp = ryeos_engine::trust::compute_fingerprint(&vk);
        apply_change(
            root.path(),
            &l,
            &actor(&node, "r1"),
            &pin(vk, project_scope("own:p")),
        )
        .unwrap();
        apply_change(
            root.path(),
            &l,
            &actor(&node, "r2"),
            &Change::Retire {
                fingerprint: fp.clone(),
            },
        )
        .unwrap();
        let err = apply_change(
            root.path(),
            &l,
            &actor(&node, "r3"),
            &pin(vk, project_scope("own:p")),
        )
        .unwrap_err();
        assert!(err.to_string().contains("ryeos trust show"));
        apply_change(
            root.path(),
            &l,
            &actor(&node, "r4"),
            &Change::Revoke {
                fingerprint: fp.clone(),
            },
        )
        .unwrap();
        let err = apply_change(
            root.path(),
            &l,
            &actor(&node, "r5"),
            &Change::Retire { fingerprint: fp },
        )
        .unwrap_err();
        assert!(err.to_string().contains("trust_signer_revoked"));
    }

    #[test]
    fn rerun_after_event_before_record_completes_the_record() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let vk = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        let fp = ryeos_engine::trust::compute_fingerprint(&vk);
        apply_change(
            root.path(),
            &l,
            &actor(&node, "r1"),
            &pin(vk, project_scope("own:p")),
        )
        .unwrap();
        // Simulate a crash after the retire event but before its record.
        let view = load_view(root.path()).unwrap();
        let steps = plan(
            &Change::Retire {
                fingerprint: fp.clone(),
            },
            &view.records,
            &BTreeMap::new(),
            "x",
            &[],
            &|| Ok(Vec::new()),
        )
        .unwrap();
        let step = &steps[0];
        let event = TrustEvent {
            schema: TRUST_EVENT_SCHEMA.to_string(),
            seq: view.chain.len() as u64 + 1,
            previous: view.chain.last().map(TrustEvent::digest),
            kind: step.kind,
            signer: fp.clone(),
            record_digest: step.record.content_digest(),
            request_digest: "r2".into(),
            operator: "op".into(),
            predecessor: None,
        };
        write_file(
            &events_dir(root.path()),
            &event.file_name(),
            event.render_signed(&node).unwrap().as_bytes(),
        )
        .unwrap();
        // The records no longer match the chain head, but each record still
        // names a committed event; the rerun finishes the retire.
        apply_change(
            root.path(),
            &l,
            &actor(&node, "r2"),
            &Change::Retire {
                fingerprint: fp.clone(),
            },
        )
        .unwrap();
        let store = TrustStore::load_node_registry(root.path()).unwrap();
        assert_eq!(store.signer(&fp).unwrap().status, SignerStatus::Retired);
    }

    #[test]
    fn succeed_from_a_known_public_key_is_refused() {
        let (root, node) = node_setup();
        // A node with no bundles registered: pinning the known-public key
        // there makes no mixed node.
        std::fs::create_dir_all(root.path().join(".ryeos/node/bundles")).unwrap();
        let l = lock(root.path());
        let public = ryeos_engine::test_support::dev_publisher_verifying_key();
        let public_fp = ryeos_engine::trust::compute_fingerprint(&public);
        assert!(ryeos_engine::trust::is_known_public(&public_fp));
        apply_change(
            root.path(),
            &l,
            &actor(&node, "r1"),
            &Change::Pin {
                key: public,
                label: "dev-publisher".into(),
                role: SignerRole::Publisher,
                scope: SignerScope::publisher_default().with_publisher_claims(&["dev"], &[]),
            },
        )
        .unwrap();

        // The statement is never read: the refusal comes first, because
        // anyone holding the published private half could have signed it.
        let error = apply_change(
            root.path(),
            &l,
            &actor(&node, "r2"),
            &Change::Succeed {
                old_fingerprint: public_fp.clone(),
                statement: String::new(),
            },
        )
        .unwrap_err();
        let refusal = error
            .downcast_ref::<TrustChangeError>()
            .expect("typed trust change refusal");
        assert_eq!(refusal.code(), "trust_succession_from_public_key");
        assert!(error.to_string().contains(&public_fp), "{error:#}");

        let store = TrustStore::load_node_registry(root.path()).unwrap();
        assert_eq!(
            store.signer(&public_fp).unwrap().status,
            SignerStatus::Active,
            "a refused succession leaves the old key as it was"
        );
    }

    /// Write `bytes` to `path` with mode 0644, creating its parents.
    fn write_fixture(path: &Path, bytes: &[u8]) {
        write_fixture_mode(path, bytes, 0o644);
    }

    fn write_fixture_mode(path: &Path, bytes: &[u8], mode: u32) {
        use std::io::Write as _;
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut file = std::fs::File::create(path).unwrap();
        lillux::set_open_regular_file_mode(&file, mode).unwrap();
        file.write_all(bytes).unwrap();
    }

    const HELD_KIND_SCHEMA: &str = r##"location:
  directory: items
formats:
  - extensions: [".yaml"]
    parser: parser:test/fixed/fixed
    signature:
      prefix: "#"
effective_trust:
  include_references: false
resolution: []
composer: handler:ryeos/core/identity
composed_value_contract:
  root_type: mapping
  required: {}
"##;

    /// A bundle tree under `<root>/bundles/<name>` whose manifest, `held`
    /// kind schema, one item and one command are signed by `publisher`, plus
    /// one item signed by another key. Returns the bundle root.
    fn bundle_tree(root: &Path, name: &str, publisher: &SigningKey) -> std::path::PathBuf {
        let bundle = root.join("bundles").join(name);
        let ai = bundle.join(ryeos_engine::AI_DIR);
        let sign = |body: &str| lillux::signature::sign_content(body, publisher, "#", None);
        write_fixture(
            &ai.join("manifest.yaml"),
            sign(&format!(
                "name: {name}\nversion: '1.0'\nprovides_kinds: [held]\nrequires_kinds: []\nuses_kinds: []\n"
            ))
            .as_bytes(),
        );
        write_fixture(
            &ai.join("node/engine/kinds/held/held.kind-schema.yaml"),
            sign(HELD_KIND_SCHEMA).as_bytes(),
        );
        // The item names its bundle, so two trees never share an item's bytes.
        write_fixture(
            &ai.join("items/one.yaml"),
            sign(&format!("value: 1\nbundle: {name}\n")).as_bytes(),
        );
        write_fixture(
            &ai.join("node/commands/run.yaml"),
            sign("tokens: [run]\n").as_bytes(),
        );
        let other = SigningKey::from_bytes(&[77; 32]);
        write_fixture(
            &ai.join("items/other.yaml"),
            lillux::signature::sign_content("value: 2\n", &other, "#", None).as_bytes(),
        );
        bundle.canonicalize().unwrap()
    }

    /// Register `bundle` as `name` with a node-signed registration.
    fn register(root: &Path, node: &SigningKey, name: &str, bundle: &Path) {
        let body =
            serde_yaml::to_string(&serde_json::json!({ "kind": "node", "path": bundle })).unwrap();
        write_fixture(
            &root
                .join(".ryeos/node/bundles")
                .join(format!("{name}.yaml")),
            lillux::signature::sign_content(&body, node, "#", None).as_bytes(),
        );
    }

    /// The digests a held file is named by.
    fn digests_of(path: &Path) -> BTreeSet<String> {
        ryeos_engine::trust::held_content_digests(
            &std::fs::read_to_string(path).unwrap(),
            &ryeos_engine::contracts::SignatureEnvelope {
                prefix: "#".into(),
                suffix: None,
                after_shebang: false,
            },
        )
    }

    fn whole_digest(path: &Path) -> String {
        lillux::cas::sha256_hex(&std::fs::read(path).unwrap())
    }

    /// Pin `publisher` as an active publisher claiming `namespace`. Tests
    /// that pin several publishers give each its own segment, and a test that
    /// registers a bundle passes that bundle's first segment.
    fn pin_publisher_key(
        root: &Path,
        l: &StateLock,
        node: &SigningKey,
        publisher: &SigningKey,
        namespace: &str,
    ) {
        apply_change(
            root,
            l,
            &actor(node, "pin-publisher"),
            &Change::Pin {
                key: publisher.verifying_key(),
                label: "publisher".into(),
                role: SignerRole::Publisher,
                scope: SignerScope::publisher_default().with_publisher_claims(&[namespace], &[]),
            },
        )
        .unwrap();
    }

    fn holdings_of(root: &Path, fingerprint: &str) -> BTreeSet<String> {
        ryeos_engine::trust::load_retired_holdings(
            root,
            &load_node_verifying_key(root).unwrap(),
            fingerprint,
        )
        .unwrap()
        .digests
    }

    #[test]
    fn holdings_record_lists_every_item_the_retired_key_signed() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let publisher = SigningKey::from_bytes(&[31; 32]);
        let fp = ryeos_engine::trust::compute_fingerprint(&publisher.verifying_key());
        pin_publisher_key(root.path(), &l, &node, &publisher, "held");
        let bundle = bundle_tree(root.path(), "held", &publisher);
        register(root.path(), &node, "held", &bundle);

        apply_change(
            root.path(),
            &l,
            &actor(&node, "retire"),
            &Change::Retire {
                fingerprint: fp.clone(),
            },
        )
        .unwrap();

        let record = ryeos_engine::trust::holdings_dir(root.path()).join(format!("{fp}.yaml"));
        assert_eq!(
            lillux::permission_mode_for_test(&record).unwrap() & 0o777,
            0o600
        );
        let held = holdings_of(root.path(), &fp);
        let ai = bundle.join(ryeos_engine::AI_DIR);
        let mut expected = BTreeSet::new();
        for signed in [
            "manifest.yaml",
            "node/engine/kinds/held/held.kind-schema.yaml",
            "items/one.yaml",
            "node/commands/run.yaml",
        ] {
            let digests = digests_of(&ai.join(signed));
            assert!(digests.contains(&whole_digest(&ai.join(signed))));
            assert!(digests.is_subset(&held), "{signed} is not held");
            expected.extend(digests);
        }
        assert_eq!(held, expected, "exactly the key-signed files are held");
        let other = ai.join("items/other.yaml");
        assert!(digests_of(&other).is_disjoint(&held));

        let store = TrustStore::load_node_registry(root.path()).unwrap();
        assert!(store.is_retired(&fp));
        assert!(store.retired_holds(&fp, &whole_digest(&ai.join("items/one.yaml"))));
        assert!(!store.retired_holds(&fp, &whole_digest(&other)));
    }

    #[test]
    fn a_key_signed_file_outside_any_registered_bundle_is_not_in_holdings() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let publisher = SigningKey::from_bytes(&[32; 32]);
        let fp = ryeos_engine::trust::compute_fingerprint(&publisher.verifying_key());
        pin_publisher_key(root.path(), &l, &node, &publisher, "registered");
        let registered = bundle_tree(root.path(), "registered", &publisher);
        register(root.path(), &node, "registered", &registered);
        // A tree beside it with the same key's signatures, never registered,
        // and a key-signed file in the registered bundle's root outside `.ryeos`.
        let stray = bundle_tree(root.path(), "stray", &publisher);
        let loose = registered.join("loose.yaml");
        write_fixture(
            &loose,
            lillux::signature::sign_content("loose: true\n", &publisher, "#", None).as_bytes(),
        );

        apply_change(
            root.path(),
            &l,
            &actor(&node, "retire"),
            &Change::Retire {
                fingerprint: fp.clone(),
            },
        )
        .unwrap();

        let held = holdings_of(root.path(), &fp);
        assert!(digests_of(&registered.join(".ryeos/items/one.yaml")).is_subset(&held));
        for outside in [
            stray.join(".ryeos/manifest.yaml"),
            stray.join(".ryeos/items/one.yaml"),
            loose,
        ] {
            assert!(
                !held.contains(&whole_digest(&outside)),
                "{} is held",
                outside.display()
            );
        }
    }

    #[test]
    fn succession_that_retires_the_old_key_writes_its_holdings() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let old = SigningKey::from_bytes(&[33; 32]);
        let new = SigningKey::from_bytes(&[34; 32]);
        let old_fp = ryeos_engine::trust::compute_fingerprint(&old.verifying_key());
        pin_publisher_key(root.path(), &l, &node, &old, "held");
        let bundle = bundle_tree(root.path(), "held", &old);
        register(root.path(), &node, "held", &bundle);
        let statement =
            SuccessionStatement::new(&old_fp, &new.verifying_key(), "2026-12-01T00:00:00Z")
                .render_signed(&old)
                .unwrap();

        apply_change(
            root.path(),
            &l,
            &actor(&node, "succeed"),
            &Change::Succeed {
                old_fingerprint: old_fp.clone(),
                statement,
            },
        )
        .unwrap();

        let store = TrustStore::load_node_registry(root.path()).unwrap();
        assert!(store.is_retired(&old_fp));
        let item = bundle.join(".ryeos/items/one.yaml");
        assert!(digests_of(&item).is_subset(&holdings_of(root.path(), &old_fp)));
        assert!(store.retired_holds(&old_fp, &whole_digest(&item)));
        let new_fp = ryeos_engine::trust::compute_fingerprint(&new.verifying_key());
        assert!(
            !ryeos_engine::trust::holdings_dir(root.path())
                .join(format!("{new_fp}.yaml"))
                .exists(),
            "only the retired key gets a holdings record"
        );
    }

    fn event_files(root: &Path) -> usize {
        std::fs::read_dir(events_dir(root)).map_or(0, |entries| entries.count())
    }

    fn signed_succession(old: &SigningKey, new: &SigningKey) -> String {
        let old_fp = ryeos_engine::trust::compute_fingerprint(&old.verifying_key());
        SuccessionStatement::new(&old_fp, &new.verifying_key(), "2026-12-01T00:00:00Z")
            .render_signed(old)
            .unwrap()
    }

    fn succeed(old: &SigningKey, statement: String) -> Change {
        Change::Succeed {
            old_fingerprint: ryeos_engine::trust::compute_fingerprint(&old.verifying_key()),
            statement,
        }
    }

    /// Assert `change` is refused with `code` and wrote no event and no record.
    fn assert_refused_writing_nothing(
        root: &Path,
        l: &StateLock,
        node: &SigningKey,
        change: &Change,
        code: &str,
    ) {
        let events = event_files(root);
        let digest = current_digest(root).unwrap();
        let error = apply_change(root, l, &actor(node, "refused"), change).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains(code), "expected {code}, got {text}");
        assert_eq!(event_files(root), events, "a refusal writes no event");
        assert_eq!(
            current_digest(root).unwrap(),
            digest,
            "a refusal writes no record"
        );
    }

    #[test]
    fn a_second_succession_of_the_same_old_key_is_refused() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let a = SigningKey::from_bytes(&[41; 32]);
        let b = SigningKey::from_bytes(&[42; 32]);
        let c = SigningKey::from_bytes(&[43; 32]);
        pin_publisher_key(root.path(), &l, &node, &a, "a-ns");
        // Both statements are signed while A is still active.
        let to_b = signed_succession(&a, &b);
        let to_c = signed_succession(&a, &c);
        apply_change(root.path(), &l, &actor(&node, "a-to-b"), &succeed(&a, to_b)).unwrap();

        let c_fp = ryeos_engine::trust::compute_fingerprint(&c.verifying_key());
        assert_refused_writing_nothing(
            root.path(),
            &l,
            &node,
            &succeed(&a, to_c),
            "trust_succession_old_key_not_active",
        );
        assert!(
            TrustStore::load_node_registry(root.path())
                .unwrap()
                .signer(&c_fp)
                .is_none()
        );
    }

    #[test]
    fn rerunning_the_same_succession_converges_and_writes_nothing() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let a = SigningKey::from_bytes(&[56; 32]);
        let b = SigningKey::from_bytes(&[57; 32]);
        pin_publisher_key(root.path(), &l, &node, &a, "a-ns");
        let statement = signed_succession(&a, &b);
        let first = apply_change(
            root.path(),
            &l,
            &actor(&node, "a-to-b"),
            &succeed(&a, statement.clone()),
        )
        .unwrap();
        assert_eq!(first.events_written, 2);
        let events = event_files(root.path());
        let digest = current_digest(root.path()).unwrap();

        let again = apply_change(
            root.path(),
            &l,
            &actor(&node, "a-to-b-again"),
            &succeed(&a, statement),
        )
        .unwrap();
        assert_eq!(again.events_written, 0);
        assert_eq!(event_files(root.path()), events);
        assert_eq!(current_digest(root.path()).unwrap(), digest);
    }

    #[test]
    fn a_replacement_already_retired_is_refused_writing_nothing() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let a = SigningKey::from_bytes(&[58; 32]);
        let b = SigningKey::from_bytes(&[59; 32]);
        pin_publisher_key(root.path(), &l, &node, &a, "a-ns");
        pin_publisher_key(root.path(), &l, &node, &b, "b-ns");
        apply_change(
            root.path(),
            &l,
            &actor(&node, "retire-b"),
            &Change::Retire {
                fingerprint: ryeos_engine::trust::compute_fingerprint(&b.verifying_key()),
            },
        )
        .unwrap();
        assert_refused_writing_nothing(
            root.path(),
            &l,
            &node,
            &succeed(&a, signed_succession(&a, &b)),
            "trust_succession_replacement_not_new",
        );
    }

    #[test]
    fn a_retired_old_key_is_not_succeeded() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let a = SigningKey::from_bytes(&[44; 32]);
        let b = SigningKey::from_bytes(&[45; 32]);
        pin_publisher_key(root.path(), &l, &node, &a, "a-ns");
        let statement = signed_succession(&a, &b);
        apply_change(
            root.path(),
            &l,
            &actor(&node, "retire"),
            &Change::Retire {
                fingerprint: ryeos_engine::trust::compute_fingerprint(&a.verifying_key()),
            },
        )
        .unwrap();
        let error = apply_change(
            root.path(),
            &l,
            &actor(&node, "succeed"),
            &succeed(&a, statement),
        )
        .unwrap_err();
        let refusal = error.downcast_ref::<TrustChangeError>().unwrap();
        assert_eq!(refusal.code(), "trust_succession_old_key_not_active");
    }

    #[test]
    fn succession_carries_the_old_records_role_scope_and_label() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let a = SigningKey::from_bytes(&[46; 32]);
        let b = SigningKey::from_bytes(&[47; 32]);
        let scope = SignerScope {
            spaces: vec![ryeos_engine::trust::SignerSpace::Bundle],
            kinds: vec!["tool".into(), "knowledge".into()],
            projects: Vec::new(),
            namespaces: vec!["acme".into()],
            runtime_authority: std::collections::BTreeMap::new(),
        };
        apply_change(
            root.path(),
            &l,
            &actor(&node, "pin"),
            &Change::Pin {
                key: a.verifying_key(),
                label: "acme".into(),
                role: SignerRole::Publisher,
                scope: scope.clone(),
            },
        )
        .unwrap();
        apply_change(
            root.path(),
            &l,
            &actor(&node, "succeed"),
            &succeed(&a, signed_succession(&a, &b)),
        )
        .unwrap();
        let store = TrustStore::load_node_registry(root.path()).unwrap();
        let b_fp = ryeos_engine::trust::compute_fingerprint(&b.verifying_key());
        let a_fp = ryeos_engine::trust::compute_fingerprint(&a.verifying_key());
        let new = store.signer(&b_fp).unwrap();
        assert_eq!(new.role, SignerRole::Publisher);
        assert_eq!(new.scope, scope);
        assert_eq!(new.label, "acme");
        assert_eq!(new.status, SignerStatus::Active);
        assert_eq!(store.signer(&a_fp).unwrap().status, SignerStatus::Retired);
    }

    #[test]
    fn an_unsigned_forged_or_edited_statement_is_refused_writing_nothing() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let a = SigningKey::from_bytes(&[48; 32]);
        let b = SigningKey::from_bytes(&[49; 32]);
        let forger = SigningKey::from_bytes(&[50; 32]);
        pin_publisher_key(root.path(), &l, &node, &a, "a-ns");
        let a_fp = ryeos_engine::trust::compute_fingerprint(&a.verifying_key());
        let statement = SuccessionStatement::new(&a_fp, &b.verifying_key(), "2026-12-01T00:00:00Z");

        let unsigned = serde_yaml::to_string(&statement).unwrap();
        let forged = statement.render_signed(&forger).unwrap();
        let signed = statement.render_signed(&a).unwrap();
        let edited = signed.replacen("issued_at: ", "issued_at: 9", 1);
        assert_ne!(edited, signed);
        for (what, text) in [
            ("unsigned", unsigned),
            ("forged", forged),
            ("edited", edited),
        ] {
            let events = event_files(root.path());
            let error =
                apply_change(root.path(), &l, &actor(&node, what), &succeed(&a, text)).unwrap_err();
            let refusal = error
                .downcast_ref::<TrustChangeError>()
                .unwrap_or_else(|| panic!("{what}: {error:#}"));
            assert_eq!(refusal.code(), "trust_succession_invalid", "{what}");
            assert_eq!(event_files(root.path()), events, "{what} wrote an event");
        }
        let store = TrustStore::load_node_registry(root.path()).unwrap();
        assert!(
            store
                .signer(&ryeos_engine::trust::compute_fingerprint(
                    &b.verifying_key()
                ))
                .is_none()
        );
        assert_eq!(store.signer(&a_fp).unwrap().status, SignerStatus::Active);
    }

    #[test]
    fn a_statement_from_a_revoked_key_is_refused_writing_nothing() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let a = SigningKey::from_bytes(&[51; 32]);
        let b = SigningKey::from_bytes(&[52; 32]);
        pin_publisher_key(root.path(), &l, &node, &a, "a-ns");
        let statement = signed_succession(&a, &b);
        apply_change(
            root.path(),
            &l,
            &actor(&node, "revoke"),
            &Change::Revoke {
                fingerprint: ryeos_engine::trust::compute_fingerprint(&a.verifying_key()),
            },
        )
        .unwrap();
        assert_refused_writing_nothing(
            root.path(),
            &l,
            &node,
            &succeed(&a, statement),
            "trust_signer_revoked",
        );
    }

    #[test]
    fn a_replacement_already_pinned_as_revoked_is_refused_writing_nothing() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let a = SigningKey::from_bytes(&[53; 32]);
        let b = SigningKey::from_bytes(&[54; 32]);
        pin_publisher_key(root.path(), &l, &node, &a, "a-ns");
        pin_publisher_key(root.path(), &l, &node, &b, "b-ns");
        apply_change(
            root.path(),
            &l,
            &actor(&node, "revoke-b"),
            &Change::Revoke {
                fingerprint: ryeos_engine::trust::compute_fingerprint(&b.verifying_key()),
            },
        )
        .unwrap();
        assert_refused_writing_nothing(
            root.path(),
            &l,
            &node,
            &succeed(&a, signed_succession(&a, &b)),
            "trust_signer_revoked",
        );
        let store = TrustStore::load_node_registry(root.path()).unwrap();
        assert_eq!(
            store
                .signer(&ryeos_engine::trust::compute_fingerprint(
                    &a.verifying_key()
                ))
                .unwrap()
                .status,
            SignerStatus::Active
        );
    }

    #[test]
    fn a_succession_from_a_known_public_key_writes_nothing() {
        let (root, node) = node_setup();
        std::fs::create_dir_all(root.path().join(".ryeos/node/bundles")).unwrap();
        let l = lock(root.path());
        let public = ryeos_engine::test_support::dev_publisher_verifying_key();
        let public_fp = ryeos_engine::trust::compute_fingerprint(&public);
        apply_change(
            root.path(),
            &l,
            &actor(&node, "pin"),
            &Change::Pin {
                key: public,
                label: "dev-publisher".into(),
                role: SignerRole::Publisher,
                scope: SignerScope::publisher_default().with_publisher_claims(&["dev"], &[]),
            },
        )
        .unwrap();
        assert_refused_writing_nothing(
            root.path(),
            &l,
            &node,
            &Change::Succeed {
                old_fingerprint: public_fp,
                statement: String::new(),
            },
            "trust_succession_from_public_key",
        );
    }

    #[test]
    fn missing_holdings_record_holds_nothing() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let publisher = SigningKey::from_bytes(&[35; 32]);
        let fp = ryeos_engine::trust::compute_fingerprint(&publisher.verifying_key());
        pin_publisher_key(root.path(), &l, &node, &publisher, "held");
        let bundle = bundle_tree(root.path(), "held", &publisher);
        register(root.path(), &node, "held", &bundle);
        apply_change(
            root.path(),
            &l,
            &actor(&node, "retire"),
            &Change::Retire {
                fingerprint: fp.clone(),
            },
        )
        .unwrap();
        let item = whole_digest(&bundle.join(".ryeos/items/one.yaml"));
        let record = ryeos_engine::trust::holdings_dir(root.path()).join(format!("{fp}.yaml"));
        assert!(
            TrustStore::load_node_registry(root.path())
                .unwrap()
                .retired_holds(&fp, &item)
        );

        // Edited after signing: refused, so the signer holds nothing.
        let signed = std::fs::read_to_string(&record).unwrap();
        std::fs::remove_file(&record).unwrap();
        write_fixture_mode(&record, format!("{signed}# edited\n").as_bytes(), 0o600);
        let store = TrustStore::load_node_registry(root.path()).unwrap();
        assert!(store.is_retired(&fp));
        assert!(!store.retired_holds(&fp, &item));

        // Missing: the signer stays retired and holds nothing.
        std::fs::remove_file(&record).unwrap();
        let store = TrustStore::load_node_registry(root.path()).unwrap();
        assert!(store.is_retired(&fp));
        assert!(!store.retired_holds(&fp, &item));
        assert_eq!(
            store
                .refuse_retired_unheld(&fp, &item, "items/one.yaml")
                .unwrap_err()
                .code(),
            "trust_signer_retired_unheld"
        );
    }

    #[test]
    fn event_chain_survives_many_changes() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        for i in 0..3u8 {
            let vk = SigningKey::from_bytes(&[20 + i; 32]).verifying_key();
            apply_change(
                root.path(),
                &l,
                &actor(&node, &format!("r{i}")),
                &pin(vk, project_scope("own:p")),
            )
            .unwrap();
        }
        let view = load_view(root.path()).unwrap();
        assert_eq!(view.chain.len(), 3);
        assert_eq!(view.signed_at.len(), 3);
        assert!(view.signed_at.iter().all(|at| !at.is_empty()));
        let first = ryeos_engine::trust::compute_fingerprint(
            &SigningKey::from_bytes(&[20u8; 32]).verifying_key(),
        );
        assert_eq!(view.pinned_at(&first), Some(view.signed_at[0].clone()));
    }

    fn publisher_change(
        seed: u8,
        namespaces: &[&str],
        grants: &[(&str, &[RuntimeAuthorityKind])],
    ) -> Change {
        Change::Pin {
            key: SigningKey::from_bytes(&[seed; 32]).verifying_key(),
            label: "publisher".into(),
            role: SignerRole::Publisher,
            scope: SignerScope::publisher_default().with_publisher_claims(namespaces, grants),
        }
    }

    fn fingerprint_of(seed: u8) -> String {
        ryeos_engine::trust::compute_fingerprint(
            &SigningKey::from_bytes(&[seed; 32]).verifying_key(),
        )
    }

    #[test]
    fn a_publisher_pin_without_a_namespace_is_refused() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let error = apply_change(
            root.path(),
            &l,
            &actor(&node, "r1"),
            &publisher_change(21, &[], &[]),
        )
        .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<TrustChangeError>()
                .map(TrustChangeError::code),
            Some("trust_scope_invalid"),
            "{error:#}"
        );
    }

    #[test]
    fn a_namespace_another_publisher_holds_is_refused_at_pin() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        apply_change(
            root.path(),
            &l,
            &actor(&node, "r1"),
            &publisher_change(21, &["alpha", "beta"], &[]),
        )
        .unwrap();
        let error = apply_change(
            root.path(),
            &l,
            &actor(&node, "r2"),
            &publisher_change(22, &["gamma", "beta"], &[]),
        )
        .unwrap_err();
        let refusal = error.downcast_ref::<TrustChangeError>().expect("typed");
        assert_eq!(refusal.code(), "bundle_namespace_claimed_by_other");
        assert!(error.to_string().contains("`beta`"), "{error}");
        assert!(error.to_string().contains(&fingerprint_of(21)), "{error}");
        // A segment nobody holds pins fine.
        apply_change(
            root.path(),
            &l,
            &actor(&node, "r3"),
            &publisher_change(22, &["gamma"], &[]),
        )
        .unwrap();
    }

    /// Every file under the registry's records and events, by name and bytes,
    /// plus the registry digest: what a refused change must leave untouched.
    fn registry_snapshot(root: &Path) -> (String, Vec<(String, Vec<u8>)>) {
        let mut files = Vec::new();
        for dir in [signers_dir(root), events_dir(root)] {
            let mut names: Vec<_> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            names.sort();
            for path in names {
                files.push((path.display().to_string(), std::fs::read(&path).unwrap()));
            }
        }
        (current_digest(root).unwrap(), files)
    }

    /// Pin publisher 21 on `alpha` and bring it to `state`.
    fn holder_in_state(
        root: &Path,
        node: &SigningKey,
        l: &StateLock,
        state: SignerStatus,
    ) -> String {
        apply_change(
            root,
            l,
            &actor(node, "h1"),
            &publisher_change(21, &["alpha"], &[]),
        )
        .unwrap();
        let fingerprint = fingerprint_of(21);
        match state {
            SignerStatus::Active => {}
            SignerStatus::Retired => {
                apply_change(
                    root,
                    l,
                    &actor(node, "h2"),
                    &Change::Retire {
                        fingerprint: fingerprint.clone(),
                    },
                )
                .unwrap();
            }
            SignerStatus::Revoked => {
                apply_change(
                    root,
                    l,
                    &actor(node, "h2"),
                    &Change::Revoke {
                        fingerprint: fingerprint.clone(),
                    },
                )
                .unwrap();
            }
        }
        fingerprint
    }

    #[test]
    fn a_fresh_pin_of_another_key_is_refused_a_segment_held_in_any_state() {
        for state in [
            SignerStatus::Active,
            SignerStatus::Retired,
            SignerStatus::Revoked,
        ] {
            let (root, node) = node_setup();
            let l = lock(root.path());
            let holder = holder_in_state(root.path(), &node, &l, state);
            let before = registry_snapshot(root.path());
            let error = apply_change(
                root.path(),
                &l,
                &actor(&node, "c1"),
                &publisher_change(22, &["alpha"], &[]),
            )
            .unwrap_err();
            let refusal = error.downcast_ref::<TrustChangeError>().expect("typed");
            assert_eq!(
                refusal.code(),
                "bundle_namespace_claimed_by_other",
                "{state:?}"
            );
            assert!(error.to_string().contains(&holder), "{state:?}: {error}");
            assert_eq!(
                registry_snapshot(root.path()),
                before,
                "a refused pin wrote nothing ({state:?})"
            );
        }
    }

    #[test]
    fn revocation_alone_does_not_release_a_claim() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let holder = holder_in_state(root.path(), &node, &l, SignerStatus::Revoked);
        let view = load_view(root.path()).unwrap();
        let record = find(&view.records, &holder).unwrap();
        assert_eq!(record.status, SignerStatus::Revoked);
        assert_eq!(record.scope.namespaces, vec!["alpha".to_owned()]);
    }

    #[test]
    fn a_claim_is_released_only_by_an_explicit_recorded_act_naming_the_segment() {
        for state in [
            SignerStatus::Active,
            SignerStatus::Retired,
            SignerStatus::Revoked,
        ] {
            let (root, node) = node_setup();
            let l = lock(root.path());
            let holder = holder_in_state(root.path(), &node, &l, state);

            // A segment the record does not hold cannot be released, and the
            // refusal writes nothing.
            let before = registry_snapshot(root.path());
            let error = apply_change(
                root.path(),
                &l,
                &actor(&node, "r0"),
                &Change::ReleaseNamespace {
                    fingerprint: holder.clone(),
                    segment: "beta".into(),
                },
            )
            .unwrap_err();
            assert_eq!(
                error
                    .downcast_ref::<TrustChangeError>()
                    .map(TrustChangeError::code),
                Some("trust_namespace_not_held"),
                "{state:?}: {error:#}"
            );
            assert_eq!(registry_snapshot(root.path()), before, "{state:?}");

            // The release names the segment and is recorded as one event.
            let events_before = load_view(root.path()).unwrap().chain.len();
            let outcome = apply_change(
                root.path(),
                &l,
                &actor(&node, "r1"),
                &Change::ReleaseNamespace {
                    fingerprint: holder.clone(),
                    segment: "alpha".into(),
                },
            )
            .unwrap();
            assert_eq!(outcome.events_written, 1, "{state:?}");
            let view = load_view(root.path()).unwrap();
            assert_eq!(view.chain.len(), events_before + 1);
            let event = view.chain.last().unwrap();
            assert_eq!(event.kind, TrustEventKind::ScopeChanged);
            assert_eq!(event.signer, holder);
            assert_eq!(event.request_digest, "r1");
            let record = find(&view.records, &holder).unwrap();
            assert_eq!(
                record.status, state,
                "the release does not change the state"
            );
            assert!(record.scope.namespaces.is_empty());

            // Only now may another key claim the segment.
            apply_change(
                root.path(),
                &l,
                &actor(&node, "r2"),
                &publisher_change(22, &["alpha"], &[]),
            )
            .unwrap();
        }
    }

    /// Pin publisher 21 on `alpha` and `beta`, then succeed it by key 23.
    /// Returns the predecessor's and the successor's fingerprints.
    fn succeeded_holder(root: &Path, node: &SigningKey, l: &StateLock) -> (String, String) {
        apply_change(
            root,
            l,
            &actor(node, "h1"),
            &publisher_change(21, &["alpha", "beta"], &[]),
        )
        .unwrap();
        let old = SigningKey::from_bytes(&[21; 32]);
        let new = SigningKey::from_bytes(&[23; 32]);
        apply_change(
            root,
            l,
            &actor(node, "h2"),
            &succeed(&old, signed_succession(&old, &new)),
        )
        .unwrap();
        (fingerprint_of(21), fingerprint_of(23))
    }

    /// Assert `error` is the typed claimed-by-other refusal naming `holder`.
    fn assert_claimed_by(error: &anyhow::Error, holder: &str) {
        match error.downcast_ref::<TrustChangeError>() {
            Some(TrustChangeError::NamespaceClaimedByOther { holder: named, .. }) => {
                assert_eq!(named, holder, "{error:#}")
            }
            _ => panic!("expected bundle_namespace_claimed_by_other, got {error:#}"),
        }
    }

    #[test]
    fn a_succession_moves_the_claim_to_the_successor() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let (old_fp, new_fp) = succeeded_holder(root.path(), &node, &l);
        let view = load_view(root.path()).unwrap();
        let successor = find(&view.records, &new_fp).unwrap();
        assert_eq!(successor.status, SignerStatus::Active);
        assert_eq!(successor.scope.namespaces, vec!["alpha", "beta"]);
        assert_eq!(
            find(&view.records, &old_fp).unwrap().status,
            SignerStatus::Retired
        );
        assert_eq!(
            superseded_records(&view.records, &view.chain).get(&old_fp),
            Some(&new_fp)
        );

        // A third key is refused the segment, naming the successor as the
        // one holder, and the refusal writes nothing.
        let before = registry_snapshot(root.path());
        let error = apply_change(
            root.path(),
            &l,
            &actor(&node, "c1"),
            &publisher_change(22, &["beta"], &[]),
        )
        .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<TrustChangeError>()
                .map(TrustChangeError::code),
            Some("bundle_namespace_claimed_by_other")
        );
        assert_claimed_by(&error, &new_fp);
        assert_eq!(registry_snapshot(root.path()), before);
    }

    #[test]
    fn a_successor_narrowing_frees_the_dropped_segment() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let (_, new_fp) = succeeded_holder(root.path(), &node, &l);
        apply_change(
            root.path(),
            &l,
            &actor(&node, "n1"),
            &Change::Scope {
                fingerprint: new_fp.clone(),
                scope: SignerScope::publisher_default().with_publisher_claims(&["alpha"], &[]),
            },
        )
        .unwrap();
        // The retired predecessor still lists `beta` as history, yet the
        // segment is free once the successor drops it.
        apply_change(
            root.path(),
            &l,
            &actor(&node, "n2"),
            &publisher_change(22, &["beta"], &[]),
        )
        .unwrap();
        // The segment the successor kept stays its own.
        let error = apply_change(
            root.path(),
            &l,
            &actor(&node, "n3"),
            &publisher_change(24, &["alpha"], &[]),
        )
        .unwrap_err();
        assert_claimed_by(&error, &new_fp);
    }

    #[test]
    fn a_superseded_record_cannot_be_used_to_claim() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let (old_fp, new_fp) = succeeded_holder(root.path(), &node, &l);
        let before = registry_snapshot(root.path());
        for (what, change) in [
            (
                "widen",
                Change::Scope {
                    fingerprint: old_fp.clone(),
                    scope: SignerScope::publisher_default()
                        .with_publisher_claims(&["alpha", "beta", "gamma"], &[]),
                },
            ),
            (
                "release",
                Change::ReleaseNamespace {
                    fingerprint: old_fp.clone(),
                    segment: "beta".into(),
                },
            ),
        ] {
            let error = apply_change(root.path(), &l, &actor(&node, what), &change).unwrap_err();
            let refusal = error
                .downcast_ref::<TrustChangeError>()
                .unwrap_or_else(|| panic!("{what}: {error:#}"));
            assert_eq!(refusal.code(), "trust_signer_superseded", "{what}");
            let TrustChangeError::Superseded { successor, .. } = refusal else {
                unreachable!()
            };
            assert_eq!(successor, &new_fp, "{what}");
        }
        // Pinning the predecessor's key anew is refused as retired.
        let error = apply_change(
            root.path(),
            &l,
            &actor(&node, "re-pin"),
            &publisher_change(21, &["gamma"], &[]),
        )
        .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<TrustChangeError>()
                .map(TrustChangeError::code),
            Some("trust_signer_retired")
        );
        assert_eq!(registry_snapshot(root.path()), before);
    }

    #[test]
    fn a_narrowing_scope_change_is_refused_and_lists_the_installed_bundles() {
        let wide = publisher_change(
            21,
            &["alpha", "beta"],
            &[("alpha", &[RuntimeAuthorityKind::StateHome])],
        );
        let Change::Pin {
            key,
            label,
            role,
            scope,
        } = wide
        else {
            unreachable!()
        };
        let fingerprint = ryeos_engine::trust::compute_fingerprint(&key);
        let record = SignerRecord::new(&key, &label, role, scope, SignerStatus::Active);
        let installed = vec![
            InstalledBundleClaim {
                bundle_id: "beta".into(),
                signer: fingerprint.clone(),
                runtime_authority: Vec::new(),
            },
            InstalledBundleClaim {
                bundle_id: "alpha".into(),
                signer: fingerprint.clone(),
                runtime_authority: vec![RuntimeAuthorityKind::StateHome],
            },
            InstalledBundleClaim {
                bundle_id: "other".into(),
                signer: "someone-else".into(),
                runtime_authority: Vec::new(),
            },
        ];
        let narrow =
            |namespaces: &[&str], grants: &[(&str, &[RuntimeAuthorityKind])]| Change::Scope {
                fingerprint: fingerprint.clone(),
                scope: SignerScope::publisher_default().with_publisher_claims(namespaces, grants),
            };
        let run = |change: &Change| {
            plan(
                change,
                std::slice::from_ref(&record),
                &BTreeMap::new(),
                "x",
                &[],
                &|| Ok(installed.clone()),
            )
        };

        // Dropping `beta` and the state-home kind removes both bundles' cover.
        let error = run(&narrow(&["alpha"], &[])).unwrap_err();
        let refusal = error.downcast_ref::<TrustChangeError>().expect("typed");
        assert_eq!(refusal.code(), "trust_pin_narrows_installed");
        let TrustChangeError::PinNarrowsInstalled { bundles, .. } = refusal else {
            unreachable!()
        };
        assert_eq!(bundles, &["alpha".to_owned(), "beta".to_owned()]);

        // Keeping everything installed bundles use is not a narrowing.
        run(&narrow(
            &["alpha", "beta"],
            &[("alpha", &[RuntimeAuthorityKind::StateHome])],
        ))
        .unwrap();
        // Widening is not either.
        run(&narrow(
            &["alpha", "beta", "gamma"],
            &[
                (
                    "alpha",
                    &[
                        RuntimeAuthorityKind::StateHome,
                        RuntimeAuthorityKind::BundleEvents,
                    ],
                ),
                ("beta", &[RuntimeAuthorityKind::OperatorVault]),
            ],
        ))
        .unwrap();
    }

    #[test]
    fn a_narrowing_re_pin_is_refused_before_the_different_scope_refusal() {
        let wide = publisher_change(21, &["alpha", "beta"], &[]);
        let Change::Pin {
            key,
            label,
            role,
            scope,
        } = wide
        else {
            unreachable!()
        };
        let fingerprint = ryeos_engine::trust::compute_fingerprint(&key);
        let record = SignerRecord::new(&key, &label, role, scope, SignerStatus::Active);
        let installed = vec![InstalledBundleClaim {
            bundle_id: "beta".into(),
            signer: fingerprint,
            runtime_authority: Vec::new(),
        }];
        let error = plan(
            &publisher_change(21, &["alpha"], &[]),
            std::slice::from_ref(&record),
            &BTreeMap::new(),
            "x",
            &[],
            &|| Ok(installed.clone()),
        )
        .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<TrustChangeError>()
                .map(TrustChangeError::code),
            Some("trust_pin_narrows_installed")
        );
    }

    #[test]
    fn a_re_run_init_widens_a_publisher_to_the_claims_it_installs_and_never_narrows() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let key = SigningKey::from_bytes(&[33; 32]).verifying_key();
        let fingerprint = ryeos_engine::trust::compute_fingerprint(&key);
        let init = |namespaces: &[&str]| {
            record_init_signers(
                root.path(),
                &l,
                &actor(&node, "init"),
                &[(
                    key,
                    "publisher".into(),
                    SignerRole::Publisher,
                    SignerScope::publisher_default().with_publisher_claims(
                        namespaces,
                        &[("alpha", &[RuntimeAuthorityKind::StateHome])],
                    ),
                )],
            )
            .unwrap()
        };
        let namespaces_now = || {
            find(&load_view(root.path()).unwrap().records, &fingerprint)
                .unwrap()
                .scope
                .namespaces
                .clone()
        };
        let first = init(&["alpha"]);
        assert_eq!(first.events_written, 1);
        assert!(first.widened.is_empty(), "a first pin widens nothing");
        assert_eq!(namespaces_now(), vec!["alpha"]);

        // The installed documents now claim `beta` too, with a runtime
        // authority kind for it: the record gains exactly those in one scope
        // change, and the widening names only what was added.
        let widened = record_init_signers(
            root.path(),
            &l,
            &actor(&node, "init"),
            &[(
                key,
                "publisher".into(),
                SignerRole::Publisher,
                SignerScope::publisher_default().with_publisher_claims(
                    &["alpha", "beta"],
                    &[
                        ("alpha", &[RuntimeAuthorityKind::StateHome]),
                        ("beta", &[RuntimeAuthorityKind::BundleEvents]),
                    ],
                ),
            )],
        )
        .unwrap();
        assert_eq!(widened.events_written, 1);
        assert_eq!(
            widened.widened,
            vec![PublisherWidening {
                fingerprint: fingerprint.clone(),
                owner: "publisher".to_owned(),
                added_namespaces: vec!["beta".to_owned()],
                added_runtime_authority: BTreeMap::from([(
                    "beta".to_owned(),
                    vec![RuntimeAuthorityKind::BundleEvents],
                )]),
            }]
        );
        assert_eq!(
            widened.widened[0].summary(),
            format!(
                "publisher publisher (fp:{fingerprint}) now also claims: beta; runtime \
                 authority: beta=bundle_events"
            )
        );
        assert_eq!(namespaces_now(), vec!["alpha", "beta"]);
        let event = load_view(root.path())
            .unwrap()
            .chain
            .last()
            .unwrap()
            .clone();
        assert_eq!(event.kind, TrustEventKind::ScopeChanged);
        assert_eq!(event.signer, fingerprint);

        // A rerun asking for what the record holds converges: nothing is
        // written and nothing is reported as widened.
        let converged = record_init_signers(
            root.path(),
            &l,
            &actor(&node, "init"),
            &[(
                key,
                "publisher".into(),
                SignerRole::Publisher,
                SignerScope::publisher_default().with_publisher_claims(
                    &["alpha", "beta"],
                    &[
                        ("alpha", &[RuntimeAuthorityKind::StateHome]),
                        ("beta", &[RuntimeAuthorityKind::BundleEvents]),
                    ],
                ),
            )],
        )
        .unwrap();
        assert_eq!(converged.events_written, 0);
        assert!(converged.widened.is_empty());

        // Documents that claim less never narrow the record.
        let narrower = init(&["alpha"]);
        assert_eq!(narrower.events_written, 0);
        assert!(narrower.widened.is_empty());
        assert_eq!(namespaces_now(), vec!["alpha", "beta"]);
    }

    #[test]
    fn a_re_run_init_does_not_widen_a_publisher_into_a_segment_another_holds() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        apply_change(
            root.path(),
            &l,
            &actor(&node, "other"),
            &publisher_change(22, &["beta"], &[]),
        )
        .unwrap();
        let key = SigningKey::from_bytes(&[21; 32]).verifying_key();
        let init = |namespaces: &[&str]| {
            record_init_signers(
                root.path(),
                &l,
                &actor(&node, "init"),
                &[(
                    key,
                    "publisher".into(),
                    SignerRole::Publisher,
                    SignerScope::publisher_default().with_publisher_claims(namespaces, &[]),
                )],
            )
        };
        init(&["alpha"]).unwrap();
        let error = init(&["alpha", "beta"]).unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<TrustChangeError>()
                .map(TrustChangeError::code),
            Some("bundle_namespace_claimed_by_other"),
            "{error:#}"
        );
    }

    #[test]
    fn init_pins_a_publisher_with_no_namespace_and_an_operator_pin_may_not() {
        let (root, node) = node_setup();
        let l = lock(root.path());
        let key = SigningKey::from_bytes(&[31; 32]).verifying_key();
        let outcome = record_init_signers(
            root.path(),
            &l,
            &actor(&node, "r1"),
            &[(
                key,
                "official".into(),
                SignerRole::Publisher,
                SignerScope::publisher_default(),
            )],
        )
        .unwrap();
        let record = &outcome.records[0];
        assert!(record.scope.namespaces.is_empty());
        assert!(record.scope.runtime_authority.is_empty());
        // The same empty claim through an operator-made change is refused.
        let error = apply_change(
            root.path(),
            &l,
            &actor(&node, "r2"),
            &publisher_change(32, &[], &[]),
        )
        .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<TrustChangeError>()
                .map(TrustChangeError::code),
            Some("trust_scope_invalid")
        );
    }

    #[test]
    fn a_kind_removed_from_one_namespace_narrows_even_when_another_keeps_it() {
        let wide = publisher_change(
            21,
            &["alpha", "beta"],
            &[
                ("alpha", &[RuntimeAuthorityKind::OperatorVault]),
                ("beta", &[RuntimeAuthorityKind::OperatorVault]),
            ],
        );
        let Change::Pin {
            key,
            label,
            role,
            scope,
        } = wide
        else {
            unreachable!()
        };
        let fingerprint = ryeos_engine::trust::compute_fingerprint(&key);
        let record = SignerRecord::new(&key, &label, role, scope, SignerStatus::Active);
        let installed = vec![InstalledBundleClaim {
            bundle_id: "alpha".into(),
            signer: fingerprint.clone(),
            runtime_authority: vec![RuntimeAuthorityKind::OperatorVault],
        }];
        let change = Change::Scope {
            fingerprint,
            scope: SignerScope::publisher_default().with_publisher_claims(
                &["alpha", "beta"],
                &[("beta", &[RuntimeAuthorityKind::OperatorVault])],
            ),
        };
        let error = plan(
            &change,
            std::slice::from_ref(&record),
            &BTreeMap::new(),
            "x",
            &[],
            &|| Ok(installed.clone()),
        )
        .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<TrustChangeError>()
                .map(TrustChangeError::code),
            Some("trust_pin_narrows_installed")
        );
    }
}
