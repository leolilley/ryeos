//! Node-owned signer registry: record format, key events, typed refusals.
//!
//! The registry lives under `<app_root>/.ryeos/node/trust/`:
//!
//! ```text
//! signers/<fingerprint>.yaml       one node-signed record per signer
//! events/<seq>-<digest>.yaml       node-signed, hash-chained key events
//! ```
//!
//! The node key is the root of trust. It has no record: the loader takes it
//! from the node's public identity document and every record and event must
//! verify under it. A record that is unsigned, signed by any other key
//! (including its own), edited after signing, misnamed, or of an unknown
//! schema is refused with a typed [`TrustError`] that names the file and the
//! cure. Nothing else in the process may add a signer to a [`TrustStore`].
//!
//! [`TrustStore`]: super::TrustStore

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use lillux::crypto::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::contracts::ItemSpace;

/// Schema identifier of one signer record.
///
/// v3 adds the publisher bundle-space claims `scope.namespaces` and
/// `scope.runtime_authority`. A record of any earlier schema is refused by
/// name; there is no reader for it, and its signer is re-pinned.
pub const SIGNER_RECORD_SCHEMA: &str = "ryeos/trust-signer/v3";
/// Schema identifier of one key event.
pub const TRUST_EVENT_SCHEMA: &str = "ryeos/trust-event/v1";
/// Schema identifier of a succession statement.
pub const SUCCESSION_SCHEMA: &str = "ryeos/trust-succession/v1";
/// Kind wildcard: the signer may sign items of every kind.
pub const ALL_KINDS: &str = "*";

/// Path of the registry below `<app_root>/.ryeos`.
pub const NODE_TRUST_DIR: &str = "node/trust";
/// Records directory below [`NODE_TRUST_DIR`].
pub const SIGNERS_DIR: &str = "signers";
/// Events directory below [`NODE_TRUST_DIR`].
pub const EVENTS_DIR: &str = "events";

/// Hard bounds shared by every reader of the registry.
pub const MAX_TRUST_DOCUMENTS: usize = 1024;
pub const MAX_TRUST_DOCUMENT_BYTES: u64 = 1024 * 1024;
pub const MAX_TRUST_DIRECTORY_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_TRUST_TRAVERSAL_ENTRIES: usize = MAX_TRUST_DOCUMENTS * 2;
pub const MAX_TRUST_TRAVERSAL_DEPTH: usize = 2;
pub const MAX_TRUST_EVENTS: usize = 65_536;

/// `<app_root>/.ryeos/node/trust/signers`.
pub fn signers_dir(app_root: &Path) -> PathBuf {
    app_root
        .join(crate::AI_DIR)
        .join(NODE_TRUST_DIR)
        .join(SIGNERS_DIR)
}

/// `<app_root>/.ryeos/node/trust/events`.
pub fn events_dir(app_root: &Path) -> PathBuf {
    app_root
        .join(crate::AI_DIR)
        .join(NODE_TRUST_DIR)
        .join(EVENTS_DIR)
}

/// `<app_root>/.ryeos/node/identity/public-identity.json`.
pub fn node_public_identity_path(app_root: &Path) -> PathBuf {
    app_root
        .join(crate::AI_DIR)
        .join("node")
        .join("identity")
        .join("public-identity.json")
}

// ── Typed refusals ──────────────────────────────────────────────────

/// Every registry refusal carries a stable `code()`, names what was seen and
/// states the cure.
#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    #[error(
        "trust_record_unsigned: {path} carries no `# ryeos:signed:` line. Registry records \
         must be signed by this node's key. Remove the file with the node stopped and \
         re-pin the signer with `ryeos trust pin`"
    )]
    RecordUnsigned { path: PathBuf },

    #[error(
        "trust_record_wrong_signer: {path} is signed by {signer}, not by this node's key \
         {node}. Only the node key may sign registry records. Remove the file with the \
         node stopped and re-pin the signer with `ryeos trust pin`"
    )]
    RecordWrongSigner {
        path: PathBuf,
        signer: String,
        node: String,
    },

    #[error(
        "trust_record_tampered: {path} {reason}. The record was edited after signing or is \
         malformed. Remove the file with the node stopped and re-pin the signer with \
         `ryeos trust pin`"
    )]
    RecordTampered { path: PathBuf, reason: String },

    #[error(
        "trust_record_name_mismatch: {path} {reason}. Registry files are named \
         `<fingerprint>.yaml` after the key they describe. Remove the file with the node \
         stopped and re-pin the signer with `ryeos trust pin`"
    )]
    RecordNameMismatch { path: PathBuf, reason: String },

    #[error(
        "trust_record_schema_unsupported: {path} declares schema `{seen}`, this node reads \
         `{expected}`. Re-pin the signer with `ryeos trust pin` using a current RyeOS build"
    )]
    RecordSchemaUnsupported {
        path: PathBuf,
        seen: String,
        expected: String,
    },

    #[error(
        "trust_signer_revoked: signer {fingerprint} ({label}) is revoked and verifies \
         nothing. Inspect it with `ryeos trust show {fingerprint}`; a revoked key cannot be \
         pinned again, so pin a new key instead"
    )]
    SignerRevoked { fingerprint: String, label: String },

    #[error(
        "trust_signer_retired: {path} is signed by {fingerprint} ({label}), which is retired. \
         A retired signer still verifies what this node already holds but admits nothing \
         new. Re-sign with an active key, or pin the successor key with `ryeos trust pin`"
    )]
    SignerRetired {
        fingerprint: String,
        label: String,
        path: String,
    },

    #[error(
        "trust_signer_retired_unheld: {path} (sha256 {digest}) is signed by {fingerprint} \
         ({label}), which is retired, and is not content this node held when it retired \
         that signer. A retired key verifies only what the node held at retirement, since \
         its private half may since have become public. Re-sign the content with an active \
         key"
    )]
    SignerRetiredUnheld {
        fingerprint: String,
        label: String,
        path: String,
        digest: String,
    },

    #[error(
        "signer_out_of_scope: signer {fingerprint} ({label}) is pinned with scope {scope} \
         but signed a `{kind}` item in {space} space{project}. Widen the scope with \
         `ryeos trust scope {fingerprint} ...` or sign with a key whose scope covers this item"
    )]
    SignerOutOfScope {
        fingerprint: String,
        label: String,
        scope: String,
        kind: String,
        space: String,
        /// Pre-rendered ` in project <root>` suffix, empty when the item has
        /// no project root.
        project: String,
    },

    #[error(
        "trust_event_chain_broken: {path} {reason}. The key-event log is hash-chained and \
         node-signed; restore it from a backup of the node state"
    )]
    EventChainBroken { path: PathBuf, reason: String },

    #[error(
        "trust_node_identity_unavailable: node public identity {path} cannot be read: \
         {reason}. The registry root of trust is the node key; run `ryeos init` or restore \
         the node identity"
    )]
    NodeIdentityUnavailable { path: PathBuf, reason: String },

    #[error("trust_registry_unreadable: {path} cannot be read securely: {reason}")]
    Unreadable { path: PathBuf, reason: String },

    #[error(
        "trust_authoring_scope_retired: authoring signer {fingerprint} ({label}) is pinned \
         with scope {scope}, but an authoring key's registry scope no longer decides trust: \
         what it signs is trusted only through an endorsement (`ryeos endorse`). Stop the \
         node and run `ryeos trust scope {fingerprint}` to reset the record to the authoring \
         scope (project space, no kinds); items it signed stay untrusted until endorsed"
    )]
    AuthoringScopeRetired {
        fingerprint: String,
        label: String,
        scope: String,
    },

    #[error(
        "endorsement_record_invalid: {path} {reason}. Endorsement documents are node-signed \
         and named by their digest; remove the file with the node stopped and sign the \
         endorsement again with `ryeos endorse`"
    )]
    EndorsementRecordInvalid { path: PathBuf, reason: String },

    #[error(
        "key_link_record_invalid: {path} {reason}. Key-link documents are node-signed and \
         named by their id; remove the file with the node stopped and link the key again \
         with `ryeos node key link`"
    )]
    KeyLinkRecordInvalid { path: PathBuf, reason: String },

    #[error("{reason}")]
    PrincipalPinInvalid { reason: String },

    #[error(
        "principal_key_revoked: key {fingerprint} is revoked in the record of principal \
         {principal}, and the record does not vouch for this item. Items a principal's \
         revoked key signed verify only when the principal's record vouches for their \
         exact content; sign again with an active key of the principal"
    )]
    PrincipalKeyRevoked {
        fingerprint: String,
        principal: String,
    },

    /// A pinned principal record names the signing key for a principal other
    /// than the one a lineage, a key link or another record gives it. `reason`
    /// is the ownership refusal's own text.
    #[error("{reason}")]
    OwnerRecordConflict { reason: String },
}

/// Why a signer has no standing for one signed statement. The one verdict
/// item verification, publication pulls and bundle loading all share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerStandingRefusal {
    /// The registry holds the key with status revoked.
    SignerRevoked { fingerprint: String, label: String },
    /// The key is revoked in a pinned principal record that does not vouch
    /// for this statement's digest.
    PrincipalKeyRevoked {
        fingerprint: String,
        principal: String,
    },
    /// A pinned principal record names the key for a principal other than
    /// the one its lineage or key links give it.
    OwnerRecordConflict { reason: String },
}

impl SignerStandingRefusal {
    /// Stable machine code.
    pub fn code(&self) -> &'static str {
        match self {
            SignerStandingRefusal::SignerRevoked { .. } => "signer_revoked",
            SignerStandingRefusal::PrincipalKeyRevoked { .. } => "principal_key_revoked",
            SignerStandingRefusal::OwnerRecordConflict { .. } => "owner_record_conflict",
        }
    }
}

impl std::fmt::Display for SignerStandingRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", TrustError::from(self.clone()))
    }
}

impl std::error::Error for SignerStandingRefusal {}

impl From<SignerStandingRefusal> for TrustError {
    fn from(refusal: SignerStandingRefusal) -> Self {
        match refusal {
            SignerStandingRefusal::SignerRevoked { fingerprint, label } => {
                TrustError::SignerRevoked { fingerprint, label }
            }
            SignerStandingRefusal::PrincipalKeyRevoked {
                fingerprint,
                principal,
            } => TrustError::PrincipalKeyRevoked {
                fingerprint,
                principal,
            },
            SignerStandingRefusal::OwnerRecordConflict { reason } => {
                TrustError::OwnerRecordConflict { reason }
            }
        }
    }
}

impl TrustError {
    /// Stable machine code.
    pub fn code(&self) -> &'static str {
        match self {
            TrustError::RecordUnsigned { .. } => "trust_record_unsigned",
            TrustError::RecordWrongSigner { .. } => "trust_record_wrong_signer",
            TrustError::RecordTampered { .. } => "trust_record_tampered",
            TrustError::RecordNameMismatch { .. } => "trust_record_name_mismatch",
            TrustError::RecordSchemaUnsupported { .. } => "trust_record_schema_unsupported",
            TrustError::SignerRevoked { .. } => "trust_signer_revoked",
            TrustError::SignerRetired { .. } => "trust_signer_retired",
            TrustError::SignerRetiredUnheld { .. } => "trust_signer_retired_unheld",
            TrustError::SignerOutOfScope { .. } => "signer_out_of_scope",
            TrustError::EventChainBroken { .. } => "trust_event_chain_broken",
            TrustError::NodeIdentityUnavailable { .. } => "trust_node_identity_unavailable",
            TrustError::Unreadable { .. } => "trust_registry_unreadable",
            TrustError::AuthoringScopeRetired { .. } => "trust_authoring_scope_retired",
            TrustError::EndorsementRecordInvalid { .. } => "endorsement_record_invalid",
            TrustError::KeyLinkRecordInvalid { .. } => "key_link_record_invalid",
            TrustError::PrincipalPinInvalid { .. } => "principal_pin_invalid",
            TrustError::PrincipalKeyRevoked { .. } => "principal_key_revoked",
            TrustError::OwnerRecordConflict { .. } => "owner_record_conflict",
        }
    }
}

// ── Record model ────────────────────────────────────────────────────

/// What a signer is for. Roles select default scopes; the scope on the
/// record is what verification judges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerRole {
    Publisher,
    Operator,
    ProjectAuthor,
    /// The node-owned key the daemon signs runtime-authored items with.
    Authoring,
}

impl SignerRole {
    /// Every role. Each one's persisted string names a row of the key-role
    /// table; a test pins that.
    pub const ALL: [SignerRole; 4] = [
        SignerRole::Publisher,
        SignerRole::Operator,
        SignerRole::ProjectAuthor,
        SignerRole::Authoring,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            SignerRole::Publisher => "publisher",
            SignerRole::Operator => "operator",
            SignerRole::ProjectAuthor => "project_author",
            SignerRole::Authoring => "authoring",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "publisher" => Some(SignerRole::Publisher),
            "operator" => Some(SignerRole::Operator),
            "project_author" => Some(SignerRole::ProjectAuthor),
            "authoring" => Some(SignerRole::Authoring),
            _ => None,
        }
    }
}

/// Item space a signer may sign in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerSpace {
    Bundle,
    Project,
    Node,
}

impl SignerSpace {
    pub fn as_str(self) -> &'static str {
        match self {
            SignerSpace::Bundle => "bundle",
            SignerSpace::Project => "project",
            SignerSpace::Node => "node",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "bundle" => Some(SignerSpace::Bundle),
            "project" => Some(SignerSpace::Project),
            "node" => Some(SignerSpace::Node),
            _ => None,
        }
    }
}

impl From<ItemSpace> for SignerSpace {
    fn from(space: ItemSpace) -> Self {
        match space {
            ItemSpace::Bundle => SignerSpace::Bundle,
            ItemSpace::Project => SignerSpace::Project,
            ItemSpace::Node => SignerSpace::Node,
        }
    }
}

/// Lifecycle of a record. `retired` still verifies existing items;
/// `revoked` verifies nothing and is terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerStatus {
    Active,
    Retired,
    Revoked,
}

impl SignerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            SignerStatus::Active => "active",
            SignerStatus::Retired => "retired",
            SignerStatus::Revoked => "revoked",
        }
    }
}

/// Where, and for which kinds, a signer's signature counts as trust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerScope {
    /// Spaces the signer may sign in. Never empty.
    pub spaces: Vec<SignerSpace>,
    /// `["*"]` or an explicit list of item kinds. Empty admits no kind.
    pub kinds: Vec<String>,
    /// Projects the signer may sign for, by owner+name identity. Empty means
    /// unscoped: every project context, stated or absent. A scoped signer
    /// matches only a stated identity equal to an entry. Only meaningful
    /// when `spaces` contains `project`.
    #[serde(default)]
    pub projects: Vec<ProjectScopeEntry>,
    /// Bundle-id first segments this signer may supply on this node. A
    /// publisher pin names at least one; there is no wildcard. Empty admits
    /// no bundle.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub namespaces: Vec<String>,
    /// Runtime-authority kinds a bundle this signer supplies may declare,
    /// granted per namespace: each key is one of `namespaces`, each value the
    /// non-empty set of kinds that namespace's bundles may declare. A
    /// namespace with no entry admits none, and a kind granted for one
    /// namespace is not granted for another.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub runtime_authority: BTreeMap<String, BTreeSet<RuntimeAuthorityKind>>,
}

/// A runtime-authority mechanism a bundle manifest may declare and a
/// publisher pin may admit. A closed set: only mechanical implementations
/// are listed here, never a bundle or a publisher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeAuthorityKind {
    RuntimeVault,
    BundleEvents,
    StateHome,
    ItemAuthoring,
    ProjectSnapshots,
    RouteCapabilities,
    OperatorVault,
}

impl RuntimeAuthorityKind {
    /// Every kind, in the order the names are listed to an operator.
    pub const ALL: [RuntimeAuthorityKind; 7] = [
        RuntimeAuthorityKind::RuntimeVault,
        RuntimeAuthorityKind::BundleEvents,
        RuntimeAuthorityKind::StateHome,
        RuntimeAuthorityKind::ItemAuthoring,
        RuntimeAuthorityKind::ProjectSnapshots,
        RuntimeAuthorityKind::RouteCapabilities,
        RuntimeAuthorityKind::OperatorVault,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            RuntimeAuthorityKind::RuntimeVault => "runtime_vault",
            RuntimeAuthorityKind::BundleEvents => "bundle_events",
            RuntimeAuthorityKind::StateHome => "state_home",
            RuntimeAuthorityKind::ItemAuthoring => "item_authoring",
            RuntimeAuthorityKind::ProjectSnapshots => "project_snapshots",
            RuntimeAuthorityKind::RouteCapabilities => "route_capabilities",
            RuntimeAuthorityKind::OperatorVault => "operator_vault",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == value)
    }

    /// The kind names joined for a refusal or a help text.
    pub fn names() -> String {
        Self::ALL
            .iter()
            .map(|kind| kind.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Parse one `<namespace>:<kind>` runtime-authority grant, as the
/// `--runtime-authority` flag and the pin arguments carry it.
pub fn parse_runtime_authority_grant(
    grant: &str,
) -> Result<(String, RuntimeAuthorityKind), String> {
    let (namespace, kind) = grant
        .split_once(':')
        .ok_or_else(|| format!("runtime authority `{grant}` must be written <namespace>:<kind>"))?;
    let parsed = RuntimeAuthorityKind::parse(kind).ok_or_else(|| {
        format!(
            "`{kind}` is not a runtime authority kind ({})",
            RuntimeAuthorityKind::names()
        )
    })?;
    Ok((namespace.to_owned(), parsed))
}

/// Fold `<namespace>:<kind>` grants into the per-namespace map a pin carries.
/// A grant repeated verbatim is refused rather than merged silently.
pub fn runtime_authority_from_grants(
    grants: &[String],
) -> Result<BTreeMap<String, BTreeSet<RuntimeAuthorityKind>>, String> {
    let mut map: BTreeMap<String, BTreeSet<RuntimeAuthorityKind>> = BTreeMap::new();
    for grant in grants {
        let (namespace, kind) = parse_runtime_authority_grant(grant)?;
        if !map.entry(namespace.clone()).or_default().insert(kind) {
            return Err(format!("runtime authority `{grant}` is given twice"));
        }
    }
    Ok(map)
}

/// The per-namespace map rendered back as `<namespace>:<kind>` grants, in
/// namespace then kind order.
pub fn runtime_authority_grants(
    map: &BTreeMap<String, BTreeSet<RuntimeAuthorityKind>>,
) -> Vec<String> {
    map.iter()
        .flat_map(|(namespace, kinds)| {
            kinds
                .iter()
                .map(move |kind| format!("{namespace}:{}", kind.as_str()))
        })
        .collect()
}

/// Whether `segment` is a valid bundle-id segment: 1 to 64 characters of
/// lowercase letters, digits, underscore or hyphen. Never a wildcard.
pub fn validate_bundle_segment(segment: &str) -> Result<(), String> {
    if segment.is_empty() || segment.len() > 64 {
        return Err(format!("namespace `{segment}` must be 1 to 64 characters"));
    }
    if !segment
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return Err(format!(
            "namespace `{segment}` must contain only lowercase letters, digits, underscore or hyphen"
        ));
    }
    Ok(())
}

/// The first segment of a bundle id: the text before the first `/`. A bundle
/// id with no `/` is its own first segment.
pub fn bundle_first_segment(bundle_id: &str) -> &str {
    bundle_id.split('/').next().unwrap_or(bundle_id)
}

/// Why a bundle is not admitted under its signing publisher's pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleAdmissionRefusal {
    /// The bundle id's first segment is not among the pin's namespaces.
    NamespaceNotClaimed { segment: String },
    /// The manifest declares runtime-authority kinds the pin does not admit
    /// for the bundle's namespace.
    RuntimeAuthorityNotAdmitted {
        segment: String,
        kinds: Vec<RuntimeAuthorityKind>,
    },
}

impl BundleAdmissionRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NamespaceNotClaimed { .. } => "bundle_namespace_not_claimed",
            Self::RuntimeAuthorityNotAdmitted { .. } => "bundle_runtime_authority_not_admitted",
        }
    }

    /// The refusal as an operator reads it, naming the signing publisher
    /// (`publisher`, a fingerprint) and the cure. The segment and kinds are
    /// what the bundle declared, shown as data: the cure's flags are
    /// placeholders the operator fills from their own decision.
    pub fn message(&self, bundle_id: &str, publisher: &str) -> String {
        match self {
            Self::NamespaceNotClaimed { segment } => format!(
                "bundle_namespace_not_claimed: bundle `{bundle_id}` names the first segment \
                 `{segment}`, which publisher {publisher} has not been pinned to supply on this \
                 node. Nothing was installed. If you trust that publisher with a segment you \
                 have chosen, widen its pin with `ryeos trust scope {publisher} \
                 --namespace <segment>` (give every segment it should keep)"
            ),
            Self::RuntimeAuthorityNotAdmitted { segment, kinds } => {
                let named = kinds
                    .iter()
                    .map(|kind| kind.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    "bundle_runtime_authority_not_admitted: bundle `{bundle_id}` declares \
                     runtime authority [{named}], which publisher {publisher} is not pinned to \
                     supply under namespace `{segment}` on this node. Nothing was installed. If \
                     you trust that publisher with it, widen its pin with `ryeos trust scope \
                     {publisher} --runtime-authority <namespace>:<kind>` (give every grant it \
                     should keep)"
                )
            }
        }
    }
}

impl std::fmt::Display for BundleAdmissionRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NamespaceNotClaimed { segment } => write!(
                f,
                "bundle_namespace_not_claimed: the first segment `{segment}` is not in the \
                 publisher's pinned namespaces"
            ),
            Self::RuntimeAuthorityNotAdmitted { segment, kinds } => write!(
                f,
                "bundle_runtime_authority_not_admitted: [{}] is not in the publisher's pinned \
                 runtime authority for namespace `{segment}`",
                kinds
                    .iter()
                    .map(|kind| kind.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}

impl std::error::Error for BundleAdmissionRefusal {}

/// The one decision every bundle install path takes: whether a bundle whose
/// signing publisher holds `scope` may be installed. The bundle's first id
/// segment must be one of the pin's `namespaces`, and every runtime-authority
/// kind its signed manifest declares must be in the set the pin's
/// `runtime_authority` grants that same segment (an absent entry grants none).
/// An empty pin admits nothing.
pub fn admit_bundle_under_pin(
    scope: &SignerScope,
    bundle_id: &str,
    declared_kinds: &[RuntimeAuthorityKind],
) -> Result<(), BundleAdmissionRefusal> {
    let segment = bundle_first_segment(bundle_id);
    if !scope.namespaces.iter().any(|claimed| claimed == segment) {
        return Err(BundleAdmissionRefusal::NamespaceNotClaimed {
            segment: segment.to_owned(),
        });
    }
    let granted = scope.runtime_authority.get(segment);
    let mut missing: Vec<RuntimeAuthorityKind> = declared_kinds
        .iter()
        .copied()
        .filter(|kind| !granted.is_some_and(|set| set.contains(kind)))
        .collect();
    missing.sort();
    missing.dedup();
    if !missing.is_empty() {
        return Err(BundleAdmissionRefusal::RuntimeAuthorityNotAdmitted {
            segment: segment.to_owned(),
            kinds: missing,
        });
    }
    Ok(())
}

/// One project a scoped signer may sign for.
///
/// Written `pid:v1:<64 hex>/<name>` for a named owner principal, or
/// `own:<name>` for the principal the signer's key speaks for on the judging
/// node. Nothing else parses: a path is never a scope, and a key fingerprint
/// is never an owner.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum ProjectScopeEntry {
    Identity(ryeos_state::project_identity::ProjectIdentity),
    Own(ryeos_state::project_identity::ProjectName),
}

impl ProjectScopeEntry {
    /// Whether this entry names `identity` for a signer whose key speaks
    /// for `signer_owner` on this node (from the node's ownership resolver;
    /// `None` when the key speaks for no principal, so `own:` names nothing).
    pub fn names(
        &self,
        identity: &ryeos_state::project_identity::ProjectIdentity,
        signer_owner: Option<&ryeos_state::principal_id::PrincipalId>,
    ) -> bool {
        match self {
            Self::Identity(entry) => entry == identity,
            Self::Own(name) => identity.name() == name && signer_owner == Some(identity.owner()),
        }
    }
}

impl std::str::FromStr for ProjectScopeEntry {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        if let Some(name) = value.strip_prefix("own:") {
            return ryeos_state::project_identity::ProjectName::new(name)
                .map(Self::Own)
                .map_err(|error| format!("project scope `{value}`: {error:#}"));
        }
        value
            .parse::<ryeos_state::project_identity::ProjectIdentity>()
            .map(Self::Identity)
            .map_err(|error| {
                format!(
                    "project scope `{value}` must be pid:v1:<owner>/<name> or own:<name>: {error:#}"
                )
            })
    }
}

impl TryFrom<String> for ProjectScopeEntry {
    type Error = String;

    fn try_from(value: String) -> Result<Self, String> {
        value.parse()
    }
}

impl From<ProjectScopeEntry> for String {
    fn from(value: ProjectScopeEntry) -> Self {
        value.to_string()
    }
}

impl std::fmt::Display for ProjectScopeEntry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Identity(identity) => write!(formatter, "{identity}"),
            Self::Own(name) => write!(formatter, "own:{name}"),
        }
    }
}

impl SignerScope {
    /// The base of a publisher pin: bundle space, every kind, and no claims.
    /// It admits no bundle until the operator's pin fills in `namespaces`
    /// (and `runtime_authority`, when the publisher's bundles need it).
    pub fn publisher_default() -> Self {
        Self {
            spaces: vec![SignerSpace::Bundle],
            kinds: vec![ALL_KINDS.to_string()],
            projects: Vec::new(),
            namespaces: Vec::new(),
            runtime_authority: BTreeMap::new(),
        }
    }

    /// This scope with the publisher claims `namespaces` and the per-namespace
    /// `runtime_authority` grants, each a namespace and the kinds granted it.
    pub fn with_publisher_claims(
        mut self,
        namespaces: &[&str],
        runtime_authority: &[(&str, &[RuntimeAuthorityKind])],
    ) -> Self {
        self.namespaces = namespaces
            .iter()
            .map(|segment| (*segment).to_owned())
            .collect();
        self.runtime_authority = runtime_authority
            .iter()
            .map(|(namespace, kinds)| ((*namespace).to_owned(), kinds.iter().copied().collect()))
            .collect();
        self
    }

    /// Default scope of the operator: project and node space, every kind.
    pub fn operator_default() -> Self {
        Self {
            spaces: vec![SignerSpace::Project, SignerSpace::Node],
            kinds: vec![ALL_KINDS.to_string()],
            projects: Vec::new(),
            namespaces: Vec::new(),
            runtime_authority: BTreeMap::new(),
        }
    }

    /// The only scope the node's authoring key holds: project space and no
    /// kind. Items it signs are machine drafts until an operator endorses
    /// them; the key's registry scope never decides trust.
    pub fn authoring_default() -> Self {
        Self {
            spaces: vec![SignerSpace::Project],
            kinds: Vec::new(),
            projects: Vec::new(),
            namespaces: Vec::new(),
            runtime_authority: BTreeMap::new(),
        }
    }

    /// Every space and kind, and no bundle claims. For fixtures that stand
    /// in for a fully trusted signer; never a production default.
    pub fn everywhere() -> Self {
        Self {
            spaces: vec![SignerSpace::Bundle, SignerSpace::Project, SignerSpace::Node],
            kinds: vec![ALL_KINDS.to_string()],
            projects: Vec::new(),
            namespaces: Vec::new(),
            runtime_authority: BTreeMap::new(),
        }
    }

    /// Whether the scope admits one signature context, for a signer whose
    /// key speaks for `signer_owner` on this node. An unscoped scope (empty
    /// `projects`) admits every project context; a scoped one admits only a
    /// stated identity that one of its entries names, never an absent one.
    pub fn admits(
        &self,
        space: SignerSpace,
        kind: &str,
        project: &ryeos_state::project_identity::LogicalProject,
        signer_owner: Option<&ryeos_state::principal_id::PrincipalId>,
    ) -> bool {
        if !self.spaces.contains(&space) {
            return false;
        }
        if !self.kinds.iter().any(|k| k == ALL_KINDS || k == kind) {
            return false;
        }
        if space == SignerSpace::Project && !self.projects.is_empty() {
            let Some(identity) = project.identity() else {
                return false;
            };
            return self
                .projects
                .iter()
                .any(|entry| entry.names(identity, signer_owner));
        }
        true
    }

    /// Compact human-readable rendering used in refusals and listings.
    pub fn describe(&self) -> String {
        let spaces = self
            .spaces
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let mut out = format!("{{spaces: [{spaces}], kinds: [{}]", self.kinds.join(","));
        if !self.projects.is_empty() {
            let projects = self
                .projects
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            out.push_str(&format!(", projects: [{projects}]"));
        }
        if !self.namespaces.is_empty() {
            out.push_str(&format!(", namespaces: [{}]", self.namespaces.join(",")));
        }
        if !self.runtime_authority.is_empty() {
            out.push_str(&format!(
                ", runtime_authority: [{}]",
                runtime_authority_grants(&self.runtime_authority).join(",")
            ));
        }
        out.push('}');
        out
    }

    /// Structural validity shared by the parser and every writer.
    pub fn validate(&self) -> Result<(), String> {
        if self.spaces.is_empty() {
            return Err("scope.spaces must list at least one space".to_string());
        }
        let mut seen = std::collections::BTreeSet::new();
        for space in &self.spaces {
            if !seen.insert(*space) {
                return Err(format!("scope.spaces lists `{}` twice", space.as_str()));
            }
        }
        if self.kinds.iter().any(|k| k == ALL_KINDS) && self.kinds.len() != 1 {
            return Err("scope.kinds mixes \"*\" with named kinds".to_string());
        }
        if self.kinds.iter().any(|k| k.trim().is_empty()) {
            return Err("scope.kinds contains an empty kind".to_string());
        }
        if !self.projects.is_empty() && !self.spaces.contains(&SignerSpace::Project) {
            return Err("scope.projects is only meaningful with the `project` space".to_string());
        }
        let mut seen_projects = std::collections::BTreeSet::new();
        for project in &self.projects {
            if !seen_projects.insert(project) {
                return Err(format!("scope.projects lists `{project}` twice"));
            }
        }
        let mut seen_namespaces = std::collections::BTreeSet::new();
        for namespace in &self.namespaces {
            validate_bundle_segment(namespace).map_err(|reason| format!("scope.{reason}"))?;
            if !seen_namespaces.insert(namespace.as_str()) {
                return Err(format!("scope.namespaces lists `{namespace}` twice"));
            }
        }
        for (namespace, kinds) in &self.runtime_authority {
            if !self.namespaces.contains(namespace) {
                return Err(format!(
                    "scope.runtime_authority grants kinds to `{namespace}`, which is not one \
                     of the pin's namespaces"
                ));
            }
            if kinds.is_empty() {
                return Err(format!(
                    "scope.runtime_authority lists no kind for `{namespace}`; leave the \
                     namespace out to grant none"
                ));
            }
        }
        Ok(())
    }

    /// Structural validity of a publisher pin: [`Self::validate`] and at
    /// least one namespace. Every writer of a publisher record calls this.
    pub fn validate_publisher(&self) -> Result<(), String> {
        self.validate()?;
        if self.namespaces.is_empty() {
            return Err(
                "a publisher pin names at least one namespace (the bundle-id first segments it                  may supply); pass --namespace <segment>"
                    .to_string(),
            );
        }
        Ok(())
    }
}

/// One node-signed signer record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerRecord {
    pub schema: String,
    pub fingerprint: String,
    /// `ed25519:<base64>`.
    pub public_key: String,
    /// Informational label.
    pub label: String,
    pub role: SignerRole,
    pub scope: SignerScope,
    pub status: SignerStatus,
    /// Digest of the key event that produced this state.
    pub event: String,
}

impl SignerRecord {
    /// Whether, once retired, this signer verifies only the content its
    /// holdings record lists. A publisher key signs bundle content a node
    /// installs, and a key whose private half is published can be used by
    /// anyone, so both are bound to what the node held when they retired.
    /// Other roles keep verifying what they signed.
    pub fn retirement_binds_holdings(&self) -> bool {
        self.role == SignerRole::Publisher || super::is_known_public(&self.fingerprint)
    }

    /// Build a record for a key. `event` is filled by the writer once the
    /// event that produces the record exists.
    pub fn new(
        verifying_key: &VerifyingKey,
        label: &str,
        role: SignerRole,
        scope: SignerScope,
        status: SignerStatus,
    ) -> Self {
        Self {
            schema: SIGNER_RECORD_SCHEMA.to_string(),
            fingerprint: super::compute_fingerprint(verifying_key),
            public_key: format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD.encode(verifying_key.as_bytes())
            ),
            label: label.to_string(),
            role,
            scope,
            status,
            event: String::new(),
        }
    }

    /// Decode `public_key` and check it hashes to `fingerprint`.
    pub fn verifying_key(&self) -> Result<VerifyingKey, String> {
        let key =
            super::keys::tagged(&self.public_key, self.role.as_str()).map_err(
                |error| match error {
                    super::keys::KeyRead::NotAdmitted(d) => {
                        format!("public_key must be ed25519:<base64>: {d}")
                    }
                    super::keys::KeyRead::Base64(d) => {
                        format!("public_key is not valid base64: {d}")
                    }
                    super::keys::KeyRead::Length(_) => {
                        "public_key must decode to 32 bytes".to_string()
                    }
                    super::keys::KeyRead::Invalid(d) => {
                        format!("public_key is not an Ed25519 key: {d}")
                    }
                },
            )?;
        let key = *key
            .as_ed25519()
            .ok_or_else(|| "public_key is not an Ed25519 key".to_string())?;
        let actual = super::compute_fingerprint(&key);
        if actual != self.fingerprint {
            return Err(format!(
                "public_key hashes to {actual}, not the declared fingerprint {}",
                self.fingerprint
            ));
        }
        Ok(key)
    }

    /// Digest of the record without its `event` field. This is what a key
    /// event commits to; the record then names the event.
    pub fn content_digest(&self) -> String {
        let mut value = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        if let Some(map) = value.as_object_mut() {
            map.remove("event");
        }
        digest_value(&value)
    }

    /// Digest of the complete record including `event`.
    pub fn full_digest(&self) -> String {
        digest_value(&serde_json::to_value(self).unwrap_or(serde_json::Value::Null))
    }

    /// Render the node-signed on-disk form.
    pub fn render_signed(&self, node_key: &SigningKey) -> Result<String, TrustError> {
        let body = serde_yaml::to_string(self).map_err(|e| TrustError::RecordTampered {
            path: PathBuf::from(format!("{}.yaml", self.fingerprint)),
            reason: format!("cannot serialize record: {e}"),
        })?;
        Ok(lillux::signature::sign_content(&body, node_key, "#", None))
    }

    /// File name of this record inside `signers/`.
    pub fn file_name(&self) -> String {
        format!("{}.yaml", self.fingerprint)
    }
}

fn digest_value(value: &serde_json::Value) -> String {
    match lillux::cas::canonical_json(value) {
        Ok(text) => lillux::cas::sha256_hex(text.as_bytes()),
        // Plain records and events never contain non-finite numbers; hashing
        // the lossy rendering keeps this infallible without hiding a change.
        Err(_) => lillux::cas::sha256_hex(value.to_string().as_bytes()),
    }
}

/// Digest over a set of records: sorted by fingerprint, each contributing
/// its full digest. Changes with any status, scope or event change.
pub fn registry_digest<'a>(records: impl IntoIterator<Item = &'a SignerRecord>) -> String {
    let mut entries = records
        .into_iter()
        .map(|record| (record.fingerprint.clone(), record.full_digest()))
        .collect::<Vec<_>>();
    entries.sort();
    let mut bytes = Vec::new();
    for (fingerprint, digest) in entries {
        for field in [fingerprint.as_bytes(), digest.as_bytes()] {
            bytes.extend_from_slice(&(field.len() as u64).to_le_bytes());
            bytes.extend_from_slice(field);
        }
    }
    lillux::cas::sha256_hex(&bytes)
}

// ── Signer entries handed to runtimes ───────────────────────────────

/// One verified signer as handed to a runtime inside its launch envelope.
/// The daemon has already verified the registry; the runtime only matches
/// signatures against these keys and judges their scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedSignerEntry {
    pub fingerprint: String,
    /// `ed25519:<base64>`.
    pub public_key: String,
    pub label: String,
    pub scope: SignerScope,
    /// For an authoring-role signer in a launch's signer list: the live
    /// endorsements the request froze for the launch's project. The signer's
    /// scope does not decide its items; these do. Absent otherwise, so a list
    /// without endorsements digests exactly as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endorsements: Option<super::EndorsementSnapshot>,
    /// Present exactly when the signer is retired in the daemon's registry:
    /// the retirement as the daemon judges it, so a runtime judges the same.
    /// Absent for an active signer, so a list without a retired signer
    /// digests exactly as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired: Option<RetiredEntry>,
}

/// A retired signer as handed to a runtime. The daemon decides whether the
/// retirement binds holdings and which content it held; the runtime takes
/// both from here and never derives them. The whole value is part of the
/// signer entry, so the sealed signer-list digest changes with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetiredEntry {
    /// Whether the signer verifies only content in `holdings`. When false
    /// the retired signer verifies anything it signed.
    pub binds_holdings: bool,
    /// Digests of the content the daemon held when it retired the signer
    /// (see `held_content_digests`). Empty unless `binds_holdings`.
    pub holdings: std::collections::BTreeSet<String>,
}

impl RetiredEntry {
    /// The one valid form: a retirement that does not bind holdings carries
    /// none. `fingerprint` only names the signer in the refusal.
    pub fn validate(&self, fingerprint: &str) -> Result<(), String> {
        if !self.binds_holdings && !self.holdings.is_empty() {
            return Err(format!(
                "retired signer {fingerprint} does not bind holdings but carries {} held digests",
                self.holdings.len()
            ));
        }
        Ok(())
    }
}

/// Digest of a signer-entry list, order independent. Runtimes compare it to
/// the digest the daemon sealed with the launch.
pub fn trusted_signers_digest(entries: &[TrustedSignerEntry]) -> String {
    let mut sorted = entries.iter().collect::<Vec<_>>();
    sorted.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    let value = serde_json::to_value(&sorted).unwrap_or(serde_json::Value::Null);
    digest_value(&value)
}

// ── Signed-document parsing shared by records and events ────────────

fn envelope() -> crate::contracts::SignatureEnvelope {
    crate::contracts::SignatureEnvelope {
        prefix: "#".to_string(),
        suffix: None,
        after_shebang: false,
    }
}

/// Verify a document signed by `node_key` (a `# ryeos:signed:` line) and
/// return its body text without the signature line. Node-owned records of
/// any kind use this one verifier.
pub fn verify_node_signed_text(
    path: &Path,
    bytes: &[u8],
    node_key: &VerifyingKey,
) -> Result<String, TrustError> {
    let content = std::str::from_utf8(bytes).map_err(|_| TrustError::RecordTampered {
        path: path.to_path_buf(),
        reason: "is not UTF-8".to_string(),
    })?;
    let envelope = envelope();
    let Some(header) = crate::item_resolution::parse_signature_header(content, &envelope) else {
        let looks_signed = content.lines().any(|line| line.contains("ryeos:signed:"));
        return Err(if looks_signed {
            TrustError::RecordTampered {
                path: path.to_path_buf(),
                reason: "has a malformed signature line".to_string(),
            }
        } else {
            TrustError::RecordUnsigned {
                path: path.to_path_buf(),
            }
        });
    };
    let node_fingerprint = super::compute_fingerprint(node_key);
    if header.signer_fingerprint != node_fingerprint {
        return Err(TrustError::RecordWrongSigner {
            path: path.to_path_buf(),
            signer: header.signer_fingerprint,
            node: node_fingerprint,
        });
    }
    let actual_hash = super::content_hash_after_signature(content, &envelope).ok_or_else(|| {
        TrustError::RecordTampered {
            path: path.to_path_buf(),
            reason: "has no locatable signature line".to_string(),
        }
    })?;
    if actual_hash != header.content_hash {
        return Err(TrustError::RecordTampered {
            path: path.to_path_buf(),
            reason: "does not match its signed content hash".to_string(),
        });
    }
    if !lillux::signature::verify_signature(&header.content_hash, &header.signature_b64, node_key) {
        return Err(TrustError::RecordTampered {
            path: path.to_path_buf(),
            reason: "carries an invalid node signature".to_string(),
        });
    }
    Ok(lillux::signature::strip_signature_lines_with_envelope(
        content, "#", None,
    ))
}

/// Parse and verify one signer record file.
pub fn parse_signer_record(
    path: &Path,
    bytes: &[u8],
    node_key: &VerifyingKey,
) -> Result<SignerRecord, TrustError> {
    let body = verify_node_signed_text(path, bytes, node_key)?;
    let value: serde_yaml::Value =
        serde_yaml::from_str(&body).map_err(|e| TrustError::RecordTampered {
            path: path.to_path_buf(),
            reason: format!("is not valid YAML: {e}"),
        })?;
    let schema = value
        .get("schema")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    if schema != SIGNER_RECORD_SCHEMA {
        return Err(TrustError::RecordSchemaUnsupported {
            path: path.to_path_buf(),
            seen: schema,
            expected: SIGNER_RECORD_SCHEMA.to_string(),
        });
    }
    let record: SignerRecord =
        serde_yaml::from_value(value).map_err(|e| TrustError::RecordTampered {
            path: path.to_path_buf(),
            reason: format!("does not match the signer record shape: {e}"),
        })?;
    let expected_name = record.file_name();
    let actual_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if actual_name != expected_name {
        return Err(TrustError::RecordNameMismatch {
            path: path.to_path_buf(),
            reason: format!(
                "describes signer {} but is named `{actual_name}`; expected `{expected_name}`",
                record.fingerprint
            ),
        });
    }
    record
        .verifying_key()
        .map_err(|reason| TrustError::RecordNameMismatch {
            path: path.to_path_buf(),
            reason,
        })?;
    record
        .scope
        .validate()
        .map_err(|reason| TrustError::RecordTampered {
            path: path.to_path_buf(),
            reason,
        })?;
    if record.event.is_empty() {
        return Err(TrustError::RecordTampered {
            path: path.to_path_buf(),
            reason: "names no key event".to_string(),
        });
    }
    Ok(record)
}

/// Read the node verifying key from the node's public identity document.
pub fn load_node_verifying_key(app_root: &Path) -> Result<VerifyingKey, TrustError> {
    let path = node_public_identity_path(app_root);
    let unavailable = |reason: String| TrustError::NodeIdentityUnavailable {
        path: path.clone(),
        reason,
    };
    let bytes = lillux::open_pinned_regular_file_no_follow(&path)
        .and_then(|file| file.read_bounded(MAX_TRUST_DOCUMENT_BYTES))
        .map_err(|e| unavailable(format!("{e:#}")))?;
    let doc: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| unavailable(e.to_string()))?;
    let encoded = doc
        .get("signing_key")
        .and_then(|v| v.as_str())
        .ok_or_else(|| unavailable("missing `signing_key` (ed25519:<base64>)".to_string()))?;
    let key = super::keys::tagged(encoded, lillux::crypto::role::NODE).map_err(|error| {
        unavailable(match error {
            super::keys::KeyRead::NotAdmitted(d) => {
                format!("missing `signing_key` (ed25519:<base64>): {d}")
            }
            super::keys::KeyRead::Base64(d) | super::keys::KeyRead::Invalid(d) => d,
            super::keys::KeyRead::Length(_) => "signing_key must decode to 32 bytes".to_string(),
        })
    })?;
    let key = *key
        .as_ed25519()
        .ok_or_else(|| unavailable("missing `signing_key` (ed25519:<base64>)".to_string()))?;
    if let Some(principal) = doc.get("principal_id").and_then(|v| v.as_str()) {
        let expected = format!("fp:{}", super::compute_fingerprint(&key));
        if principal != expected {
            return Err(unavailable(format!(
                "principal_id `{principal}` does not name its signing key ({expected})"
            )));
        }
    }
    Ok(key)
}

/// Read every record under `signers_dir`, verifying each under `node_key`.
/// A missing directory is an empty registry.
/// Load every signer record, dropping each record whose schema this node no
/// longer reads (a v1 record with path project entries). A dropped record
/// makes only that signer unusable; it is logged by file. Every other
/// refusal still refuses the whole registry.
pub fn load_signer_records(
    signers_dir: &Path,
    node_key: &VerifyingKey,
) -> Result<Vec<SignerRecord>, TrustError> {
    let (records, refused) = load_signer_records_reporting(signers_dir, node_key)?;
    for refusal in &refused {
        tracing::warn!(
            code = refusal.code(),
            error = %refusal,
            "signer record refused; that signer is unusable until it is re-scoped"
        );
    }
    Ok(records)
}

/// [`load_signer_records`], returning the dropped records' refusals for
/// reports (doctor, `ryeos trust list`).
pub fn load_signer_records_reporting(
    signers_dir: &Path,
    node_key: &VerifyingKey,
) -> Result<(Vec<SignerRecord>, Vec<TrustError>), TrustError> {
    let mut files: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    let mut count = 0_usize;
    let mut total = 0_u64;
    let refusal = |path: &Path, reason: String| TrustError::Unreadable {
        path: path.to_path_buf(),
        reason,
    };
    let mut stray: Option<PathBuf> = None;
    lillux::visit_regular_files_no_follow_bounded(
        signers_dir,
        lillux::DirectoryTraversalBudget::new(
            MAX_TRUST_TRAVERSAL_ENTRIES,
            MAX_TRUST_TRAVERSAL_DEPTH,
        ),
        |relative, is_directory| {
            if is_directory {
                stray.get_or_insert_with(|| signers_dir.join(relative));
            }
            Ok(is_directory)
        },
        |relative, file| {
            count += 1;
            if count > MAX_TRUST_DOCUMENTS {
                anyhow::bail!("registry exceeds {MAX_TRUST_DOCUMENTS} records");
            }
            let bytes = lillux::read_open_regular_file_bounded(file, MAX_TRUST_DOCUMENT_BYTES)?;
            total = total.saturating_add(bytes.len() as u64);
            if total > MAX_TRUST_DIRECTORY_BYTES {
                anyhow::bail!("registry exceeds {MAX_TRUST_DIRECTORY_BYTES} aggregate bytes");
            }
            files.push((signers_dir.join(relative), bytes));
            Ok(())
        },
    )
    .map_err(|e| refusal(signers_dir, format!("{e:#}")))?;
    if let Some(path) = stray {
        return Err(TrustError::RecordNameMismatch {
            path,
            reason: "is a directory; the registry holds only `<fingerprint>.yaml` records"
                .to_string(),
        });
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut records = Vec::with_capacity(files.len());
    let mut refused = Vec::new();
    for (path, bytes) in files {
        let is_yaml = path.extension().and_then(|e| e.to_str()) == Some("yaml");
        if !is_yaml {
            return Err(TrustError::RecordNameMismatch {
                path,
                reason: "is not a `<fingerprint>.yaml` record".to_string(),
            });
        }
        match parse_signer_record(&path, &bytes, node_key) {
            Ok(record) => records.push(record),
            Err(refusal @ TrustError::RecordSchemaUnsupported { .. }) => refused.push(refusal),
            Err(error) => return Err(error),
        }
    }
    Ok((records, refused))
}

// ── Key events ──────────────────────────────────────────────────────

/// What a key event did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustEventKind {
    Init,
    Pinned,
    ScopeChanged,
    Retired,
    Revoked,
    Succeeded,
}

impl TrustEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TrustEventKind::Init => "init",
            TrustEventKind::Pinned => "pinned",
            TrustEventKind::ScopeChanged => "scope_changed",
            TrustEventKind::Retired => "retired",
            TrustEventKind::Revoked => "revoked",
            TrustEventKind::Succeeded => "succeeded",
        }
    }
}

/// One node-signed, hash-chained key event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustEvent {
    pub schema: String,
    pub seq: u64,
    /// Digest of the previous event; absent for the first event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    pub kind: TrustEventKind,
    /// Fingerprint of the signer the event is about.
    pub signer: String,
    /// `SignerRecord::content_digest` of the resulting record.
    pub record_digest: String,
    /// Offline request digest, or the init completion digest.
    pub request_digest: String,
    /// Fingerprint of the operator who signed the request.
    pub operator: String,
    /// For a `succeeded` event, the fingerprint of the key whose succession
    /// statement admitted `signer`. Absent on every other event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor: Option<String>,
}

impl TrustEvent {
    /// Digest of the event body; the chain links through it.
    pub fn digest(&self) -> String {
        digest_value(&serde_json::to_value(self).unwrap_or(serde_json::Value::Null))
    }

    /// File name inside `events/`.
    pub fn file_name(&self) -> String {
        format!("{:08}-{}.yaml", self.seq, self.digest())
    }

    pub fn render_signed(&self, node_key: &SigningKey) -> Result<String, TrustError> {
        let body = serde_yaml::to_string(self).map_err(|e| TrustError::EventChainBroken {
            path: PathBuf::from(self.file_name()),
            reason: format!("cannot serialize event: {e}"),
        })?;
        Ok(lillux::signature::sign_content(&body, node_key, "#", None))
    }
}

/// Parse and verify one event file.
pub fn parse_trust_event(
    path: &Path,
    bytes: &[u8],
    node_key: &VerifyingKey,
) -> Result<TrustEvent, TrustError> {
    let body = verify_node_signed_text(path, bytes, node_key)?;
    let value: serde_yaml::Value =
        serde_yaml::from_str(&body).map_err(|e| TrustError::RecordTampered {
            path: path.to_path_buf(),
            reason: format!("is not valid YAML: {e}"),
        })?;
    let schema = value
        .get("schema")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    if schema != TRUST_EVENT_SCHEMA {
        return Err(TrustError::RecordSchemaUnsupported {
            path: path.to_path_buf(),
            seen: schema,
            expected: TRUST_EVENT_SCHEMA.to_string(),
        });
    }
    let event: TrustEvent =
        serde_yaml::from_value(value).map_err(|e| TrustError::RecordTampered {
            path: path.to_path_buf(),
            reason: format!("does not match the key event shape: {e}"),
        })?;
    let expected = event.file_name();
    let actual = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if actual != expected {
        return Err(TrustError::RecordNameMismatch {
            path: path.to_path_buf(),
            reason: format!("is named `{actual}`; expected `{expected}`"),
        });
    }
    Ok(event)
}

/// Load the whole event chain in sequence order and verify its links:
/// contiguous sequence from 1, each `previous` equal to the prior event's
/// digest, every event node-signed. A missing directory is an empty chain.
pub fn load_event_chain(
    events_dir: &Path,
    node_key: &VerifyingKey,
) -> Result<Vec<TrustEvent>, TrustError> {
    Ok(load_event_chain_timed(events_dir, node_key)?
        .into_iter()
        .map(|(event, _)| event)
        .collect())
}

/// [`load_event_chain`] with the time each event was signed, as written in
/// its signature line. An event whose signing time cannot be read is refused
/// like any other unreadable record.
pub fn load_event_chain_timed(
    events_dir: &Path,
    node_key: &VerifyingKey,
) -> Result<Vec<(TrustEvent, String)>, TrustError> {
    let mut files: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    let mut count = 0_usize;
    lillux::visit_regular_files_no_follow_bounded(
        events_dir,
        lillux::DirectoryTraversalBudget::new(
            MAX_TRUST_EVENTS.saturating_mul(2),
            MAX_TRUST_TRAVERSAL_DEPTH,
        ),
        |_relative, is_directory| Ok(is_directory),
        |relative, file| {
            count += 1;
            if count > MAX_TRUST_EVENTS {
                anyhow::bail!("event log exceeds {MAX_TRUST_EVENTS} events");
            }
            let bytes = lillux::read_open_regular_file_bounded(file, MAX_TRUST_DOCUMENT_BYTES)?;
            files.push((events_dir.join(relative), bytes));
            Ok(())
        },
    )
    .map_err(|e| TrustError::Unreadable {
        path: events_dir.to_path_buf(),
        reason: format!("{e:#}"),
    })?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut chain: Vec<(TrustEvent, String)> = Vec::with_capacity(files.len());
    for (path, bytes) in files {
        let event = parse_trust_event(&path, &bytes, node_key)?;
        let signed_at = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| crate::item_resolution::parse_signature_header(text, &envelope()))
            .map(|header| header.timestamp)
            .filter(|at| !at.is_empty())
            .ok_or_else(|| TrustError::RecordTampered {
                path: path.clone(),
                reason: "has no readable signing time in its signature line".to_string(),
            })?;
        let expected_seq = chain.len() as u64 + 1;
        if event.seq != expected_seq {
            return Err(TrustError::EventChainBroken {
                path,
                reason: format!(
                    "has sequence {} where {expected_seq} was expected (gap or reorder)",
                    event.seq
                ),
            });
        }
        let expected_previous = chain.last().map(|(event, _)| event.digest());
        if event.previous != expected_previous {
            return Err(TrustError::EventChainBroken {
                path,
                reason: "does not link to the digest of the previous event".to_string(),
            });
        }
        chain.push((event, signed_at));
    }
    Ok(chain)
}

/// When a signer's key entered the registry: the signing time of the first
/// `init`, `pinned` or `succeeded` event about it. `None` when the chain holds
/// no such event.
pub fn key_pinned_at(chain: &[(TrustEvent, String)], fingerprint: &str) -> Option<String> {
    chain
        .iter()
        .find(|(event, _)| {
            event.signer == fingerprint
                && matches!(
                    event.kind,
                    TrustEventKind::Init | TrustEventKind::Pinned | TrustEventKind::Succeeded
                )
        })
        .map(|(_, at)| at.clone())
        .filter(|at| !at.is_empty())
}

/// Cross-check records against the event chain: every record must name an
/// event that is about the same signer and committed to the record's
/// content digest.
pub fn cross_check_records_against_events(
    records: &[SignerRecord],
    chain: &[TrustEvent],
) -> Result<(), TrustError> {
    for record in records {
        let event = chain.iter().find(|event| event.digest() == record.event);
        let consistent = event.is_some_and(|event| {
            event.signer == record.fingerprint && event.record_digest == record.content_digest()
        });
        if !consistent {
            return Err(TrustError::EventChainBroken {
                path: PathBuf::from(record.file_name()),
                reason: format!(
                    "names event {} which is absent from the chain or does not commit to \
                     this record",
                    record.event
                ),
            });
        }
    }
    Ok(())
}

// ── Succession statements ───────────────────────────────────────────

/// A statement signed by an old key naming its successor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuccessionStatement {
    pub schema: String,
    pub old_fingerprint: String,
    /// `ed25519:<base64>` of the new key.
    pub new_public_key: String,
    pub new_fingerprint: String,
    pub issued_at: String,
}

impl SuccessionStatement {
    pub fn new(old_fingerprint: &str, new_key: &VerifyingKey, issued_at: &str) -> Self {
        Self {
            schema: SUCCESSION_SCHEMA.to_string(),
            old_fingerprint: old_fingerprint.to_string(),
            new_public_key: format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD.encode(new_key.as_bytes())
            ),
            new_fingerprint: super::compute_fingerprint(new_key),
            issued_at: issued_at.to_string(),
        }
    }

    /// Render signed by the old key.
    pub fn render_signed(&self, old_key: &SigningKey) -> Result<String, String> {
        let body = serde_yaml::to_string(self).map_err(|e| e.to_string())?;
        Ok(lillux::signature::sign_content(&body, old_key, "#", None))
    }

    /// Read a statement's fields without verifying its signature. Only for
    /// finding which record to verify it against; trust nothing it says until
    /// [`Self::parse_and_verify`] accepts it.
    pub fn parse_unverified(text: &str) -> Result<Self, String> {
        let body = lillux::signature::strip_signature_lines_with_envelope(text, "#", None);
        serde_yaml::from_str(&body).map_err(|e| format!("invalid succession statement: {e}"))
    }

    /// Parse a statement and verify it was signed by `old_record`'s key.
    pub fn parse_and_verify(text: &str, old_record: &SignerRecord) -> Result<Self, String> {
        let old_key = old_record.verifying_key()?;
        let envelope = envelope();
        let header = crate::item_resolution::parse_signature_header(text, &envelope)
            .ok_or_else(|| "succession statement is unsigned".to_string())?;
        if header.signer_fingerprint != old_record.fingerprint {
            return Err(format!(
                "succession statement is signed by {}, not by the old key {}",
                header.signer_fingerprint, old_record.fingerprint
            ));
        }
        let actual = super::content_hash_after_signature(text, &envelope)
            .ok_or_else(|| "succession statement has no locatable signature line".to_string())?;
        if actual != header.content_hash {
            return Err("succession statement was edited after signing".to_string());
        }
        if !lillux::signature::verify_signature(
            &header.content_hash,
            &header.signature_b64,
            &old_key,
        ) {
            return Err("succession statement carries an invalid signature".to_string());
        }
        let body = lillux::signature::strip_signature_lines_with_envelope(text, "#", None);
        let statement: SuccessionStatement = serde_yaml::from_str(&body)
            .map_err(|e| format!("invalid succession statement: {e}"))?;
        if statement.schema != SUCCESSION_SCHEMA {
            return Err(format!(
                "succession statement schema `{}` is not `{SUCCESSION_SCHEMA}`",
                statement.schema
            ));
        }
        if statement.old_fingerprint != old_record.fingerprint {
            return Err("succession statement names a different old key".to_string());
        }
        let new_key = statement.new_verifying_key(old_record.role)?;
        if super::compute_fingerprint(&new_key) != statement.new_fingerprint {
            return Err(
                "succession statement's new key does not match its fingerprint".to_string(),
            );
        }
        Ok(statement)
    }

    /// The new key, judged under `role`: the successor enters the role of the
    /// key it replaces.
    pub fn new_verifying_key(&self, role: SignerRole) -> Result<VerifyingKey, String> {
        let key =
            super::keys::tagged(&self.new_public_key, role.as_str()).map_err(
                |error| match error {
                    super::keys::KeyRead::NotAdmitted(d) => {
                        format!("new_public_key must be ed25519:<base64>: {d}")
                    }
                    super::keys::KeyRead::Base64(d) => {
                        format!("new_public_key is not valid base64: {d}")
                    }
                    super::keys::KeyRead::Length(_) => {
                        "new_public_key must decode to 32 bytes".to_string()
                    }
                    super::keys::KeyRead::Invalid(d) => format!("invalid new public key: {d}"),
                },
            )?;
        key.as_ed25519()
            .copied()
            .ok_or_else(|| "invalid new public key".to_string())
    }
}

#[cfg(test)]
mod signer_role_rows_tests {
    use super::*;

    /// The role after `role` in [`SignerRole::ALL`]. The match is exhaustive,
    /// so a new variant does not compile until it is placed here, and the
    /// chain test then fails until [`SignerRole::ALL`] lists it too.
    fn next(role: SignerRole) -> Option<SignerRole> {
        match role {
            SignerRole::Publisher => Some(SignerRole::Operator),
            SignerRole::Operator => Some(SignerRole::ProjectAuthor),
            SignerRole::ProjectAuthor => Some(SignerRole::Authoring),
            SignerRole::Authoring => None,
        }
    }

    #[test]
    fn all_lists_every_variant_in_declaration_order() {
        let mut chain = vec![SignerRole::Publisher];
        while let Some(role) = next(*chain.last().unwrap()) {
            chain.push(role);
        }
        assert_eq!(chain, SignerRole::ALL);
        for role in SignerRole::ALL {
            assert_eq!(SignerRole::parse(role.as_str()), Some(role));
        }
    }

    #[test]
    fn every_signer_role_has_exactly_one_key_role_row_and_an_unknown_string_admits_nothing() {
        for role in SignerRole::ALL {
            let rows = lillux::crypto::KEY_ROLES
                .iter()
                .filter(|entry| entry.role == role.as_str())
                .count();
            assert_eq!(
                rows,
                1,
                "{} must have exactly one KEY_ROLES row",
                role.as_str()
            );
            let row = lillux::crypto::KEY_ROLES
                .iter()
                .find(|entry| entry.role == role.as_str())
                .unwrap();
            assert!(!row.person_held, "{} is not person-held", role.as_str());
            assert_eq!(
                lillux::crypto::admitted_algorithms(role.as_str()),
                [lillux::crypto::KeyAlgorithm::Ed25519]
            );
        }
        assert!(lillux::crypto::admitted_algorithms("not a signer role").is_empty());
        assert!(lillux::crypto::admitted_algorithms("trusted signer").is_empty());
    }
}
