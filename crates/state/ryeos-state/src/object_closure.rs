//! Generic CAS object-graph closure collection.
//!
//! This module owns schema-defined traversal from CAS object roots to the
//! transitive set of reachable object and blob hashes. It intentionally
//! does not discover roots from refs; callers provide root object hashes.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use anyhow::Context;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

pub const DEFAULT_MAX_OBJECTS: usize = 10_000;
// One external realization may reference 10,000 blobs. Capsules also carry
// executable/protocol blobs, so the closure-wide ceiling must leave bounded
// headroom rather than making a contract-valid realization untransferable.
pub const DEFAULT_MAX_BLOBS: usize = 20_000;
pub const DEFAULT_MAX_OBJECT_BYTES: u64 = 1024 * 1024;
pub const DEFAULT_MAX_TOTAL_OBJECT_BYTES: u64 =
    (DEFAULT_MAX_OBJECTS as u64) * DEFAULT_MAX_OBJECT_BYTES;
pub const DEFAULT_MAX_BLOB_BYTES: u64 = 32 * 1024 * 1024;
pub const DEFAULT_MAX_TOTAL_BLOB_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_MAX_LINKS_PER_OBJECT: usize = 10_000;

/// Absolute wire-protocol bounds accepted by the remote closure endpoints.
/// Node policy must select limits within these bounds; callers may only narrow
/// that selected policy. These are protocol safety invariants, not defaults.
pub const REMOTE_CLOSURE_MAX_ROOTS: usize = 1_024;
pub const REMOTE_CLOSURE_MAX_OBJECTS: usize = 100_000;
pub const REMOTE_CLOSURE_MAX_BLOBS: usize = 100_000;
pub const REMOTE_CLOSURE_MAX_OBJECT_BYTES: u64 = 32 * 1024 * 1024;
pub const REMOTE_CLOSURE_MAX_TOTAL_OBJECT_BYTES: u64 = 512 * 1024 * 1024;
pub const REMOTE_CLOSURE_MAX_BLOB_BYTES: u64 = 512 * 1024 * 1024;
pub const REMOTE_CLOSURE_MAX_TOTAL_BLOB_BYTES: u64 = 1024 * 1024 * 1024;
pub const REMOTE_CLOSURE_MAX_RESPONSE_BYTES: u64 = 1024 * 1024 * 1024;
pub const REMOTE_CLOSURE_MAX_LINKS_PER_OBJECT: usize = 100_000;

/// Hard ceilings for repeated typed reads during publication/history replay.
/// Remote publication admits at most 100,000 objects and 512 MiB of unique
/// object bytes. Per-closure limits below cannot exceed these absolute caps.
pub(crate) const MAX_BOUNDED_VALIDATION_READS: usize = 800_064;
pub(crate) const MAX_BOUNDED_VALIDATION_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Transitive closure for one or more CAS object roots.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjectClosureReport {
    /// Root object hashes requested by the caller.
    pub roots: Vec<String>,
    /// All reachable JSON object hashes, including roots that are present
    /// or referenced even if their object body is missing/malformed.
    pub object_hashes: BTreeSet<String>,
    /// All reachable blob hashes.
    pub blob_hashes: BTreeSet<String>,
    /// All reachable hashes in the distinct large-object store. Residency is
    /// verified by callers that hold that store; these are never opened as CAS
    /// blobs.
    pub large_object_hashes: BTreeSet<String>,
    /// Unique addressed object bytes actually read during closure traversal.
    pub object_bytes_read: u64,
    /// Unique addressed blob bytes actually verified during closure traversal.
    pub blob_bytes_verified: u64,
    /// Typed object-edge count retained for traversal diagnostics; it does not
    /// multiply the bounded authoritative-history reread budget.
    pub object_reference_count: usize,
    /// Blob hashes referenced by reachable objects but absent from CAS.
    pub missing_blobs: Vec<MissingDependency>,
    /// Object hashes that were referenced but not present in CAS.
    pub missing_objects: Vec<MissingDependency>,
    /// Object hashes whose JSON body or schema-defined edges were malformed.
    pub malformed_objects: Vec<MalformedObject>,
    /// Objects with a kind this collector does not know how to traverse.
    pub unsupported_objects: Vec<UnsupportedObjectKind>,
    /// Typed outer-schema mismatches retained for fail-closed callers that
    /// must distinguish a clean-cut epoch boundary from malformed content.
    incompatible_current_schemas: Vec<crate::objects::IncompatibleCurrentObjectSchema>,
}

impl ObjectClosureReport {
    pub fn is_complete(&self) -> bool {
        self.missing_objects.is_empty()
            && self.missing_blobs.is_empty()
            && self.malformed_objects.is_empty()
            && self.unsupported_objects.is_empty()
    }

    pub(crate) fn decisive_incompatible_current_schema(
        &self,
    ) -> Option<&crate::objects::IncompatibleCurrentObjectSchema> {
        self.incompatible_current_schemas
            .iter()
            .find(|mismatch| !mismatch.is_predecessor())
            .or_else(|| self.incompatible_current_schemas.first())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingDependency {
    pub hash: String,
    pub referenced_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MalformedObject {
    pub hash: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedObjectKind {
    pub hash: String,
    pub kind: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjectLinks {
    pub object_hashes: Vec<String>,
    pub blob_hashes: Vec<String>,
    pub large_object_hashes: Vec<String>,
    pub unsupported_kind: Option<String>,
}

/// Meaning-blind registration surface for durable object contracts owned by
/// layers above state. State retains and traverses the declared typed edges;
/// it never imports or interprets the registering domain's Rust types.
pub struct ObjectContractRegistration {
    pub kind: &'static str,
    pub validate: fn(&Value) -> anyhow::Result<()>,
    pub links: fn(&Value) -> Result<RegisteredObjectLinks, String>,
}

/// Exact typed ThreadEvent contract owned above state. Callbacks receive the
/// complete envelope, after the ordinary state-owned envelope validation, so
/// the domain owner can prove its payload's relationship to the emitting
/// thread.
pub struct EventPayloadContractRegistration {
    pub event_type: &'static str,
    pub validate: fn(&Value) -> anyhow::Result<()>,
    pub links: fn(&Value) -> Result<RegisteredObjectLinks, String>,
}

/// Meaning-blind namespace: every event selector in this namespace requires an
/// installed exact decoder, including before any installation.
pub const REGISTERED_EVENT_SELECTOR_PREFIX: &str = "contract.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisteredObjectExpectation {
    Any,
    Kind(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredObjectEdge {
    pub hash: String,
    pub expected: RegisteredObjectExpectation,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegisteredObjectLinks {
    pub object_edges: Vec<RegisteredObjectEdge>,
    pub blob_hashes: Vec<String>,
    pub large_object_hashes: Vec<String>,
}

static REGISTERED_OBJECT_CONTRACTS: OnceLock<Vec<ObjectContractRegistration>> = OnceLock::new();

/// Install the application-owned object contracts exactly once, before any
/// closure walk. Duplicate built-in kinds and malformed/duplicate external
/// kinds fail closed. Repeated installation is never treated as an alias.
pub fn install_object_contracts(
    mut registrations: Vec<ObjectContractRegistration>,
) -> anyhow::Result<()> {
    registrations.sort_by_key(|registration| registration.kind);
    let mut prior = None;
    for registration in &registrations {
        if registration.kind.is_empty()
            || registration.kind.len() > 128
            || !registration
                .kind
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        {
            anyhow::bail!(
                "registered object kind is not canonical: {}",
                registration.kind
            );
        }
        if contracts::CURRENT_OBJECT_KINDS.contains(&registration.kind) {
            anyhow::bail!(
                "registered object kind {} collides with state-owned contract",
                registration.kind
            );
        }
        if prior == Some(registration.kind) {
            anyhow::bail!("registered object kind {} is duplicated", registration.kind);
        }
        prior = Some(registration.kind);
    }
    REGISTERED_OBJECT_CONTRACTS
        .set(registrations)
        .map_err(|_| anyhow::anyhow!("application object contracts were already installed"))
}

static REGISTERED_EVENT_CONTRACTS: OnceLock<Vec<EventPayloadContractRegistration>> =
    OnceLock::new();

/// Install the application-owned event payload contracts exactly once, before
/// any closure walk or event append. Selectors must live in the reserved
/// namespace, be canonical and be unique; repeated installation fails closed.
pub fn install_event_payload_contracts(
    events: Vec<EventPayloadContractRegistration>,
) -> anyhow::Result<()> {
    let events = validate_event_registrations(events)?;
    REGISTERED_EVENT_CONTRACTS
        .set(events)
        .map_err(|_| anyhow::anyhow!("application event contracts were already installed"))
}

fn validate_event_registrations(
    mut events: Vec<EventPayloadContractRegistration>,
) -> anyhow::Result<Vec<EventPayloadContractRegistration>> {
    events.sort_by_key(|registration| registration.event_type);
    let mut prior = None;
    for registration in &events {
        if !canonical_registered_event_selector(registration.event_type) {
            anyhow::bail!(
                "registered event selector is not canonical/reserved: {}",
                registration.event_type
            );
        }
        if prior == Some(registration.event_type) {
            anyhow::bail!(
                "registered event selector {} is duplicated",
                registration.event_type
            );
        }
        prior = Some(registration.event_type);
    }
    Ok(events)
}

fn canonical_registered_event_selector(selector: &str) -> bool {
    selector.len() <= 128
        && selector
            .strip_prefix(REGISTERED_EVENT_SELECTOR_PREFIX)
            .is_some_and(|suffix| {
                suffix.split('.').all(|segment| {
                    !segment.is_empty()
                        && segment.bytes().all(|byte| {
                            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
                        })
                })
            })
}

/// Event selectors the installed application contracts admit.
pub fn current_event_payload_selectors() -> Vec<&'static str> {
    REGISTERED_EVENT_CONTRACTS
        .get()
        .map(|events| events.iter().map(|contract| contract.event_type).collect())
        .unwrap_or_default()
}

/// Exact object kinds the current closure decoder admits.
///
/// Durable writers and maintenance coverage tests use this inventory so a new
/// current kind cannot remain implicit in a private match arm.
pub fn current_object_kinds() -> Vec<&'static str> {
    let mut kinds = contracts::CURRENT_OBJECT_KINDS.to_vec();
    if let Some(registered) = REGISTERED_OBJECT_CONTRACTS.get() {
        kinds.extend(registered.iter().map(|contract| contract.kind));
    }
    kinds.sort_unstable();
    kinds
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ExpectedObject {
    Any,
    Kind(&'static str),
    OneOf(&'static [&'static str]),
    ItemSource { item_ref: String },
}

#[derive(Debug, Clone)]
struct ObjectEdge {
    hash: String,
    expected: ExpectedObject,
    history_graph: Option<HistoryGraph>,
}

#[derive(Debug, Clone)]
struct LoadedObjectIdentity {
    kind: String,
    item_ref: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum HistoryGraph {
    ProjectSnapshotParents,
    ChainStatePredecessors,
    ThreadEventChainPredecessors,
    ThreadEventThreadPredecessors,
    BundleEventPredecessors,
}

#[path = "object_closure/contracts.rs"]
mod contracts;
use contracts::ContractLinks;

fn registered_contract(kind: &str) -> Option<&'static ObjectContractRegistration> {
    let registrations = REGISTERED_OBJECT_CONTRACTS.get()?;
    registrations
        .binary_search_by_key(&kind, |registration| registration.kind)
        .ok()
        .map(|index| &registrations[index])
}

fn event_contract_in<'a>(
    table: Option<&'a [EventPayloadContractRegistration]>,
    selector: &str,
) -> Result<Option<&'a EventPayloadContractRegistration>, String> {
    if !selector.starts_with(REGISTERED_EVENT_SELECTOR_PREFIX) {
        return Ok(None);
    }
    if !canonical_registered_event_selector(selector) {
        return Err("noncanonical reserved event selector".into());
    }
    table
        .and_then(|events| {
            events
                .binary_search_by_key(&selector, |entry| entry.event_type)
                .ok()
                .map(|index| &events[index])
        })
        .map(Some)
        .ok_or_else(|| format!("unregistered reserved event selector: {selector}"))
}

fn event_contract_for_value<'a>(
    table: Option<&'a [EventPayloadContractRegistration]>,
    value: &Value,
) -> Result<Option<&'a EventPayloadContractRegistration>, String> {
    let selector = value
        .get("event_type")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing thread event selector".to_string())?;
    event_contract_in(table, selector)
}

fn validate_registered_event(value: &Value) -> anyhow::Result<()> {
    if let Some(contract) =
        event_contract_for_value(REGISTERED_EVENT_CONTRACTS.get().map(Vec::as_slice), value)
            .map_err(anyhow::Error::msg)?
    {
        (contract.validate)(value)?;
    }
    Ok(())
}

fn registered_event_links_in(
    table: Option<&[EventPayloadContractRegistration]>,
    value: &Value,
) -> Result<Option<ContractLinks>, String> {
    let Some(contract) = event_contract_for_value(table, value)? else {
        return Ok(None);
    };
    // Diagnostic traversal also refuses unvalidated domain edges.
    let envelope = serde_json::from_value::<crate::objects::ThreadEvent>(value.clone())
        .map_err(|error| error.to_string())?;
    envelope.validate().map_err(|error| format!("{error:#}"))?;
    (contract.validate)(value).map_err(|error| format!("{error:#}"))?;
    convert_registered_links((contract.links)(value)?).map(Some)
}

fn links_registered_event(value: &Value) -> Result<Option<ContractLinks>, String> {
    registered_event_links_in(REGISTERED_EVENT_CONTRACTS.get().map(Vec::as_slice), value)
}

fn decode_registered(value: &Value) -> anyhow::Result<Option<ContractLinks>> {
    let kind = value
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("missing object kind"))?;
    let Some(contract) = registered_contract(kind) else {
        return Ok(None);
    };
    (contract.validate)(value).with_context(|| format!("invalid registered {kind} object"))?;
    registered_links(contract, value)
        .map(Some)
        .map_err(anyhow::Error::msg)
        .with_context(|| format!("invalid registered {kind} object links"))
}

fn links_registered(value: &Value) -> Result<Option<ContractLinks>, String> {
    let kind = value
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing object kind".to_string())?;
    let Some(contract) = registered_contract(kind) else {
        return Ok(None);
    };
    registered_links(contract, value).map(Some)
}

fn registered_links(
    contract: &ObjectContractRegistration,
    value: &Value,
) -> Result<ContractLinks, String> {
    convert_registered_links((contract.links)(value)?)
}

fn convert_registered_links(declared: RegisteredObjectLinks) -> Result<ContractLinks, String> {
    let mut links = ContractLinks::leaf();
    for edge in declared.object_edges {
        push_typed_hash(
            &edge.hash,
            match edge.expected {
                RegisteredObjectExpectation::Any => ExpectedObject::Any,
                RegisteredObjectExpectation::Kind(kind) => ExpectedObject::Kind(kind),
            },
            None,
            &mut links.object_edges,
        )?;
    }
    for hash in declared.blob_hashes {
        if !is_canonical_hash(&hash) {
            return Err(format!("invalid registered blob hash: {hash}"));
        }
        links.blob_hashes.push(hash);
    }
    for hash in declared.large_object_hashes {
        if !is_canonical_hash(&hash) {
            return Err(format!("invalid registered large-object hash: {hash}"));
        }
        links.large_object_hashes.push(hash);
    }
    Ok(links.finish())
}

impl HistoryGraph {
    fn label(self) -> &'static str {
        match self {
            Self::ProjectSnapshotParents => "project_snapshot parent DAG",
            Self::ChainStatePredecessors => "chain_state predecessor chain",
            Self::ThreadEventChainPredecessors => "thread_event chain predecessor graph",
            Self::ThreadEventThreadPredecessors => "thread_event thread predecessor graph",
            Self::BundleEventPredecessors => "bundle_event predecessor chain",
        }
    }
}

impl ExpectedObject {
    fn validate(&self, identity: &LoadedObjectIdentity) -> Result<(), String> {
        match self {
            Self::Any => Ok(()),
            Self::Kind(expected) if identity.kind == *expected => Ok(()),
            Self::Kind(expected) => Err(format!(
                "object edge expected kind {expected}, got {}",
                identity.kind
            )),
            Self::OneOf(expected) if expected.contains(&identity.kind.as_str()) => Ok(()),
            Self::OneOf(expected) => Err(format!(
                "object edge expected one of {}, got {}",
                expected.join(", "),
                identity.kind
            )),
            Self::ItemSource { item_ref }
                if identity.kind == "item_source"
                    && identity.item_ref.as_deref() == Some(item_ref.as_str()) =>
            {
                Ok(())
            }
            Self::ItemSource { item_ref } if identity.kind != "item_source" => Err(format!(
                "source_manifest entry {item_ref:?} expected kind item_source, got {}",
                identity.kind
            )),
            Self::ItemSource { item_ref } => Err(format!(
                "source_manifest key {item_ref:?} does not match embedded item_source item_ref {:?}",
                identity.item_ref.as_deref().unwrap_or("<missing>")
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectClosureLimits {
    pub max_objects: usize,
    pub max_blobs: usize,
    pub max_object_bytes: u64,
    pub max_total_object_bytes: u64,
    pub max_blob_bytes: u64,
    pub max_total_blob_bytes: u64,
    pub max_links_per_object: usize,
}

/// Separate finite work budget for typed history verification after unique
/// closure admission. Every read must name a member of that exact closure.
/// The protocol permits at most 100,000 objects and 512 MiB of unique object
/// bytes. An admitted object may be revisited by exact-head validation, legal
/// transition checks, an optional source/target frontier check, and projection
/// replay, so the allowance is eight reads per admitted hash and eight times
/// the actual admitted byte total. Absolute limits cap this at 800,064 reads
/// and 4 GiB even if a caller supplies a larger local policy. Typed history
/// traversal follows chain/event/snapshot links; generic reference counts do
/// not multiply this budget.
#[derive(Debug)]
pub(crate) struct BoundedCasObjectReadBudget {
    admitted_hashes: BTreeSet<String>,
    limits: ObjectClosureLimits,
    validation_work_bytes: u64,
    validation_reads: usize,
    max_validation_work_bytes: u64,
    max_validation_reads: usize,
}

impl BoundedCasObjectReadBudget {
    pub(crate) fn new(
        admitted_hashes: &BTreeSet<String>,
        limits: ObjectClosureLimits,
        initial_total_bytes: u64,
    ) -> anyhow::Result<Self> {
        if admitted_hashes.len() > limits.max_objects {
            anyhow::bail!("admitted closure exceeds its object-count limit");
        }
        if initial_total_bytes > limits.max_total_object_bytes {
            anyhow::bail!("admitted closure exceeds its aggregate object-byte limit");
        }
        let max_validation_reads = limits
            .max_objects
            .checked_mul(8)
            .and_then(|count| count.checked_add(64))
            .context("validation object-read ceiling overflow")?
            .min(MAX_BOUNDED_VALIDATION_READS);
        let max_validation_work_bytes = initial_total_bytes
            .checked_mul(8)
            .context("validation work-byte ceiling overflow")?
            .min(MAX_BOUNDED_VALIDATION_BYTES);
        Ok(Self {
            admitted_hashes: admitted_hashes.clone(),
            limits,
            validation_work_bytes: 0,
            validation_reads: 0,
            max_validation_work_bytes,
            max_validation_reads,
        })
    }

    pub(crate) fn get_object(
        &mut self,
        cas: &lillux::CasStore,
        hash: &str,
        type_maximum_bytes: u64,
    ) -> anyhow::Result<Option<Value>> {
        if !self.admitted_hashes.contains(hash) {
            anyhow::bail!("verification object {hash} is outside the admitted closure");
        }
        self.validation_reads = self
            .validation_reads
            .checked_add(1)
            .context("validation object-read count overflow")?;
        if self.validation_reads > self.max_validation_reads {
            anyhow::bail!(
                "authoritative validation exceeds its bounded object-read work budget: {} > {}",
                self.validation_reads,
                self.max_validation_reads
            );
        }
        let remaining_work_bytes = self
            .max_validation_work_bytes
            .checked_sub(self.validation_work_bytes)
            .context("validation work-byte accounting exceeded its admitted ceiling")?;
        let maximum_bytes = self
            .limits
            .max_object_bytes
            .min(type_maximum_bytes)
            .min(remaining_work_bytes);
        let Some(value) = cas.get_object_bounded(hash, maximum_bytes)? else {
            return Ok(None);
        };
        let maximum = usize::try_from(maximum_bytes)
            .context("admitted verification object limit exceeds this platform")?;
        let canonical_len = u64::try_from(lillux::canonical_json_bounded(&value, maximum)?.len())
            .context("verification object canonical size exceeds u64")?;
        self.validation_work_bytes = self
            .validation_work_bytes
            .checked_add(canonical_len)
            .context("validation object work-byte count overflow")?;
        if self.validation_work_bytes > self.max_validation_work_bytes {
            anyhow::bail!(
                "authoritative validation exceeds its bounded object-byte work budget: {} > {}",
                self.validation_work_bytes,
                self.max_validation_work_bytes
            );
        }
        Ok(Some(value))
    }

    pub(crate) fn admits_hash(&self, hash: &str) -> bool {
        self.admitted_hashes.contains(hash)
    }
}

/// Load one CAS JSON object by its exact requested identity.
///
/// This is the shared authority boundary for consumers that act on a CAS
/// object directly rather than through a complete closure report. It rejects
/// symlinks, bodies stored under the wrong hash, and semantically equivalent
/// but non-canonical JSON encodings.
pub fn load_exact_cas_object(
    cas_root: &Path,
    requested_hash: &str,
    max_bytes: u64,
) -> anyhow::Result<Value> {
    if !lillux::valid_hash(requested_hash)
        || requested_hash.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        anyhow::bail!("invalid requested CAS object hash {requested_hash}");
    }
    let bytes = read_cas_file_no_follow(cas_root, "objects", requested_hash, ".json", max_bytes)?
        .ok_or_else(|| anyhow::anyhow!("CAS object {requested_hash} is missing"))?;
    let actual_hash = lillux::sha256_hex(&bytes);
    if actual_hash != requested_hash {
        anyhow::bail!(
            "CAS object hash mismatch: requested {requested_hash}, bytes hash to {actual_hash}"
        );
    }
    let value: Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to parse CAS object {requested_hash}"))?;
    let canonical = lillux::canonical_json(&value)
        .with_context(|| format!("failed to canonicalize CAS object {requested_hash}"))?;
    if canonical.as_bytes() != bytes.as_slice() {
        anyhow::bail!("CAS object {requested_hash} is not stored as canonical JSON bytes");
    }
    Ok(value)
}

/// Load one exact object through an already-selected CAS authority.
pub fn load_exact_cas_object_with_cas(
    cas: &lillux::CasStore,
    requested_hash: &str,
    max_bytes: u64,
) -> anyhow::Result<Value> {
    if !is_canonical_hash(requested_hash) {
        anyhow::bail!("invalid requested CAS object hash {requested_hash}");
    }
    let raw = cas
        .get_object_raw_bytes_bounded_with_capsule_ceiling(
            requested_hash,
            max_bytes,
            crate::objects::MAX_ADMITTED_LAUNCH_CAPSULE_BYTES as u64,
        )?
        .ok_or_else(|| anyhow::anyhow!("CAS object {requested_hash} is missing"))?;
    let cap =
        usize::try_from(max_bytes).context("admitted object byte limit exceeds this platform")?;
    let value: Value = serde_json::from_slice(&raw)
        .with_context(|| format!("failed to parse CAS object {requested_hash}"))?;
    if lillux::canonical_json_bounded(&value, cap)?.as_slice() != raw {
        anyhow::bail!("CAS object {requested_hash} is not stored as canonical JSON bytes");
    }
    Ok(value)
}

/// Load a capsule with its protocol-wide raw-byte ceiling, independently of
/// the larger caller-selected generic object policy.
pub fn load_exact_capsule_object_with_cas(
    cas: &lillux::CasStore,
    requested_hash: &str,
) -> anyhow::Result<Value> {
    load_exact_cas_object_with_cas(
        cas,
        requested_hash,
        crate::objects::MAX_ADMITTED_LAUNCH_CAPSULE_BYTES as u64,
    )
}

/// Load one CAS blob by its exact requested identity without following links.
pub fn load_exact_cas_blob(
    cas_root: &Path,
    requested_hash: &str,
    max_bytes: u64,
) -> anyhow::Result<Vec<u8>> {
    if !lillux::valid_hash(requested_hash)
        || requested_hash.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        anyhow::bail!("invalid requested CAS blob hash {requested_hash}");
    }
    let bytes = read_cas_file_no_follow(cas_root, "blobs", requested_hash, "", max_bytes)?
        .ok_or_else(|| anyhow::anyhow!("CAS blob {requested_hash} is missing"))?;
    let actual_hash = lillux::sha256_hex(&bytes);
    if actual_hash != requested_hash {
        anyhow::bail!(
            "CAS blob hash mismatch: requested {requested_hash}, bytes hash to {actual_hash}"
        );
    }
    Ok(bytes)
}

/// Load one exact blob through an already-selected CAS authority.
pub fn load_exact_cas_blob_with_cas(
    cas: &lillux::CasStore,
    requested_hash: &str,
    max_bytes: u64,
) -> anyhow::Result<Vec<u8>> {
    if !is_canonical_hash(requested_hash) {
        anyhow::bail!("invalid requested CAS blob hash {requested_hash}");
    }
    let bytes = cas
        .get_blob_bounded(requested_hash, max_bytes)?
        .ok_or_else(|| anyhow::anyhow!("CAS blob {requested_hash} is missing"))?;
    Ok(bytes)
}

impl Default for ObjectClosureLimits {
    fn default() -> Self {
        Self {
            max_objects: DEFAULT_MAX_OBJECTS,
            max_blobs: DEFAULT_MAX_BLOBS,
            max_object_bytes: DEFAULT_MAX_OBJECT_BYTES,
            max_total_object_bytes: DEFAULT_MAX_TOTAL_OBJECT_BYTES,
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
            max_total_blob_bytes: DEFAULT_MAX_TOTAL_BLOB_BYTES,
            max_links_per_object: DEFAULT_MAX_LINKS_PER_OBJECT,
        }
    }
}

impl ObjectClosureLimits {
    /// Full-project generations may legitimately contain model weights and
    /// datasets larger than the generic control-plane defaults. Counts remain
    /// bounded; byte totals are accounted while transport streams each blob.
    pub fn for_project_snapshot_transport() -> Self {
        Self {
            max_objects: 100_000,
            max_blobs: 100_000,
            max_object_bytes: 32 * 1024 * 1024,
            max_total_object_bytes: 100_000 * 32 * 1024 * 1024,
            max_blob_bytes: 16 * 1024 * 1024 * 1024,
            max_total_blob_bytes: 64 * 1024 * 1024 * 1024,
            max_links_per_object: 100_000,
        }
    }

    /// Closure of content the node already admitted. Admission applied the
    /// owner's content tier where the content entered, and stored content is
    /// never judged again against a changed figure, so a blob is bounded here
    /// only by the format's own ceilings. Counts and object sizes keep their
    /// defaults.
    pub fn for_stored_content() -> Self {
        Self {
            max_blob_bytes: crate::objects::MAX_LARGE_CONTENT_FILE_BYTES,
            max_total_blob_bytes: crate::objects::MAX_LARGE_CONTENT_TOTAL_BYTES,
            ..Self::default()
        }
    }

    pub fn unbounded_for_local_maintenance() -> Self {
        Self {
            max_objects: usize::MAX,
            max_blobs: usize::MAX,
            max_object_bytes: u64::MAX,
            max_total_object_bytes: u64::MAX,
            max_blob_bytes: u64::MAX,
            max_total_blob_bytes: u64::MAX,
            max_links_per_object: usize::MAX,
        }
    }
}

/// Read one sharded CAS file without following symlinks. Every component below
/// the supplied CAS root is opened descriptor-relative with `O_NOFOLLOW`, and
/// the final descriptor must be a regular file.
pub(crate) fn read_cas_file_no_follow(
    cas_root: &Path,
    namespace: &str,
    hash: &str,
    extension: &str,
    max_bytes: u64,
) -> anyhow::Result<Option<Vec<u8>>> {
    let path = lillux::shard_path(cas_root, namespace, hash, extension);
    let relative = path
        .strip_prefix(cas_root)
        .context("sharded CAS path escaped CAS root")?;
    let mut components = Vec::new();
    for component in relative.components() {
        let std::path::Component::Normal(component) = component else {
            anyhow::bail!("sharded CAS path has unsafe component: {}", path.display());
        };
        components.push(component.to_os_string());
    }
    if components.is_empty() {
        anyhow::bail!("CAS file path is empty");
    }
    let Some(mut directory) = lillux::PinnedDirectory::open(cas_root)? else {
        return Ok(None);
    };
    for component in &components[..components.len() - 1] {
        let Some(child) = directory.open_child_directory(component)? else {
            return Ok(None);
        };
        directory = child;
    }
    let final_name = components
        .last()
        .expect("non-empty CAS path has a final component");
    let Some(file) = directory.open_regular(final_name, false)? else {
        return Ok(None);
    };
    let metadata = file.metadata().context("inspect opened CAS entry")?;
    if metadata.len() > max_bytes {
        anyhow::bail!(
            "CAS entry {} exceeds byte limit: {} > {}",
            path.display(),
            metadata.len(),
            max_bytes
        );
    }

    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("read CAS entry {}", path.display()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        anyhow::bail!(
            "CAS entry {} exceeded byte limit while reading",
            path.display()
        );
    }
    Ok(Some(bytes))
}

/// Collect the schema-defined object/blob closure reachable from `roots`.
pub fn collect_object_closure(
    cas_root: &Path,
    roots: impl IntoIterator<Item = String>,
) -> anyhow::Result<ObjectClosureReport> {
    let mut check = || Ok(());
    collect_object_closure_with_limits_and_check(
        cas_root,
        roots,
        ObjectClosureLimits::unbounded_for_local_maintenance(),
        &mut check,
    )
}

pub(crate) fn collect_object_closure_with_cas_and_check(
    cas: &lillux::CasStore,
    roots: impl IntoIterator<Item = String>,
    check: &mut dyn FnMut() -> anyhow::Result<()>,
) -> anyhow::Result<ObjectClosureReport> {
    collect_object_closure_from_source(
        ClosureCas::Pinned(cas),
        roots,
        ObjectClosureLimits::unbounded_for_local_maintenance(),
        check,
        false,
    )
}

/// Collect an unbounded closure from an already-pinned CAS authority.
///
/// Long-running authority-sensitive operations must not turn a retained CAS
/// descriptor back into a pathname between individual object reads.
pub(crate) fn collect_object_closure_with_cas(
    cas: &lillux::CasStore,
    roots: impl IntoIterator<Item = String>,
) -> anyhow::Result<ObjectClosureReport> {
    let mut check = || Ok(());
    collect_object_closure_with_cas_and_check(cas, roots, &mut check)
}

/// Collect the schema-defined object/blob closure reachable from `roots`,
/// aborting once more than `max_objects` object hashes would be visited.
pub fn collect_object_closure_with_limit(
    cas_root: &Path,
    roots: impl IntoIterator<Item = String>,
    max_objects: Option<usize>,
) -> anyhow::Result<ObjectClosureReport> {
    let mut limits = ObjectClosureLimits::unbounded_for_local_maintenance();
    if let Some(max_objects) = max_objects {
        limits.max_objects = max_objects;
    }
    collect_object_closure_with_limits(cas_root, roots, limits)
}

/// Collect the schema-defined object/blob closure reachable from `roots`,
/// enforcing object-count, per-object-byte, and per-object-link limits.
pub fn collect_object_closure_with_limits(
    cas_root: &Path,
    roots: impl IntoIterator<Item = String>,
    limits: ObjectClosureLimits,
) -> anyhow::Result<ObjectClosureReport> {
    let mut check = || Ok(());
    collect_object_closure_with_limits_and_check(cas_root, roots, limits, &mut check)
}

/// Collect a bounded closure from one already-selected CAS authority.
/// Callers can retain the same store for subsequently exporting the reported
/// objects and blobs, so traversal and payload reads cannot observe different
/// runtime roots.
pub fn collect_object_closure_with_cas_and_limits(
    cas: &lillux::CasStore,
    roots: impl IntoIterator<Item = String>,
    limits: ObjectClosureLimits,
) -> anyhow::Result<ObjectClosureReport> {
    let mut check = || Ok(());
    collect_object_closure_from_source(ClosureCas::Pinned(cas), roots, limits, &mut check, false)
}

pub(crate) fn collect_object_closure_with_cas_and_limits_and_check_and_verify(
    cas: &lillux::CasStore,
    roots: impl IntoIterator<Item = String>,
    limits: ObjectClosureLimits,
    check: &mut dyn FnMut() -> anyhow::Result<()>,
    verify_typed_objects: bool,
) -> anyhow::Result<ObjectClosureReport> {
    collect_object_closure_from_source(
        ClosureCas::Pinned(cas),
        roots,
        limits,
        check,
        verify_typed_objects,
    )
}

/// Collect and validate a closure from untrusted in-memory transport bytes.
/// This deliberately shares the authoritative typed-edge, expected-child,
/// cycle, size, and link-count implementation used for pinned CAS traversal,
/// allowing remote clients to reject a response before any bytes are written.
pub fn collect_object_closure_from_memory(
    objects: &BTreeMap<String, Vec<u8>>,
    blobs: &BTreeMap<String, Vec<u8>>,
    roots: impl IntoIterator<Item = String>,
    limits: ObjectClosureLimits,
) -> anyhow::Result<ObjectClosureReport> {
    let mut check = || Ok(());
    collect_object_closure_from_source(
        ClosureCas::Memory { objects, blobs },
        roots,
        limits,
        &mut check,
        false,
    )
}

fn collect_object_closure_with_limits_and_check(
    cas_root: &Path,
    roots: impl IntoIterator<Item = String>,
    limits: ObjectClosureLimits,
    check: &mut dyn FnMut() -> anyhow::Result<()>,
) -> anyhow::Result<ObjectClosureReport> {
    collect_object_closure_from_source(ClosureCas::Path(cas_root), roots, limits, check, false)
}

#[derive(Clone, Copy)]
enum ClosureCas<'a> {
    Path(&'a Path),
    Pinned(&'a lillux::CasStore),
    Memory {
        objects: &'a BTreeMap<String, Vec<u8>>,
        blobs: &'a BTreeMap<String, Vec<u8>>,
    },
}

impl ClosureCas<'_> {
    fn read_object(self, hash: &str, max_bytes: u64) -> anyhow::Result<Option<Vec<u8>>> {
        match self {
            Self::Path(root) => read_cas_file_no_follow(root, "objects", hash, ".json", max_bytes),
            Self::Pinned(cas) => cas.get_object_raw_bytes_bounded_with_capsule_ceiling(
                hash,
                max_bytes,
                crate::objects::MAX_ADMITTED_LAUNCH_CAPSULE_BYTES as u64,
            ),
            Self::Memory { objects, .. } => {
                let Some(bytes) = objects.get(hash) else {
                    return Ok(None);
                };
                if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
                    anyhow::bail!("transport object {hash} exceeds byte limit {max_bytes}");
                }
                Ok(Some(bytes.clone()))
            }
        }
    }

    fn inspect_blob(self, hash: &str, max_bytes: u64) -> anyhow::Result<Option<(u64, String)>> {
        let (mut file, size) = match self {
            Self::Path(root) => {
                let path = lillux::shard_path(root, "blobs", hash, "");
                let relative = path
                    .strip_prefix(root)
                    .context("blob path escaped CAS root")?;
                let components = relative
                    .components()
                    .map(|component| match component {
                        std::path::Component::Normal(value) => Ok(value.to_os_string()),
                        _ => anyhow::bail!("CAS blob path has unsafe component"),
                    })
                    .collect::<anyhow::Result<Vec<_>>>()?;
                let Some(mut directory) = lillux::PinnedDirectory::open(root)? else {
                    return Ok(None);
                };
                for component in &components[..components.len().saturating_sub(1)] {
                    let Some(child) = directory.open_child_directory(component)? else {
                        return Ok(None);
                    };
                    directory = child;
                }
                let Some(name) = components.last() else {
                    anyhow::bail!("CAS blob path is empty");
                };
                let Some(file) = directory.open_regular(name, false)? else {
                    return Ok(None);
                };
                let size = file.metadata()?.len();
                (file, size)
            }
            Self::Pinned(cas) => {
                let Some(opened) = cas.open_blob(hash)? else {
                    return Ok(None);
                };
                opened
            }
            Self::Memory { blobs, .. } => {
                let Some(bytes) = blobs.get(hash) else {
                    return Ok(None);
                };
                if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
                    anyhow::bail!("transport blob {hash} exceeds byte limit {max_bytes}");
                }
                let actual = lillux::sha256_hex(bytes);
                return Ok(Some((u64::try_from(bytes.len())?, actual)));
            }
        };
        if size > max_bytes {
            anyhow::bail!("CAS blob {hash} exceeds byte limit {max_bytes}");
        }
        let mut digest = Sha256::new();
        let mut total = 0_u64;
        let mut buffer = [0_u8; 128 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            total = total
                .checked_add(u64::try_from(read)?)
                .context("CAS blob byte count overflow")?;
            if total > max_bytes {
                anyhow::bail!("CAS blob {hash} exceeded byte limit while reading");
            }
            digest.update(&buffer[..read]);
        }
        if total != size {
            anyhow::bail!("CAS blob {hash} changed size while being verified");
        }
        Ok(Some((total, format!("{:x}", digest.finalize()))))
    }
}

fn collect_object_closure_from_source(
    cas: ClosureCas<'_>,
    roots: impl IntoIterator<Item = String>,
    limits: ObjectClosureLimits,
    check: &mut dyn FnMut() -> anyhow::Result<()>,
    verify_typed_objects: bool,
) -> anyhow::Result<ObjectClosureReport> {
    let mut report = ObjectClosureReport::default();
    let mut queue: VecDeque<(String, Option<String>, ExpectedObject)> = VecDeque::new();
    let mut loaded_identities = HashMap::<String, LoadedObjectIdentity>::new();
    let mut inspected_blobs = HashMap::<String, (u64, String)>::new();
    let mut history_edges = BTreeMap::<HistoryGraph, BTreeMap<String, BTreeSet<String>>>::new();
    let mut total_object_bytes = 0_u64;
    let mut total_blob_bytes = 0_u64;

    for root in roots {
        report.roots.push(root.clone());
        queue.push_back((root, None, ExpectedObject::Any));
    }

    while let Some((hash, referenced_by, expected)) = queue.pop_front() {
        check()?;
        if !is_canonical_hash(&hash) {
            report.malformed_objects.push(MalformedObject {
                hash,
                reason: "invalid object hash".to_string(),
            });
            continue;
        }

        if let Some(identity) = loaded_identities.get(&hash) {
            if let Err(reason) = expected.validate(identity) {
                report
                    .malformed_objects
                    .push(MalformedObject { hash, reason });
            }
            continue;
        }

        if !report.object_hashes.insert(hash.clone()) {
            continue;
        }

        if report.object_hashes.len() > limits.max_objects {
            anyhow::bail!(
                "object closure exceeds max_objects: {} > {}",
                report.object_hashes.len(),
                limits.max_objects
            );
        }

        let remaining_object_bytes = limits
            .max_total_object_bytes
            .checked_sub(total_object_bytes)
            .context("object closure object-byte accounting exceeded its admitted total")?;
        let content_limit = limits.max_object_bytes.min(remaining_object_bytes);
        let content = match cas.read_object(&hash, content_limit)? {
            Some(content) => content,
            None => {
                report.missing_objects.push(MissingDependency {
                    hash,
                    referenced_by,
                });
                continue;
            }
        };
        total_object_bytes = total_object_bytes
            .checked_add(
                u64::try_from(content.len()).context("object closure object size exceeds u64")?,
            )
            .context("object closure total object-byte count overflow")?;
        report.object_bytes_read = total_object_bytes;
        if total_object_bytes > limits.max_total_object_bytes {
            anyhow::bail!(
                "object closure exceeds max_total_object_bytes: {} > {}",
                total_object_bytes,
                limits.max_total_object_bytes
            );
        }
        let actual_hash = lillux::sha256_hex(&content);
        if actual_hash != hash {
            let reason = format!("object bytes hash mismatch: requested {hash}, got {actual_hash}");
            report
                .malformed_objects
                .push(MalformedObject { hash, reason });
            continue;
        }
        let value: Value = match serde_json::from_slice(&content) {
            Ok(value) => value,
            Err(err) => {
                report.malformed_objects.push(MalformedObject {
                    hash,
                    reason: format!("invalid JSON: {err}"),
                });
                continue;
            }
        };
        let canonical = match lillux::canonical_json(&value) {
            Ok(canonical) => canonical,
            Err(error) => {
                report.malformed_objects.push(MalformedObject {
                    hash,
                    reason: format!("object cannot be canonicalized: {error}"),
                });
                continue;
            }
        };
        if canonical.as_bytes() != content.as_slice() {
            report.malformed_objects.push(MalformedObject {
                hash,
                reason: "object is not stored as canonical JSON bytes".to_string(),
            });
            continue;
        }

        let decoded = match contracts::decode(&value) {
            Ok(Some(decoded)) => decoded,
            Ok(None) => {
                let kind = value
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("<missing>")
                    .to_string();
                report
                    .unsupported_objects
                    .push(UnsupportedObjectKind { hash, kind });
                continue;
            }
            Err(error) => {
                if let Some(mismatch) = error.chain().find_map(|cause| {
                    cause
                        .downcast_ref::<crate::objects::IncompatibleCurrentObjectSchema>()
                        .cloned()
                }) {
                    report.incompatible_current_schemas.push(mismatch);
                }
                report.malformed_objects.push(MalformedObject {
                    hash,
                    reason: format!("{error:#}"),
                });
                continue;
            }
        };

        let kind = value
            .get("kind")
            .and_then(Value::as_str)
            .expect("validate_current_object requires a string kind")
            .to_string();
        let identity = LoadedObjectIdentity {
            item_ref: (kind == "item_source").then(|| {
                value
                    .get("item_ref")
                    .and_then(Value::as_str)
                    .expect("validated item_source has item_ref")
                    .to_string()
            }),
            kind,
        };
        loaded_identities.insert(hash.clone(), identity.clone());
        if let Err(reason) = expected.validate(&identity) {
            report
                .malformed_objects
                .push(MalformedObject { hash, reason });
            continue;
        }

        if verify_typed_objects {
            match identity.kind.as_str() {
                "chain_state" => {
                    let state: crate::ChainState = serde_json::from_value(value.clone())
                        .with_context(|| format!("decode chain_state {hash}"))?;
                    state.validate()?;
                }
                "thread_snapshot" => {
                    crate::objects::ThreadSnapshot::from_current_value(value.clone())
                        .with_context(|| format!("decode current thread_snapshot {hash}"))?;
                }
                "thread_event" => {
                    let event: crate::objects::ThreadEvent = serde_json::from_value(value.clone())
                        .with_context(|| format!("decode thread_event {hash}"))?;
                    event.validate()?;
                }
                _ => {}
            }
        }

        let object_edges = decoded.object_edges;
        report.object_reference_count = report
            .object_reference_count
            .checked_add(object_edges.len())
            .context("object closure reference count overflow")?;

        let link_count = object_edges
            .len()
            .checked_add(decoded.blob_hashes.len())
            .and_then(|count| count.checked_add(decoded.large_object_hashes.len()))
            .context("object closure link count overflow")?;
        if link_count > limits.max_links_per_object {
            anyhow::bail!(
                "object {hash} exceeds max_links_per_object: {} > {}",
                link_count,
                limits.max_links_per_object
            );
        }

        for edge in object_edges {
            if let Some(graph) = edge.history_graph {
                history_edges
                    .entry(graph)
                    .or_default()
                    .entry(hash.clone())
                    .or_default()
                    .insert(edge.hash.clone());
            }
            queue.push_back((edge.hash, Some(hash.clone()), edge.expected));
        }
        for large_object in decoded.large_object_hashes {
            if !is_canonical_hash(&large_object) {
                report.malformed_objects.push(MalformedObject {
                    hash: hash.clone(),
                    reason: format!("invalid large-object hash: {large_object}"),
                });
                continue;
            }
            report.large_object_hashes.insert(large_object);
        }
        let declared_blob_size = match identity.kind.as_str() {
            "project_file" => Some((
                "project_file",
                crate::objects::ProjectFile::from_value(&value)
                    .map_err(|error| anyhow::anyhow!(error))?
                    .size,
            )),
            crate::objects::THREAD_ATTACHMENT_KIND => Some((
                crate::objects::THREAD_ATTACHMENT_KIND,
                crate::objects::ThreadAttachment::from_value(&value)
                    .map_err(|error| anyhow::anyhow!(error))?
                    .byte_length,
            )),
            _ => None,
        };
        for blob in decoded.blob_hashes {
            check()?;
            if is_canonical_hash(&blob) {
                let remaining_blob_bytes = limits
                    .max_total_blob_bytes
                    .checked_sub(total_blob_bytes)
                    .context("object closure blob-byte accounting exceeded its admitted total")?;
                let inspected = if let Some(observed) = inspected_blobs.get(&blob) {
                    Some(observed.clone())
                } else {
                    let observed = cas
                        .inspect_blob(&blob, limits.max_blob_bytes.min(remaining_blob_bytes))
                        .with_context(|| {
                            format!(
                                "enforce max_blob_bytes={} for referenced blob {blob}",
                                limits.max_blob_bytes
                            )
                        })?;
                    if let Some(observed) = observed.as_ref() {
                        inspected_blobs.insert(blob.clone(), observed.clone());
                    }
                    observed
                };
                match inspected {
                    Some((actual_size, actual_hash)) => {
                        if let Some((declaring_kind, expected_size)) = declared_blob_size
                            && actual_size != expected_size
                        {
                            report.malformed_objects.push(MalformedObject {
                                hash: hash.clone(),
                                reason: format!(
                                    "{declaring_kind} declares size {expected_size}, but blob {blob} has size {actual_size}"
                                ),
                            });
                            continue;
                        }
                        if !report.blob_hashes.contains(&blob) {
                            if report.blob_hashes.len() + 1 > limits.max_blobs {
                                anyhow::bail!(
                                    "object closure exceeds max_blobs: {} > {}",
                                    report.blob_hashes.len() + 1,
                                    limits.max_blobs
                                );
                            }
                            total_blob_bytes = total_blob_bytes
                                .checked_add(actual_size)
                                .context("object closure total blob-byte count overflow")?;
                            report.blob_bytes_verified = total_blob_bytes;
                            if total_blob_bytes > limits.max_total_blob_bytes {
                                anyhow::bail!(
                                    "object closure exceeds max_total_blob_bytes: {} > {}",
                                    total_blob_bytes,
                                    limits.max_total_blob_bytes
                                );
                            }
                        }
                        if actual_hash != blob {
                            report.malformed_objects.push(MalformedObject {
                                hash: hash.clone(),
                                reason: format!(
                                    "referenced blob {blob} bytes hash to {actual_hash}"
                                ),
                            });
                            continue;
                        }
                    }
                    None => {
                        report.missing_blobs.push(MissingDependency {
                            hash: blob,
                            referenced_by: Some(hash.clone()),
                        });
                        continue;
                    }
                }
                report.blob_hashes.insert(blob);
            } else {
                report.malformed_objects.push(MalformedObject {
                    hash: hash.clone(),
                    reason: format!("invalid blob hash: {blob}"),
                });
            }
        }
    }

    for (graph, edges) in history_edges {
        if let Some(hash) = cyclic_graph_member(&edges) {
            report.malformed_objects.push(MalformedObject {
                hash,
                reason: format!("{} contains a cycle", graph.label()),
            });
        }
    }

    report.missing_objects.sort_by(|a, b| a.hash.cmp(&b.hash));
    report.missing_blobs.sort_by(|a, b| a.hash.cmp(&b.hash));
    report
        .malformed_objects
        .sort_by(|a, b| (&a.hash, &a.reason).cmp(&(&b.hash, &b.reason)));
    report.malformed_objects.dedup();
    report
        .unsupported_objects
        .sort_by(|a, b| a.hash.cmp(&b.hash));
    Ok(report)
}

fn cyclic_graph_member(edges: &BTreeMap<String, BTreeSet<String>>) -> Option<String> {
    let mut nodes = BTreeSet::new();
    for (source, targets) in edges {
        nodes.insert(source.clone());
        nodes.extend(targets.iter().cloned());
    }
    let mut incoming = nodes
        .iter()
        .cloned()
        .map(|node| (node, 0usize))
        .collect::<BTreeMap<_, _>>();
    for targets in edges.values() {
        for target in targets {
            *incoming
                .get_mut(target)
                .expect("all history targets were inserted") += 1;
        }
    }
    let mut ready = incoming
        .iter()
        .filter_map(|(node, count)| (*count == 0).then_some(node.clone()))
        .collect::<BTreeSet<_>>();
    let mut visited = 0usize;
    while let Some(node) = ready.pop_first() {
        visited += 1;
        if let Some(targets) = edges.get(&node) {
            for target in targets {
                let count = incoming
                    .get_mut(target)
                    .expect("all history targets have an incoming count");
                *count -= 1;
                if *count == 0 {
                    ready.insert(target.clone());
                }
            }
        }
    }
    if visited == nodes.len() {
        None
    } else {
        incoming
            .into_iter()
            .find_map(|(node, count)| (count > 0).then_some(node))
    }
}

#[cfg(test)]
fn typed_object_edges(value: &Value) -> Result<Vec<ObjectEdge>, String> {
    Ok(contracts::links(value)?
        .map(|links| links.object_edges)
        .unwrap_or_default())
}
fn push_required_object_edge(
    value: &Value,
    field: &str,
    expected: ExpectedObject,
    history_graph: Option<HistoryGraph>,
    out: &mut Vec<ObjectEdge>,
) -> Result<(), String> {
    let hash = value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing required hash field {field}"))?;
    push_typed_hash(hash, expected, history_graph, out)
}

fn push_optional_object_edge(
    value: &Value,
    field: &str,
    expected: ExpectedObject,
    history_graph: Option<HistoryGraph>,
    out: &mut Vec<ObjectEdge>,
) -> Result<(), String> {
    match value.get(field) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(hash)) => push_typed_hash(hash, expected, history_graph, out),
        Some(_) => Err(format!(
            "optional hash field {field} is not a string or null"
        )),
    }
}

fn push_typed_hash(
    hash: &str,
    expected: ExpectedObject,
    history_graph: Option<HistoryGraph>,
    out: &mut Vec<ObjectEdge>,
) -> Result<(), String> {
    if !is_canonical_hash(hash) {
        return Err(format!("invalid hash: {hash}"));
    }
    out.push(ObjectEdge {
        hash: hash.to_string(),
        expected,
        history_graph,
    });
    Ok(())
}

/// Validate one current CAS object using the same typed wire model and
/// invariant checks as its authoritative reader. Link extraction alone is not
/// validation: it must not make an old-schema or partially typed object a GC
/// root merely because a few hash-shaped fields can be found.
#[cfg(test)]
fn validate_current_object(value: &Value) -> anyhow::Result<()> {
    contracts::decode(value).map(|_| ())
}
/// Extract schema-defined links from one CAS object value.
pub fn object_links(value: &Value) -> Result<ObjectLinks, String> {
    let kind = value
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing object kind".to_string())?;
    let Some(decoded) = contracts::links(value)? else {
        return Ok(ObjectLinks {
            unsupported_kind: Some(kind.to_string()),
            ..ObjectLinks::default()
        });
    };
    let mut object_hashes = decoded
        .object_edges
        .into_iter()
        .map(|edge| edge.hash)
        .collect::<Vec<_>>();
    object_hashes.sort();
    object_hashes.dedup();
    Ok(ObjectLinks {
        object_hashes,
        blob_hashes: decoded.blob_hashes,
        large_object_hashes: decoded.large_object_hashes,
        unsupported_kind: None,
    })
}

/// Return the exact number of schema-defined outgoing links in one current
/// object. Unlike [`object_links`], this deliberately does not deduplicate
/// repeated object edges: closure admission charges the authored edge count,
/// and callers validating a supplemental object must apply the same limit as
/// the authoritative collector.
pub fn object_link_count(value: &Value) -> Result<Option<usize>, String> {
    let kind = value
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing object kind".to_string())?;
    let Some(decoded) = contracts::links(value)? else {
        let _ = kind;
        return Ok(None);
    };
    Ok(Some(
        decoded
            .object_edges
            .len()
            .saturating_add(decoded.blob_hashes.len())
            .saturating_add(decoded.large_object_hashes.len()),
    ))
}
/// Manifest hashes for every external realization sealed into one capsule.
///
/// This parses the one reserved durable slot using the shared wire type. A
/// shape probe over arbitrary derived values would let unrelated data create
/// false CAS edges and would make GC semantics depend on field-name
/// coincidence.
fn external_realization_manifest_hashes(capsule: &Value) -> Result<Vec<String>, String> {
    let Some(derived) = capsule
        .get("exact_program")
        .and_then(|program| program.get("resolution_output"))
        .and_then(|resolution| resolution.get("composed"))
        .and_then(|composed| composed.get("derived"))
        .and_then(Value::as_object)
    else {
        return Ok(Vec::new());
    };

    let Some(value) = derived.get(crate::objects::EXTERNAL_REALIZATIONS_DERIVED_KEY) else {
        return Ok(Vec::new());
    };
    crate::objects::ExternalContentRealizationSet::from_value(value)
        .map(|set| set.manifest_hashes())
        .map_err(|error| format!("invalid external realization set: {error}"))
}

fn persistent_session_external_realization_manifest_hashes(
    capsule: &Value,
) -> Result<Vec<String>, String> {
    let Some(derived) = capsule
        .get("exact_program")
        .and_then(|program| program.get("resolution_output"))
        .and_then(|resolution| resolution.get("composed"))
        .and_then(|composed| composed.get("derived"))
        .and_then(Value::as_object)
    else {
        return Ok(Vec::new());
    };
    let Some(value) = derived.get(crate::objects::EXTERNAL_REALIZATIONS_DERIVED_KEY) else {
        return Ok(Vec::new());
    };
    crate::objects::ExternalContentRealizationSet::from_value(value)
        .map(|set| set.manifest_hashes())
        .map_err(|error| format!("invalid persistent-session external realization set: {error}"))
}

fn retained_resolution_external_realization_manifest_hashes(
    resolution: &Value,
) -> Result<Vec<String>, String> {
    let Some(value) = resolution
        .get("composed")
        .and_then(|composed| composed.get("derived"))
        .and_then(|derived| derived.get(crate::objects::EXTERNAL_REALIZATIONS_DERIVED_KEY))
    else {
        return Ok(Vec::new());
    };
    crate::objects::ExternalContentRealizationSet::from_value(value)
        .map(|set| set.manifest_hashes())
        .map_err(|error| format!("invalid content-dependency external realization set: {error}"))
}

/// Owning proofs from the one typed engine-reserved product-selection slot.
/// Product/qualification testimony's historical hashes are deliberately not
/// scanned: only the named attestation objects below are admitted dependencies.
fn retained_resolution_product_proof_hashes(resolution: &Value) -> Result<Vec<String>, String> {
    use crate::external_content::products::composition::EXTERNAL_PRODUCT_SELECTIONS_DERIVED_KEY;
    let Some(derived) = resolution
        .get("composed")
        .and_then(|composed| composed.get("derived"))
    else {
        return Ok(Vec::new());
    };
    let derived = derived
        .as_object()
        .ok_or_else(|| "retained resolution derived must be an object".to_owned())?;
    let Some(value) = derived.get(EXTERNAL_PRODUCT_SELECTIONS_DERIVED_KEY) else {
        return Ok(Vec::new());
    };
    retained_product_selection_proof_hashes(value)
}

fn retained_product_selection_proof_hashes(value: &Value) -> Result<Vec<String>, String> {
    use crate::external_content::products::composition::{
        MAX_RESOLVED_PRODUCT_SELECTIONS_BYTES, ResolvedExternalProductSelections,
    };
    if lillux::canonical_json(value)
        .map_err(|error| error.to_string())?
        .len()
        > MAX_RESOLVED_PRODUCT_SELECTIONS_BYTES
    {
        return Err("invalid retained product selections: bounded contract exceeded".to_owned());
    }
    let selections: ResolvedExternalProductSelections = serde_json::from_value(value.clone())
        .map_err(|error| format!("invalid retained product selections: {error}"))?;
    selections
        .validate()
        .map_err(|error| format!("invalid retained product selections: {error}"))?;
    let mut hashes = BTreeSet::new();
    for (_, selection) in selections.iter() {
        hashes.insert(selection.witness_hash.clone());
        if let crate::external_content::products::transfer::ProductWitnessSource::Received {
            acceptance_hash,
        } = &selection.witness_source
        {
            hashes.insert(acceptance_hash.clone());
        }
        if let Some(qualification) = &selection.qualification {
            hashes.insert(qualification.attestation_hash.clone());
        }
    }
    Ok(hashes.into_iter().collect())
}

fn push_required_hash(value: &Value, field: &str, out: &mut Vec<String>) -> Result<(), String> {
    let hash = value
        .get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("missing required hash field {field}"))?;
    push_hash(hash, out)
}

fn push_optional_hash(value: &Value, field: &str, out: &mut Vec<String>) -> Result<(), String> {
    match value.get(field) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(hash)) => push_hash(hash, out),
        Some(_) => Err(format!(
            "optional hash field {field} is not a string or null"
        )),
    }
}

fn push_hash(hash: &str, out: &mut Vec<String>) -> Result<(), String> {
    if !is_canonical_hash(hash) {
        return Err(format!("invalid hash: {hash}"));
    }
    out.push(hash.to_string());
    Ok(())
}

fn is_canonical_hash(hash: &str) -> bool {
    lillux::valid_hash(hash) && !hash.bytes().any(|b| b.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use serde_json::json;

    fn test_event_contract(selector: &'static str) -> EventPayloadContractRegistration {
        EventPayloadContractRegistration {
            event_type: selector,
            validate: |event| {
                if event["payload"]["owner"] != event["thread_id"] {
                    anyhow::bail!("payload owner differs from emitting thread");
                }
                Ok(())
            },
            links: |event| {
                Ok(RegisteredObjectLinks {
                    object_edges: vec![RegisteredObjectEdge {
                        hash: event["payload"]["evidence"]
                            .as_str()
                            .ok_or("missing evidence")?
                            .to_owned(),
                        expected: RegisteredObjectExpectation::Kind("thread_event"),
                    }],
                    ..Default::default()
                })
            },
        }
    }

    #[test]
    fn event_registration_is_exact_reserved_and_fail_closed_without_installation() {
        assert!(event_contract_in(None, "contract.test.v1").is_err());
        assert!(event_contract_in(None, "contract..v1").is_err());
        assert!(event_contract_in(None, "ordinary_event").unwrap().is_none());
        for selector in [
            "ordinary_event",
            "contract.",
            "contract.Test.v1",
            "contract.test-v1",
        ] {
            assert!(validate_event_registrations(vec![test_event_contract(selector)]).is_err());
        }
        assert!(
            validate_event_registrations(vec![
                test_event_contract("contract.test.v1"),
                test_event_contract("contract.test.v1")
            ])
            .is_err()
        );
        let table =
            validate_event_registrations(vec![test_event_contract("contract.test.v1")]).unwrap();
        assert!(event_contract_in(Some(&table), "contract.test.v2").is_err());
        assert!(
            event_contract_in(Some(&table), "contract.test.v1")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn event_links_validate_envelope_owner_and_canonical_typed_evidence() {
        let table =
            validate_event_registrations(vec![test_event_contract("contract.test.v1")]).unwrap();
        let mut event = json!({
            "kind":"thread_event", "schema":crate::objects::SCHEMA_VERSION,
            "chain_root_id":"T-one", "chain_seq":1, "thread_id":"T-one", "thread_seq":1,
            "event_type":"contract.test.v1", "durability":"journal",
            "ts":"2026-10-05T00:00:00Z", "prev_chain_event_hash":null,
            "prev_thread_event_hash":null, "payload":{"owner":"T-one","evidence":h("ab")}
        });
        let links = registered_event_links_in(Some(&table), &event)
            .unwrap()
            .unwrap();
        assert_eq!(links.object_edges.len(), 1);
        assert_eq!(
            links.object_edges[0].expected,
            ExpectedObject::Kind("thread_event")
        );
        event["payload"]["owner"] = json!("T-other");
        assert!(registered_event_links_in(Some(&table), &event).is_err());
        event["payload"]["owner"] = json!("T-one");
        event["payload"]["evidence"] = json!("not-a-hash");
        assert!(registered_event_links_in(Some(&table), &event).is_err());
        event["payload"]["evidence"] = json!(h("ab"));
        event["thread_id"] = json!("");
        assert!(registered_event_links_in(Some(&table), &event).is_err());
    }

    fn h(byte: &str) -> String {
        byte.repeat(32)
    }

    fn write_object(cas_root: &Path, value: &Value) -> String {
        let canonical = lillux::canonical_json(value).unwrap();
        let hash = lillux::sha256_hex(canonical.as_bytes());
        let path = lillux::shard_path(cas_root, "objects", &hash, ".json");
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        lillux::atomic_write(&path, canonical.as_bytes()).unwrap();
        hash
    }

    fn write_blob(cas_root: &Path, data: &[u8]) -> String {
        let hash = lillux::sha256_hex(data);
        let path = lillux::shard_path(cas_root, "blobs", &hash, "");
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        lillux::atomic_write(&path, data).unwrap();
        hash
    }

    fn write_raw_object_at(cas_root: &Path, hash: &str, bytes: &[u8]) {
        let path = lillux::shard_path(cas_root, "objects", hash, ".json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        lillux::atomic_write(&path, bytes).unwrap();
    }

    #[test]
    fn project_snapshot_reaches_manifest_item_and_blob() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let blob_hash = write_blob(&cas_root, b"hello closure");
        let file = write_object(
            &cas_root,
            &crate::objects::ProjectFile {
                blob_hash: blob_hash.clone(),
                size: b"hello closure".len() as u64,
                normalized_mode: 0o644,
            }
            .to_value(),
        );
        let tree = write_object(
            &cas_root,
            &crate::objects::ProjectTree {
                files: BTreeMap::from([(".ryeos/directives/test/example.md".to_string(), file)]),
            }
            .to_value(),
        );
        let policy = write_object(
            &cas_root,
            &crate::objects::ProjectSnapshotPolicy::new(
                crate::project_sync::ProjectSyncScope::FullProject,
                Vec::new(),
                Vec::new(),
                BTreeMap::new(),
            )
            .unwrap()
            .to_value(),
        );
        let snapshot = write_object(
            &cas_root,
            &json!({
                "kind": "project_snapshot",
                "schema": crate::objects::ProjectSnapshot::SCHEMA,
                "project_tree_hash": tree,
                "effective_policy_hash": policy,
                "message": null,
                "parent_hashes": [],
                "created_at": "2026-05-29T00:00:00Z",
                "source": "test", "restored_from": null, }),
        );

        let report = collect_object_closure(&cas_root, [snapshot]).unwrap();
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.object_hashes.len(), 4);
        assert!(report.blob_hashes.contains(&blob_hash));
    }

    fn thread_event_naming(cas_root: &Path, refs: &[String]) -> String {
        write_object(
            cas_root,
            &json!({
                "schema": 1,
                "kind": "thread_event",
                "chain_root_id": "chain",
                "chain_seq": 1,
                "thread_id": "thread",
                "thread_seq": 1,
                "event_type": "cognition_frame",
                "durability": "durable",
                "ts": "2026-01-01T00:00:00Z",
                "prev_chain_event_hash": null,
                "prev_thread_event_hash": null,
                "payload": {"attachment_refs": refs},
            }),
        )
    }

    #[test]
    fn thread_event_reaches_its_attachment_object_and_blob() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let blob_hash = write_blob(&cas_root, b"inventory");
        let attachment = write_object(
            &cas_root,
            &crate::objects::ThreadAttachment {
                media_type: "application/json".to_owned(),
                byte_length: b"inventory".len() as u64,
                blob_hash: blob_hash.clone(),
            }
            .to_value(),
        );
        let event = thread_event_naming(&cas_root, std::slice::from_ref(&attachment));
        let report = collect_object_closure(&cas_root, [event.clone()]).unwrap();
        assert!(report.is_complete(), "{report:?}");
        assert!(report.object_hashes.contains(&attachment));
        assert!(report.blob_hashes.contains(&blob_hash));
    }

    #[test]
    fn thread_attachment_with_a_wrong_declared_length_is_malformed() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let blob_hash = write_blob(&cas_root, b"inventory");
        let attachment = write_object(
            &cas_root,
            &crate::objects::ThreadAttachment {
                media_type: "application/json".to_owned(),
                byte_length: 3,
                blob_hash,
            }
            .to_value(),
        );
        let event = thread_event_naming(&cas_root, &[attachment]);
        let report = collect_object_closure(&cas_root, [event]).unwrap();
        assert!(!report.is_complete(), "{report:?}");
        assert!(
            report
                .malformed_objects
                .iter()
                .any(|object| object.reason.contains("thread_attachment declares size 3"))
        );
    }

    #[test]
    fn thread_event_naming_a_missing_attachment_is_incomplete() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let event = thread_event_naming(&cas_root, &[h("ee")]);
        let report = collect_object_closure(&cas_root, [event]).unwrap();
        assert!(!report.is_complete(), "{report:?}");
    }

    fn job_attested_event_naming(cas_root: &Path, attestation_hash: &str) -> String {
        write_object(
            cas_root,
            &json!({
                "schema": 1,
                "kind": "thread_event",
                "chain_root_id": "chain",
                "chain_seq": 2,
                "thread_id": "thread",
                "thread_seq": 2,
                "event_type": "job_attested",
                "durability": "durable",
                "ts": "2026-01-01T00:00:00Z",
                "prev_chain_event_hash": null,
                "prev_thread_event_hash": null,
                "payload": {"attestation_hash": attestation_hash},
            }),
        )
    }

    #[test]
    fn a_job_attested_event_keeps_its_attestation_in_the_closure() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let attestation = crate::job_attestation::sign_job_attestation(
            &crate::signer::TestSigner::new(),
            &crate::job_attestation::JobEvidence {
                thread_id: "thread".to_owned(),
                chain_root_id: "chain".to_owned(),
                item_ref: "directive:test/hello".to_owned(),
                requested_by: None,
                backend_kind: crate::objects::ExecutionLaunchDriver::ManagedRuntime,
                admitted_launch_capsule_hash: h("cc"),
                node_policy_generation_digest: format!("sha256:{}", h("dd")),
            },
            "2026-01-01T00:00:00Z".to_owned(),
        )
        .unwrap();
        let attestation = write_object(&cas_root, &attestation.to_value());
        let event = job_attested_event_naming(&cas_root, &attestation);
        let report = collect_object_closure(&cas_root, [event]).unwrap();
        assert!(report.object_hashes.contains(&attestation), "{report:?}");
        assert!(
            report
                .malformed_objects
                .iter()
                .all(|object| object.hash != attestation),
            "{report:?}"
        );
    }

    #[test]
    fn a_job_attested_event_naming_another_kind_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let blob_hash = write_blob(&cas_root, b"inventory");
        let attachment = write_object(
            &cas_root,
            &crate::objects::ThreadAttachment {
                media_type: "application/json".to_owned(),
                byte_length: b"inventory".len() as u64,
                blob_hash,
            }
            .to_value(),
        );
        let event = job_attested_event_naming(&cas_root, &attachment);
        let report = collect_object_closure(&cas_root, [event]).unwrap();
        assert!(!report.is_complete(), "{report:?}");
    }

    #[test]
    fn a_job_attested_event_naming_no_attestation_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let event = write_object(
            &cas_root,
            &json!({
                "schema": 1,
                "kind": "thread_event",
                "chain_root_id": "chain",
                "chain_seq": 2,
                "thread_id": "thread",
                "thread_seq": 2,
                "event_type": "job_attested",
                "durability": "durable",
                "ts": "2026-01-01T00:00:00Z",
                "prev_chain_event_hash": null,
                "prev_thread_event_hash": null,
                "payload": {},
            }),
        );
        let report = collect_object_closure(&cas_root, [event]).unwrap();
        assert!(!report.is_complete(), "{report:?}");
    }

    #[test]
    fn missing_blob_makes_closure_incomplete() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let blob_hash = h("cd");
        let item = write_object(
            &cas_root,
            &json!({
                "kind": "item_source",
                "item_ref": ".ryeos/directives/test/example.md",
                "content_blob_hash": blob_hash,
                "integrity": "none",
                "signature_info": null,
                "mode": null
            }),
        );

        let report = collect_object_closure(&cas_root, [item]).unwrap();
        assert!(!report.is_complete());
        assert_eq!(report.missing_blobs.len(), 1);
        assert_eq!(report.missing_blobs[0].hash, blob_hash);
    }

    #[test]
    fn closure_rejects_wrong_object_hash_and_noncanonical_json_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let value = json!({
            "kind": "source_manifest",
            "item_source_hashes": {}
        });
        let canonical = lillux::canonical_json(&value).unwrap();

        let wrong_hash = h("12");
        write_raw_object_at(&cas_root, &wrong_hash, canonical.as_bytes());
        let wrong = collect_object_closure(&cas_root, [wrong_hash]).unwrap();
        assert!(!wrong.is_complete());
        assert!(
            wrong.malformed_objects[0]
                .reason
                .contains("object bytes hash mismatch")
        );

        let pretty = serde_json::to_vec_pretty(&value).unwrap();
        let pretty_hash = lillux::sha256_hex(&pretty);
        write_raw_object_at(&cas_root, &pretty_hash, &pretty);
        let noncanonical = collect_object_closure(&cas_root, [pretty_hash]).unwrap();
        assert!(!noncanonical.is_complete());
        assert!(
            noncanonical.malformed_objects[0]
                .reason
                .contains("canonical JSON")
        );
    }

    #[test]
    fn closure_rejects_blob_bytes_stored_under_another_hash() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let declared_blob = h("34");
        let blob_path = lillux::shard_path(&cas_root, "blobs", &declared_blob, "");
        std::fs::create_dir_all(blob_path.parent().unwrap()).unwrap();
        lillux::atomic_write(&blob_path, b"different bytes").unwrap();
        let item = write_object(
            &cas_root,
            &json!({
                "kind": "item_source",
                "item_ref": ".ryeos/directives/test/example.md",
                "content_blob_hash": declared_blob,
                "integrity": "none",
                "signature_info": null,
                "mode": null
            }),
        );

        let report = collect_object_closure(&cas_root, [item]).unwrap();
        assert!(!report.is_complete());
        assert!(report.malformed_objects[0].reason.contains("bytes hash to"));
    }

    #[test]
    fn source_manifest_key_must_match_embedded_item_ref() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let item = write_object(
            &cas_root,
            &json!({
                "kind": "item_source",
                "item_ref": ".ryeos/directives/test/actual.md",
                "content_blob_hash": h("ab"),
                "integrity": "none",
                "signature_info": null,
                "mode": null
            }),
        );
        let manifest = write_object(
            &cas_root,
            &json!({
                "kind": "source_manifest",
                "item_source_hashes": { ".ryeos/directives/test/declared.md": item }
            }),
        );

        let report = collect_object_closure(&cas_root, [manifest]).unwrap();
        assert!(!report.is_complete());
        assert!(
            report
                .malformed_objects
                .iter()
                .any(|object| object.reason.contains("does not match embedded"))
        );
    }

    #[test]
    fn schema_history_graphs_reject_cycles() {
        let edges = BTreeMap::from([
            ("a".to_string(), BTreeSet::from(["b".to_string()])),
            ("b".to_string(), BTreeSet::from(["a".to_string()])),
        ]);
        assert!(cyclic_graph_member(&edges).is_some());

        let dag = BTreeMap::from([
            ("a".to_string(), BTreeSet::from(["b".to_string()])),
            ("b".to_string(), BTreeSet::from(["c".to_string()])),
        ]);
        assert!(cyclic_graph_member(&dag).is_none());
    }

    #[test]
    fn closure_rejects_old_or_structurally_incomplete_current_kinds() {
        for value in [
            json!({"kind": "attestation", "schema": 0}),
            json!({"kind": "chain_state", "schema": 1}),
            json!({"kind": "thread_snapshot", "schema": 4}),
            json!({"kind": "thread_event", "schema": 1}),
            json!({"kind": "bundle_event", "schema": 1}),
            json!({
                "kind": "project_snapshot",
                "schema": crate::objects::ProjectSnapshot::FIRST_HISTORY_SCHEMA - 1,
                "project_tree_hash": h("11"),
                "effective_policy_hash": h("12"),
                "message": null,
                "parent_hashes": [],
                "created_at": "2026-07-14T00:00:00Z",
                "source": "manual_push", "restored_from": null, }),
            json!({"kind": "source_manifest"}),
            json!({"kind": "item_source"}),
            json!({"kind": crate::objects::GUEST_RUNTIME_MATERIALIZATION_SOURCE_KIND}),
            json!({"kind": crate::objects::GUEST_RUNTIME_MATERIALIZATION_SUBJECT_KIND}),
        ] {
            assert!(
                validate_current_object(&value).is_err(),
                "current kind must pass its complete typed validator: {value}"
            );
        }
        // A head of the superseded layout is kept history: closure walks it for
        // its links, while every launch reader refuses it.
        let superseded = json!({
            "kind": "project_snapshot",
            "schema": crate::objects::ProjectSnapshot::SUPERSEDED_LAYOUT_SCHEMA,
            "project_tree_hash": h("11"),
            "effective_policy_hash": h("12"),
            "message": null,
            "parent_hashes": [],
            "created_at": "2026-07-14T00:00:00Z",
            "source": "manual_push", "restored_from": null, });
        assert!(validate_current_object(&superseded).is_ok());
        assert!(crate::objects::ProjectSnapshot::from_value(&superseded).is_err());
    }

    #[test]
    fn chain_state_reaches_top_level_last_event_hash() {
        let event_hash = h("ef");
        let links = object_links(&json!({
            "kind": "chain_state",
            "schema": 1,
            "chain_root_id": "T-root",
            "prev_chain_state_hash": null,
            "last_event_hash": event_hash,
            "last_chain_seq": 1,
            "updated_at": "2026-05-29T00:00:00Z",
            "threads": {
                "T-root": {
                    "snapshot_hash": h("ab"),
                    "last_event_hash": null,
                    "last_thread_seq": 0,
                    "status": "running"
                }
            }
        }))
        .unwrap();
        assert!(links.object_hashes.contains(&event_hash));
    }

    #[test]
    fn state_anchor_event_reaches_manifest_and_manifest_reaches_every_blob() {
        let manifest_hash = h("ac");
        let event = json!({
            "kind": "thread_event",
            "event_type": "milestone",
            "prev_chain_event_hash": null,
            "prev_thread_event_hash": null,
            "payload": {
                "kind": "state_anchor",
                "payload": {
                    "schema_version": 3,
                    "label": "checkpoint",
                    "state_digest": format!("sha256:{manifest_hash}"),
                    "manifest_ref": format!("cas:{manifest_hash}"),
                    "runtime": {},
                    "metadata": {}
                },
                "subject": {
                    "kind": "graph",
                    "graph_run_id": "G-test",
                    "definition_ref": "graph:test/solve",
                    "effective_definition_digest": h("de"),
                    "node": "solve",
                    "step": 3
                }
            }
        });
        let edges = typed_object_edges(&event).unwrap();
        assert!(edges.iter().any(|edge| {
            edge.hash == manifest_hash && edge.expected == ExpectedObject::Kind("state_manifest")
        }));
        let mut predecessor = event;
        predecessor["payload"]["payload"]["schema_version"] = json!(1);
        assert!(
            typed_object_edges(&predecessor)
                .unwrap_err()
                .contains("current contract")
        );

        let restore_hash = h("bd");
        let input_hash = h("ce");
        let links = object_links(&json!({
            "kind": "state_manifest",
            "schema": 1,
            "contract": "domain.restore.v1",
            "publisher_chain_root_id": "T-root",
            "publisher_thread_id": "T-root",
            "restore": {
                "name": "restore",
                "media_type": "application/json",
                "blob_hash": restore_hash,
                "size_bytes": 1
            },
            "objects": [{
                "name": "engine",
                "media_type": "application/octet-stream",
                "blob_hash": input_hash,
                "size_bytes": 1
            }]
        }))
        .unwrap();
        assert_eq!(links.blob_hashes, vec![restore_hash, input_hash]);
    }

    #[test]
    fn admitted_direct_execution_closure_reaches_executable_blob() {
        let executable_blob_hash = h("de");
        let links = object_links(&json!({
            "kind": "admitted_launch_capsule",
            "execution_realization_hash": h("99"),
            "project_authority": {"kind": "projectless", "environment": {"kind": "none"}},
            "execution_closure": {
                "driver": "direct_item_executor",
                "execution_plan": {},
                "protocol_descriptor_document": "# signed",
                "command": {
                    "authority": "content_addressed",
                    "executable_blob_hash": executable_blob_hash
                }
            }
        }))
        .unwrap();
        assert_eq!(links.blob_hashes, vec![executable_blob_hash]);
    }

    #[test]
    fn admitted_pinned_cow_capsule_reaches_base_and_operational_generations() {
        let base_snapshot_hash = h("ba");
        let operational_snapshot_hash = h("cd");
        let links = object_links(&json!({
            "kind": "admitted_launch_capsule",
            "execution_realization_hash": h("99"),
            "project_authority": {
                "kind": "pinned_generation",
                "base_snapshot_hash": base_snapshot_hash,
                "snapshot_hash": operational_snapshot_hash
            },
            "execution_closure": {
                "driver": "direct_item_executor",
                "execution_plan": {},
                "protocol_descriptor_document": "# signed",
                "command": {
                    "authority": {
                        "executable_identity": {
                            "blob_hash": h("de")
                        }
                    }
                }
            }
        }))
        .unwrap();
        assert!(links.object_hashes.contains(&base_snapshot_hash));
        assert!(links.object_hashes.contains(&operational_snapshot_hash));
    }

    #[test]
    fn admitted_managed_execution_closure_reaches_executor_blob() {
        let executor_blob_hash = h("ce");
        let links = object_links(&json!({
            "kind": "admitted_launch_capsule",
            "execution_realization_hash": h("99"),
            "project_authority": {"kind": "projectless", "environment": {"kind": "none"}},
            "execution_closure": {
                "driver": "managed_runtime",
                "prepared_runtime_launch": {},
                "runtime_descriptor_document": "# signed",
                "protocol_descriptor_document": "# signed",
                "executor_blob_hash": executor_blob_hash
            }
        }))
        .unwrap();
        assert_eq!(links.blob_hashes, vec![executor_blob_hash]);
    }

    #[test]
    fn missing_and_unsupported_objects_are_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let unsupported = write_object(&cas_root, &json!({ "kind": "future_kind" }));
        let missing = h("12");

        let report = collect_object_closure(&cas_root, [unsupported, missing.clone()]).unwrap();
        assert_eq!(report.unsupported_objects.len(), 1);
        assert_eq!(report.missing_objects.len(), 1);
        assert_eq!(report.missing_objects[0].hash, missing);
    }

    #[test]
    fn attestation_reaches_subject_hash() {
        let subject = h("34");
        let attestation = crate::objects::Attestation::unsigned(
            subject.clone(),
            "accepted".into(),
            "test".into(),
            "2026-05-29T00:00:00Z".into(),
            None,
            json!({}),
        )
        .sign(&crate::signer::TestSigner::new())
        .unwrap();
        let links = object_links(&attestation.to_value()).unwrap();
        assert_eq!(links.object_hashes, vec![subject]);
    }

    #[test]
    fn guest_runtime_materialization_closure_is_narrow_and_typed() {
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[17u8; 32]).public_key();
        let signer = lillux::crypto::fingerprint(&key);
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let signed_item = write_blob(&cas_root, b"signed recipe");
        let signed_bundle = write_blob(&cas_root, b"signed Bundle manifest");
        let signed_ref = write_blob(&cas_root, b"signed executor manifest ref");
        let manifest_bytes = write_blob(&cas_root, b"canonical selected executor manifest");
        let signed_sidecar = write_blob(&cas_root, b"signed selected ItemSource sidecar");
        let payload = write_blob(&cas_root, b"exact guest owner executable");
        let item_ref = "bin/x86_64-unknown-linux-gnu/owner";
        let item_source = write_object(
            &cas_root,
            &json!({
                "kind": "item_source",
                "item_ref": item_ref,
                "content_blob_hash": payload,
                "integrity": "none",
                "signature_info": null,
                "mode": null
            }),
        );
        let source = json!({
            "schema": crate::objects::GUEST_RUNTIME_MATERIALIZATION_SCHEMA,
            "kind": crate::objects::GUEST_RUNTIME_MATERIALIZATION_SOURCE_KIND,
            "signed_recipe_items": [{
                "resolved_ref": "config:codex/guest-owner-materialization",
                "bundle_name": "codex",
                "signer_fingerprint": signer,
                "signed_blob_hash": signed_item,
                "raw_content_digest": h("bb"),
                "signature_envelope": {"prefix": "#", "suffix": null, "after_shebang": false}
            }],
            "signed_bundle_manifests": [{
                "bundle_name": "codex",
                "signer_fingerprint": signer,
                "signed_blob_hash": signed_bundle,
                "body_digest": h("dd")
            }],
            "signer_keys": [{
                "signer_fingerprint": signer,
                "verifying_key": format!("ed25519:{}", base64::engine::general_purpose::STANDARD.encode(key.raw_bytes()))
            }],
            "executor": {
                "bundle_name": "codex",
                "item_ref": item_ref,
                "target_triple": "x86_64-unknown-linux-gnu",
                "signer_fingerprint": signer,
                "signed_manifest_ref_blob_hash": signed_ref,
                "manifest_object_blob_hash": manifest_bytes,
                "item_source_object_hash": item_source,
                "signed_sidecar_blob_hash": signed_sidecar,
                "payload_blob_hash": payload
            }
        });
        let source_hash = write_object(&cas_root, &source);
        let runtime = write_object(
            &cas_root,
            &json!({
                "kind": crate::objects::EXTERNAL_CONTENT_MANIFEST_KIND,
                "schema": crate::objects::EXTERNAL_CONTENT_TREE_SCHEMA,
                "entries": [],
                "entry_count": 0,
                "total_bytes": 0
            }),
        );
        let subject = write_object(
            &cas_root,
            &json!({
                "schema": crate::objects::GUEST_RUNTIME_MATERIALIZATION_SCHEMA,
                "kind": crate::objects::GUEST_RUNTIME_MATERIALIZATION_SUBJECT_KIND,
                "coordinate_digest": h("ff"),
                "runtime_manifest_hash": runtime,
                "source_evidence_hash": source_hash
            }),
        );
        let complete = collect_object_closure(&cas_root, [subject]).unwrap();
        assert!(complete.is_complete(), "{complete:?}");
        assert_eq!(complete.object_hashes.len(), 4);
        assert_eq!(complete.blob_hashes.len(), 6);

        let mut missing = source.clone();
        missing["executor"]["signed_sidecar_blob_hash"] = json!(h("11"));
        let missing_hash = write_object(&cas_root, &missing);
        let missing_report = collect_object_closure(&cas_root, [missing_hash]).unwrap();
        assert!(!missing_report.is_complete());
        assert!(
            missing_report
                .missing_blobs
                .iter()
                .any(|entry| entry.hash == h("11"))
        );

        let mut wrong_ref = source;
        wrong_ref["executor"]["item_ref"] = json!("bin/x86_64-unknown-linux-gnu/other");
        let wrong_hash = write_object(&cas_root, &wrong_ref);
        let wrong_report = collect_object_closure(&cas_root, [wrong_hash]).unwrap();
        assert!(!wrong_report.is_complete());
        assert!(
            wrong_report
                .malformed_objects
                .iter()
                .any(|entry| { entry.reason.contains("does not match embedded item_source") })
        );

        let wrong_subject = write_object(
            &cas_root,
            &json!({
                "schema": crate::objects::GUEST_RUNTIME_MATERIALIZATION_SCHEMA,
                "kind": crate::objects::GUEST_RUNTIME_MATERIALIZATION_SUBJECT_KIND,
                "coordinate_digest": h("ff"),
                "runtime_manifest_hash": runtime,
                "source_evidence_hash": runtime
            }),
        );
        let wrong_kind_report = collect_object_closure(&cas_root, [wrong_subject]).unwrap();
        assert!(!wrong_kind_report.is_complete());
        assert!(wrong_kind_report.malformed_objects.iter().any(|entry| {
            entry
                .reason
                .contains("expected kind guest_runtime_materialization_source")
        }));
    }

    #[test]
    fn qualification_attestation_owns_its_exact_product_witness_only() {
        use crate::external_content::products::qualification::{
            PRODUCT_QUALIFICATION_ATTESTATION_POLICY, PRODUCT_QUALIFICATION_CLAIM,
        };

        let resolution = product_selection_resolution();
        let evidence =
            resolution["composed"]["derived"]["effective_external_product_selections"]["auxiliary"]
                ["qualification"]["evidence"]
                .clone();
        let subject = evidence["result"]["subject_manifest_hash"]
            .as_str()
            .unwrap()
            .to_owned();
        let attestation = crate::objects::Attestation::unsigned(
            subject,
            PRODUCT_QUALIFICATION_CLAIM.into(),
            PRODUCT_QUALIFICATION_ATTESTATION_POLICY.into(),
            "2026-09-08T00:00:00Z".into(),
            None,
            evidence,
        )
        .sign(&crate::signer::TestSigner::new())
        .unwrap()
        .to_value();
        let edges = typed_object_edges(&attestation).unwrap();
        assert!(edges.iter().any(|edge| {
            edge.hash == "6".repeat(64) && edge.expected == ExpectedObject::Kind("attestation")
        }));
        for historical in ["d".repeat(64), "4".repeat(64), "5".repeat(64)] {
            assert!(!edges.iter().any(|edge| edge.hash == historical));
        }

        let mut generic = attestation;
        generic["claim"] = json!("other_claim");
        let generic_edges = typed_object_edges(&generic).unwrap();
        assert_eq!(generic_edges.len(), 1);
    }

    #[test]
    fn qualification_attestation_owns_every_selected_witness_and_prior_proof() {
        let evidence = crate::external_content::products::qualification::tests::dynamic_evidence_with_auxiliary_proof();
        let attestation = evidence
            .sign_attestation(
                &crate::signer::TestSigner::new(),
                "2026-09-08T00:00:00Z".into(),
                None,
            )
            .unwrap();
        let edges = typed_object_edges(&attestation.to_value()).unwrap();
        for retained in [
            evidence.product_witness_hash.clone(),
            "6".repeat(64),
            "8".repeat(64),
        ] {
            assert!(edges.iter().any(|edge| {
                edge.hash == retained && edge.expected == ExpectedObject::Kind("attestation")
            }));
        }
        for historical in [
            evidence.verifier.admitted_launch_capsule_hash,
            evidence.verifier.terminal_snapshot_hash,
            evidence.policy_source.raw_content_digest,
        ] {
            assert!(!edges.iter().any(|edge| edge.hash == historical));
        }
    }

    #[test]
    fn traversal_stops_when_max_objects_exceeded() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let file = write_object(
            &cas_root,
            &crate::objects::ProjectFile {
                blob_hash: h("cd"),
                size: 1,
                normalized_mode: 0o644,
            }
            .to_value(),
        );
        let tree = write_object(
            &cas_root,
            &crate::objects::ProjectTree {
                files: BTreeMap::from([(".ryeos/directives/test/example.md".to_string(), file)]),
            }
            .to_value(),
        );
        let policy = write_object(
            &cas_root,
            &crate::objects::ProjectSnapshotPolicy::new(
                crate::project_sync::ProjectSyncScope::FullProject,
                Vec::new(),
                Vec::new(),
                BTreeMap::new(),
            )
            .unwrap()
            .to_value(),
        );
        let snapshot = write_object(
            &cas_root,
            &json!({
                "kind": "project_snapshot",
                "schema": crate::objects::ProjectSnapshot::SCHEMA,
                "project_tree_hash": tree,
                "effective_policy_hash": policy,
                "message": null,
                "parent_hashes": [],
                "created_at": "2026-05-29T00:00:00Z",
                "source": "test", "restored_from": null, }),
        );

        let err = collect_object_closure_with_limit(&cas_root, [snapshot], Some(2)).unwrap_err();
        assert!(err.to_string().contains("exceeds max_objects"));
    }

    #[test]
    fn traversal_rejects_oversized_object() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let value = json!({ "kind": "future_kind", "padding": "x".repeat(256) });
        let hash = write_object(&cas_root, &value);

        let err = collect_object_closure_with_limits(
            &cas_root,
            [hash],
            ObjectClosureLimits {
                max_objects: 8,
                max_blobs: 8,
                max_object_bytes: 32,
                max_total_object_bytes: 32,
                max_blob_bytes: 32,
                max_total_blob_bytes: 32,
                max_links_per_object: 8,
            },
        )
        .unwrap_err();

        assert!(err.to_string().contains("exceeds byte limit"));
    }

    #[test]
    fn stored_content_limits_admit_a_blob_above_the_generic_default() {
        let stored = ObjectClosureLimits::for_stored_content();
        let generic = ObjectClosureLimits::default();
        assert!(stored.max_blob_bytes > generic.max_blob_bytes);
        assert!(stored.max_total_blob_bytes > generic.max_total_blob_bytes);
        assert_eq!(stored.max_objects, generic.max_objects);
        assert_eq!(stored.max_object_bytes, generic.max_object_bytes);
    }

    #[test]
    fn traversal_rejects_aggregate_object_bytes_above_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let hash = write_object(&cas_root, &json!({ "kind": "future_kind" }));

        let err = collect_object_closure_with_limits(
            &cas_root,
            [hash],
            ObjectClosureLimits {
                max_objects: 8,
                max_blobs: 8,
                max_object_bytes: 1024,
                max_total_object_bytes: 1,
                max_blob_bytes: 1024,
                max_total_blob_bytes: 1024,
                max_links_per_object: 8,
            },
        )
        .unwrap_err();

        assert!(err.to_string().contains("exceeds byte limit"), "{err:#}");
    }

    #[test]
    fn traversal_rejects_too_many_links() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let manifest = write_object(
            &cas_root,
            &json!({
                "kind": "source_manifest",
                "item_source_hashes": {
                    "src/a": h("11"),
                    "src/b": h("22"),
                }
            }),
        );

        let err = collect_object_closure_with_limits(
            &cas_root,
            [manifest],
            ObjectClosureLimits {
                max_objects: 8,
                max_blobs: 8,
                max_object_bytes: 1024,
                max_total_object_bytes: 1024,
                max_blob_bytes: 1024,
                max_total_blob_bytes: 1024,
                max_links_per_object: 1,
            },
        )
        .unwrap_err();

        assert!(err.to_string().contains("exceeds max_links_per_object"));
    }

    #[test]
    fn a_capsule_edge_reaches_its_realization_manifest() {
        let manifest_hash = h("aa");
        // The wire key is asserted literally on purpose: renaming the
        // reserved derived slot must break this test, not silently detach
        // every realization from GC reachability.
        let capsule = json!({
            "kind": "admitted_launch_capsule",
            "execution_realization_hash": h("99"),
            "project_authority": {"kind": "live_project"},
            "execution_closure": {
                "driver": "direct_item_executor",
                "execution_plan": {},
                "protocol_descriptor_document": "# signed",
                "command": {"authority": "runtime_path"}
            },
            "exact_program": {
                "resolution_output": {
                    "composed": {
                        "derived": {
                            "effective_external_realizations": [{
                                "id": "sim",
                                "kind": "tree",
                                "mode": "captured",
                                "manifest_hash": manifest_hash,
                                "entry_count": 1,
                                "total_bytes": 5,
                                "mount_root": "project",
                                "mount": "vendor/sim"
                            }]
                        }
                    }
                }
            }
        });
        let edges = typed_object_edges(&capsule).unwrap();
        assert!(edges.iter().any(|edge| {
            edge.hash == manifest_hash
                && edge.expected == ExpectedObject::OneOf(contracts::EXTERNAL_MANIFEST_KINDS)
        }));

        // Malformed derived data is a closure error, never an empty edge set:
        // silently dropping the edge is exactly how a realization becomes
        // collectable garbage.
        let mut malformed = capsule;
        malformed["exact_program"]["resolution_output"]["composed"]["derived"]["effective_external_realizations"] =
            json!([{"id": "sim"}]);
        assert!(
            typed_object_edges(&malformed)
                .unwrap_err()
                .contains("invalid external realization set")
        );
    }

    fn product_selection_resolution() -> Value {
        let evidence = crate::external_content::products::qualification::tests::dynamic_evidence_with_auxiliary_proof();
        let selections = serde_json::to_value(evidence.verifier_root_selections.unwrap()).unwrap();
        json!({"composed":{"derived":{"effective_external_product_selections":selections}}})
    }

    #[test]
    fn capsule_product_selection_edges_own_only_exact_published_proofs_in_all_lanes() {
        let mut resolution = product_selection_resolution();
        let source = json!({"kind":"received", "acceptance_hash":h("88")});
        resolution["composed"]["derived"]["effective_external_product_selections"]["runtime"]["witness_source"] =
            source.clone();
        resolution["composed"]["derived"]["effective_external_product_selections"]["auxiliary"]["witness_source"] =
            source.clone();
        resolution["composed"]["derived"]["effective_external_product_selections"]["auxiliary"]["qualification"]
            ["evidence"]["witness_source"] = source;
        let semantic = crate::external_content::products::composition::project_resolution_product_selections_for_identity(&resolution).unwrap();
        let outer = json!({
            "kind":"admitted_launch_capsule", "execution_realization_hash":h("99"),
            "project_authority":{"kind":"live_project"},
            "execution_closure":{"driver":"direct_item_executor", "command":{"authority":"runtime_path"}},
            "exact_program":{"resolution_output":semantic},
            "sealed_invocation":{"resolution_output":resolution}
        });
        let mut dependency = outer.clone();
        dependency["exact_program"]["resolution_output"] = json!({});
        dependency["sealed_invocation"]["resolution_output"] = json!({});
        dependency["execution_closure"]["prepared_runtime_launch"] = json!({
            "content_dependencies":{"environment":{"resolution":resolution}}
        });
        let persistent = json!({
            "kind":"persistent_session_capsule", "execution_realization_hash":h("99"),
            "execution_closure":{"command":{"authority":"runtime_path"}},
            "exact_program":{"resolution_output":semantic},
            "retained_product_selections":resolution["composed"]["derived"]["effective_external_product_selections"],
            "retained_external_runtime_qualification":null,
            "retained_external_runtime_content_qualification":null
        });
        for capsule in [&outer, &dependency, &persistent] {
            let edges = typed_object_edges(capsule).unwrap();
            for proof in ["b".repeat(64), "6".repeat(64), "8".repeat(64), h("88")] {
                assert!(edges.iter().any(|edge| edge.hash == proof
                    && edge.expected == ExpectedObject::Kind("attestation")));
            }
            for historical in [
                "d".repeat(64),
                "4".repeat(64),
                "1".repeat(64),
                "5".repeat(64),
            ] {
                assert!(!edges.iter().any(|edge| edge.hash == historical));
            }
        }
        let mut qualified = persistent.clone();
        qualified["retained_external_runtime_qualification"] = json!({
            "proof": {"attestation_hash": h("aa")}
        });
        let edges = typed_object_edges(&qualified).unwrap();
        assert!(edges.iter().any(|edge| {
            edge.hash == h("aa") && edge.expected == ExpectedObject::Kind("attestation")
        }));
        qualified["retained_external_runtime_qualification"] = json!({"proof": {}});
        assert!(typed_object_edges(&qualified).is_err());
        // A remote product testimony reaches this node's own acceptance, not
        // the origin's attestation.
        qualified["retained_external_runtime_qualification"] = json!({
            "proof": {"attestation_hash": h("aa")},
            "remote_testimony": {"acceptance_hash": h("ad")}
        });
        let edges = typed_object_edges(&qualified).unwrap();
        assert!(edges.iter().any(|edge| {
            edge.hash == h("ad") && edge.expected == ExpectedObject::Kind("attestation")
        }));
        assert!(!edges.iter().any(|edge| edge.hash == h("aa")));
        let mut content_qualified = persistent.clone();
        content_qualified["retained_external_runtime_content_qualification"] =
            json!({"attestation_hash": h("ab")});
        let edges = typed_object_edges(&content_qualified).unwrap();
        assert!(edges.iter().any(|edge| {
            edge.hash == h("ab") && edge.expected == ExpectedObject::Kind("attestation")
        }));
        // A remote content testimony reaches this node's own acceptance, not
        // the origin's attestation, which is not in this store.
        // It also reaches this node's own activation receipt and binding.
        let mut remote_content = persistent.clone();
        remote_content["retained_external_runtime_content_qualification"] = json!({
            "attestation_hash": h("ab"),
            "remote_testimony": {"acceptance_hash": h("ac")},
            "receiver_join": {
                "activation_receipt_hash": h("ae"),
                "binding_hash": h("af"),
                "target_node_fingerprint": h("a0")
            }
        });
        let edges = typed_object_edges(&remote_content).unwrap();
        assert!(edges.iter().any(|edge| {
            edge.hash == h("ac") && edge.expected == ExpectedObject::Kind("attestation")
        }));
        assert!(edges.iter().any(|edge| {
            edge.hash == h("ae")
                && edge.expected
                    == ExpectedObject::Kind(crate::objects::EXTERNAL_CONTENT_ACTIVATION_KIND)
        }));
        assert!(edges.iter().any(|edge| {
            edge.hash == h("af")
                && edge.expected
                    == ExpectedObject::Kind(crate::objects::EXTERNAL_CONTENT_BINDING_KIND)
        }));
        assert!(
            !edges
                .iter()
                .any(|edge| edge.hash == h("ab") || edge.hash == h("a0"))
        );
        remote_content["retained_external_runtime_content_qualification"]["receiver_join"] =
            Value::Null;
        assert!(typed_object_edges(&remote_content).is_err());
        // The two owning slots cannot borrow one another's field shape.
        content_qualified["retained_external_runtime_content_qualification"] =
            json!({"proof": {"attestation_hash": h("aa")}});
        assert!(typed_object_edges(&content_qualified).is_err());
    }

    #[test]
    fn product_proof_edges_fail_closed_on_malformed_reserved_slots_without_scanning_other_data() {
        let valid = product_selection_resolution();
        for mutation in [
            Value::Null,
            json!([]),
            json!({"runtime":{"witness_hash":h("33")}}),
        ] {
            let mut malformed = valid.clone();
            malformed["composed"]["derived"]["effective_external_product_selections"] = mutation;
            assert!(
                retained_resolution_product_proof_hashes(&malformed)
                    .unwrap_err()
                    .contains("invalid retained product selections")
            );
        }
        let mut missing_proof = valid.clone();
        missing_proof["composed"]["derived"]["effective_external_product_selections"]["auxiliary"]
            ["qualification"] = Value::Null;
        assert!(retained_resolution_product_proof_hashes(&missing_proof).is_err());
        let unrelated = json!({"composed":{"derived":{"custom":{"witness_hash":h("33"), "attestation_hash":h("44")}}}});
        assert!(
            retained_resolution_product_proof_hashes(&unrelated)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn an_external_manifest_closure_reaches_every_blob() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let file_blob = write_blob(&cas_root, b"hello");
        let manifest = write_object(
            &cas_root,
            &json!({
                "kind": "external_content_manifest",
                "schema": crate::objects::EXTERNAL_CONTENT_TREE_SCHEMA,
                "entries": [
                    {"path": "content", "kind": "file", "mode": 0o644,
                     "blob_hash": file_blob, "size": 5},
                    {"path": "link", "kind": "symlink", "target": "content"}
                ],
                "entry_count": 2,
                "total_bytes": 5
            }),
        );
        let report = collect_object_closure(&cas_root, [manifest]).unwrap();
        assert!(report.is_complete());
        assert!(report.blob_hashes.contains(&file_blob));
    }

    #[test]
    fn a_realization_with_a_missing_blob_is_incomplete() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let ghost = h("ee");
        let manifest = write_object(
            &cas_root,
            &json!({
                "kind": "external_content_manifest",
                "schema": crate::objects::EXTERNAL_CONTENT_TREE_SCHEMA,
                "entries": [{"path": "content", "kind": "file", "mode": 0o644,
                             "blob_hash": ghost, "size": 1}],
                "entry_count": 1,
                "total_bytes": 1
            }),
        );
        let report = collect_object_closure(&cas_root, [manifest]).unwrap();
        assert!(!report.is_complete());
        assert!(report.missing_blobs.iter().any(|blob| blob.hash == ghost));
    }

    #[test]
    fn a_large_manifest_reports_each_storage_tier() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_root = tmp.path().join("objects");
        let large_hash = h("ac");
        let small_blob = write_blob(&cas_root, b"small");
        let manifest = write_object(
            &cas_root,
            &json!({
                "kind": crate::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND,
                "schema": crate::objects::EXTERNAL_LARGE_CONTENT_SCHEMA,
                "entries": [
                    {
                        "path": "config.json",
                        "kind": "file",
                        "mode": 0o644,
                        "blob_hash": small_blob,
                        "size": 5
                    },
                    {
                        "path": "model.safetensors",
                        "kind": "file",
                        "mode": 0o644,
                        "file_sha256": large_hash,
                        "size": 5,
                        "chunk_size": crate::objects::MIN_LARGE_CONTENT_CHUNK_BYTES,
                        "chunk_hashes": [h("bd")]
                    }
                ],
                "entry_count": 2,
                "total_bytes": 10
            }),
        );
        let report = collect_object_closure(&cas_root, [manifest]).unwrap();
        assert!(report.is_complete(), "{report:?}");
        assert!(report.blob_hashes.contains(&small_blob));
        assert_eq!(report.large_object_hashes, BTreeSet::from([large_hash]));
    }

    #[test]
    fn current_registry_contains_every_baseline_specialized_object_kind() {
        let kinds = current_object_kinds();
        for kind in [
            crate::objects::EXECUTION_IDENTITY_KIND,
            crate::objects::EXTERNAL_CONTENT_MANIFEST_KIND,
            crate::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND,
            crate::objects::EFFECT_RECORD_KIND,
            crate::objects::STATE_MANIFEST_KIND,
        ] {
            assert!(
                kinds.contains(&kind),
                "missing current object contract: {kind}"
            );
        }
    }

    #[test]
    fn bounded_verification_budget_shares_total_and_requires_closure_membership() {
        let directory = tempfile::tempdir().unwrap();
        let cas = lillux::CasStore::new(directory.path().join("cas"));
        let value = json!({"kind":"budget_fixture", "value":"bounded"});
        let canonical = lillux::canonical_json(&value).unwrap();
        let hash = cas.store_object(&value).unwrap();
        let outside_hash = cas.store_object(&json!({"kind":"outside"})).unwrap();
        let admitted = BTreeSet::from([hash.clone()]);
        let object_bytes = u64::try_from(canonical.len()).unwrap();
        let limits = ObjectClosureLimits {
            max_objects: 1,
            max_object_bytes: object_bytes,
            max_total_object_bytes: u64::try_from(canonical.len()).unwrap(),
            ..ObjectClosureLimits::default()
        };
        let mut budget = BoundedCasObjectReadBudget::new(&admitted, limits, object_bytes).unwrap();
        for _ in 0..8 {
            assert_eq!(
                budget
                    .get_object(&cas, &hash, limits.max_object_bytes)
                    .unwrap(),
                Some(value.clone()),
            );
        }
        assert_eq!(
            budget.validation_work_bytes,
            budget.max_validation_work_bytes
        );
        assert!(
            budget
                .get_object(&cas, &hash, limits.max_object_bytes)
                .is_err()
        );
        assert!(
            budget
                .get_object(&cas, &outside_hash, limits.max_object_bytes)
                .is_err()
        );

        let mut read_budget = BoundedCasObjectReadBudget::new(
            &admitted,
            ObjectClosureLimits {
                max_total_object_bytes: object_bytes * 2,
                ..limits
            },
            object_bytes * 2,
        )
        .unwrap();
        read_budget.validation_reads = read_budget.max_validation_reads - 1;
        assert!(
            read_budget
                .get_object(&cas, &hash, limits.max_object_bytes)
                .is_ok()
        );
        assert_eq!(
            read_budget.validation_reads,
            read_budget.max_validation_reads
        );
        assert!(
            read_budget
                .get_object(&cas, &hash, limits.max_object_bytes)
                .is_err()
        );
    }

    #[test]
    fn bounded_verification_budget_checks_count_and_byte_overflow() {
        let admitted = BTreeSet::new();
        let count_overflow = BoundedCasObjectReadBudget::new(
            &admitted,
            ObjectClosureLimits {
                max_objects: usize::MAX,
                max_total_object_bytes: u64::MAX,
                ..ObjectClosureLimits::default()
            },
            0,
        )
        .unwrap_err();
        assert!(count_overflow.to_string().contains("read ceiling overflow"));

        let byte_overflow = BoundedCasObjectReadBudget::new(
            &admitted,
            ObjectClosureLimits {
                max_total_object_bytes: u64::MAX,
                ..ObjectClosureLimits::default()
            },
            u64::MAX,
        )
        .unwrap_err();
        assert!(
            byte_overflow
                .to_string()
                .contains("work-byte ceiling overflow")
        );
    }

    #[test]
    fn bounded_verification_budget_honors_absolute_caps_beyond_remote_policy() {
        let admitted = BTreeSet::new();
        let limits = ObjectClosureLimits {
            max_objects: REMOTE_CLOSURE_MAX_OBJECTS,
            max_total_object_bytes: REMOTE_CLOSURE_MAX_TOTAL_OBJECT_BYTES,
            ..ObjectClosureLimits::default()
        };
        let budget = BoundedCasObjectReadBudget::new(
            &admitted,
            limits,
            REMOTE_CLOSURE_MAX_TOTAL_OBJECT_BYTES,
        )
        .unwrap();
        assert_eq!(budget.max_validation_reads, MAX_BOUNDED_VALIDATION_READS);
        assert_eq!(
            budget.max_validation_work_bytes,
            MAX_BOUNDED_VALIDATION_BYTES
        );
        assert_eq!(MAX_BOUNDED_VALIDATION_READS, 800_064);
        assert_eq!(MAX_BOUNDED_VALIDATION_BYTES, 4 * 1024 * 1024 * 1024);

        let generous_local_byte_limit = u64::MAX / 8;
        let larger_local_budget = BoundedCasObjectReadBudget::new(
            &admitted,
            ObjectClosureLimits {
                max_objects: REMOTE_CLOSURE_MAX_OBJECTS * 2,
                max_total_object_bytes: generous_local_byte_limit,
                ..ObjectClosureLimits::default()
            },
            generous_local_byte_limit,
        )
        .unwrap();
        assert_eq!(
            larger_local_budget.max_validation_reads,
            MAX_BOUNDED_VALIDATION_READS
        );
        assert_eq!(
            larger_local_budget.max_validation_work_bytes,
            MAX_BOUNDED_VALIDATION_BYTES
        );
    }
}
