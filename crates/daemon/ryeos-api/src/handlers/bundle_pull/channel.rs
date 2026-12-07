//! The native lane of a pull: `<set>@<channel>` resolved through a pinned
//! registry's index to an exact catalog coordinate, and the coordinate's
//! closure fetched keylessly and verified.
//!
//! The registry lists a catalog channel pointer as a publication whose root is
//! a signed pointer document. The pull never trusts the registry for the
//! binding of channel to coordinate; it trusts the catalog publisher this
//! node's own applied `bundle_publication` policy names for the pointer's
//! namespace. Checks run in this order:
//!
//! 1. the served record verifies exactly as a bundle record does (record hash,
//!    pinned node, node countersignature, `not_after`), its root is a pointer,
//!    and the pointer blob hashes to the record's `pointer_hash`;
//! 2. the pointer's signer is the publisher the policy names for the pointer's
//!    namespace, that key stands in this node's registry as an active
//!    publisher admitted for bundle manifests, and the pointer verifies under
//!    it. The named publisher's own standing is refused by its code
//!    (`publication_publisher_revoked`, `trust_signer_retired`,
//!    `publication_publisher_unpinned`): that is this node's registry, not
//!    the registry's answer. Any other failure here, and a name the index does
//!    not list, answers the one refusal `catalog_channel_unknown`, so the
//!    answer does not say which of them it was;
//! 3. the pointer has not expired, and its sequence is not below the highest
//!    this node has already accepted for the same registry node, namespace,
//!    set and channel;
//! 4. the closure is fetched object by object and blob by blob, each stored in
//!    the content store only after it hashes to the name it was asked for, and
//!    the exact coordinate is verified against the catalog high-water of the
//!    namespace. Only then is the channel's high-water advanced.
//!
//! A stage is a verified closure in the content store. Nothing is registered
//! and no bundle set changes. The pull pins the coordinate, never the channel.
//! The channel's high-water record names the coordinate it last admitted, and
//! the content-store sweep keeps that coordinate's closure
//! ([`staged_channel_roots`]), so a stage is not collected before it is
//! applied; the next admitted pointer for the channel replaces it. A
//! resolve-only pull stops after step 3 and writes nothing.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use ryeos_app::bundle_publication::consumer::{
    CatalogRollbackRefusal, CurrentConsumerPublicationPolicy, ResolvedSetCoordinate,
    verify_exact_coordinate,
};
use ryeos_app::state::AppState;
use ryeos_engine::trust::{
    ChannelPointerCoordinate, IndexEntry, MAX_CATALOG_CHANNEL_POINTER_BYTES, PublicationRecord,
    PublicationRoot, PublicationRootKind, ServedPublication, SignedCatalogChannelPointer,
    TrustStore,
};
use serde_json::{Value, json};

use super::{
    DESCRIBE_MAX_BYTES, IndexedPull, Pins, PublicHttp, PublicKeyDoc, PullRefusal, PullTarget,
    check_public_key, shape_refusal, verify_served_record,
};
use crate::handler_error::HandlerResult;

/// Mode of the channel high-water directories and files.
const HIGH_WATER_DIR_MODE: u32 = 0o700;
const HIGH_WATER_FILE_MODE: u32 = 0o600;
/// Largest high-water file read.
const MAX_HIGH_WATER_BYTES: u64 = 4096;
/// Longest path segment a high-water path takes from a registry, namespace,
/// set or channel name.
const MAX_SEGMENT_BYTES: usize = 128;
/// Most fetch rounds one closure takes. Each round fetches everything the
/// verified part of the closure still lacks, so the count is the depth of the
/// closure's object graph, not its size.
const MAX_CLOSURE_ROUNDS: usize = 128;
/// Most bytes one closure fetch may bring in: the remote closure bounds for
/// objects and blobs together.
const MAX_CLOSURE_FETCH_BYTES: u64 =
    ryeos_state::object_closure::REMOTE_CLOSURE_MAX_TOTAL_OBJECT_BYTES
        + ryeos_state::object_closure::REMOTE_CLOSURE_MAX_TOTAL_BLOB_BYTES;

/// What the receipt of a staged channel states about the apply and the
/// replay window.
pub(super) const NATIVE_STAGE_STATEMENT: &str = "The closure of this exact coordinate is in this \
node's content store and verified against the catalog publisher this node's policy names. Nothing \
is registered and no bundle set changed. Applying it is a signed node.bundle-set.update of this \
exact coordinate at the next start, which this node cannot yet perform. A first pull of a channel \
has no stored high-water, so a replayed older pointer is accepted once.";

// ── Step 1 and the entry ────────────────────────────────────────────

/// Step 1: the describe answer of a pointer record against the pins and the
/// node key. The answer's `pointer` field is an unsigned disclosure of the
/// pointer's fields and is dropped here: the pointer is read from its signed
/// blob. Returns the record and the `pointer_hash` it names.
pub(super) fn verify_pointer_record(
    body: &Value,
    node_key: &lillux::crypto::VerifyingKey,
    pins: &Pins,
    now_secs: u64,
) -> Result<(ServedPublication, String), PullRefusal> {
    let mut object = body
        .as_object()
        .cloned()
        .ok_or_else(|| PullRefusal::Malformed("the publication answer is not an object".into()))?;
    object.remove("pointer").ok_or_else(|| {
        PullRefusal::Malformed("the publication answer has no pointer disclosure".into())
    })?;
    let served: ServedPublication = serde_json::from_value(Value::Object(object))
        .map_err(|error| PullRefusal::Malformed(format!("the publication answer: {error}")))?;
    served
        .record
        .validate_shape()
        .map_err(|error| shape_refusal("the record", error))?;
    let pointer_hash = match &served.record.root {
        PublicationRoot::CatalogChannelPointer { pointer_hash } => pointer_hash.clone(),
        other => {
            return Err(PullRefusal::RootKindUnsupported {
                found: other.kind(),
                supported: PublicationRootKind::CatalogChannelPointer,
            });
        }
    };
    verify_served_record(&served, node_key, pins, Some(now_secs))?;
    Ok((served, pointer_hash))
}

/// The registry's index entry must say what the verified record says. The
/// index is a hint; the record is the authority.
pub(super) fn check_entry_against_pointer_record(
    entry: &IndexEntry,
    record: &PublicationRecord,
) -> Result<(), PullRefusal> {
    let differs = |what: &str| {
        Err(PullRefusal::IndexEntryDiffers(format!(
            "the index entry's {what} is not the verified publication's"
        )))
    };
    if entry.root_kind != record.root_kind() {
        return differs("root_kind");
    }
    if entry.id != record.id {
        return differs("id");
    }
    if entry.not_after != record.not_after {
        return differs("not_after");
    }
    if entry.name != record.bundle_name {
        return differs("name");
    }
    if entry.version != record.version {
        return differs("version");
    }
    Ok(())
}

// ── Step 2 ──────────────────────────────────────────────────────────

/// Step 2: the pointer's signer is the catalog publisher the policy names for
/// the pointer's namespace, that publisher stands as
/// [`check_catalog_publisher_standing`] requires, and the pointer verifies
/// under its key from the trust store. `catalog_publisher` answers the
/// fingerprint the applied policy names for a namespace, or `None` when it
/// names none. A standing refusal keeps its own code; every other failure is
/// `catalog_channel_unknown`, so the caller does not tell them apart.
pub(super) fn admit_pointer(
    bytes: &[u8],
    record: &PublicationRecord,
    entry: &IndexEntry,
    catalog_publisher: &(dyn Fn(&str) -> Option<String> + Sync),
    trust: &TrustStore,
) -> Result<SignedCatalogChannelPointer, PullRefusal> {
    let unknown = || PullRefusal::ChannelUnknown {
        name: entry.name.clone(),
        version: entry.version.clone(),
    };
    let unverified = SignedCatalogChannelPointer::parse_unverified(bytes).map_err(|_| unknown())?;
    let named = catalog_publisher(&unverified.body.catalog_namespace).ok_or_else(unknown)?;
    if unverified.publisher != named {
        return Err(unknown());
    }
    check_catalog_publisher_standing(trust, &named)?;
    let signer = trust.get(&named).ok_or_else(unknown)?;
    let pointer = SignedCatalogChannelPointer::parse_and_verify(bytes, &signer.verifying_key)
        .map_err(|_| unknown())?;
    if pointer.body.set_name != entry.name
        || pointer.body.channel != entry.version
        || pointer.body.set_name != record.bundle_name
        || pointer.body.channel != record.version
        || pointer.publisher != entry.publisher
    {
        return Err(unknown());
    }
    record
        .check_publisher_key(&pointer.publisher)
        .map_err(|_| unknown())?;
    Ok(pointer)
}

/// The catalog publisher a pointer is signed by stands as any publisher whose
/// signature this node admits afresh: not revoked, not retired (a retired key
/// verifies only what the node already holds), pinned in the publisher role,
/// and admitted for bundle manifests as [`super::publisher_admitted`] judges.
/// A key the registry does not hold, or holds in another role, is refused as
/// unpinned.
fn check_catalog_publisher_standing(
    trust: &TrustStore,
    fingerprint: &str,
) -> Result<(), PullRefusal> {
    let record = trust.signer(fingerprint);
    if record.is_some_and(|record| record.status == ryeos_engine::trust::SignerStatus::Revoked) {
        return Err(PullRefusal::PublisherRevoked {
            fingerprint: fingerprint.to_owned(),
        });
    }
    if trust.is_retired(fingerprint) {
        return Err(PullRefusal::PublisherRetired {
            fingerprint: fingerprint.to_owned(),
        });
    }
    let publisher_role =
        record.is_some_and(|record| record.role == ryeos_engine::trust::SignerRole::Publisher);
    if publisher_role && super::publisher_admitted(trust, fingerprint) {
        Ok(())
    } else {
        Err(PullRefusal::CatalogPublisherUnpinned {
            fingerprint: fingerprint.to_owned(),
        })
    }
}

/// The catalog publisher fingerprint this node's applied `bundle_publication`
/// policy names for `namespace`.
fn policy_catalog_publisher(state: &AppState, namespace: &str) -> Option<String> {
    let policy = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::bundle_publication::BundlePublicationPolicy>()
        .ok()?;
    policy
        .require_catalog(namespace)
        .ok()
        .map(|catalog| catalog.publisher_fingerprint.clone())
}

// ── Step 3: the channel high-water ──────────────────────────────────

/// One path segment of the high-water store: 1 to 128 bytes with no `/`, no
/// `\`, no NUL, no `..` and not `.`. Checked before the value forms any path.
pub(super) fn validate_segment(what: &str, segment: &str) -> Result<(), PullRefusal> {
    let refuse = |why: &str| {
        Err(PullRefusal::Malformed(format!(
            "the {what} `{segment}` cannot name a high-water path: {why}"
        )))
    };
    if segment.is_empty() {
        return refuse("it is empty");
    }
    if segment.len() > MAX_SEGMENT_BYTES {
        return refuse("it is longer than 128 bytes");
    }
    if segment.contains(['/', '\\', '\0']) {
        return refuse("it contains a path separator or NUL");
    }
    if segment == "." || segment.contains("..") {
        return refuse("it contains `..` or is `.`");
    }
    Ok(())
}

/// Where one channel's high-water lives:
/// `<app_root>/.ryeos/state/registry-channels/<registry node>/<namespace>/<set>/<channel>.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ChannelKey {
    registry_node: String,
    namespace: String,
    set_name: String,
    channel: String,
}

impl ChannelKey {
    /// Every segment is checked; the registry node is a fingerprint.
    pub(super) fn new(
        registry_node: &str,
        namespace: &str,
        set_name: &str,
        channel: &str,
    ) -> Result<Self, PullRefusal> {
        if !lillux::valid_hash(registry_node) {
            return Err(PullRefusal::Malformed(
                "the registry node is not a SHA-256 fingerprint".into(),
            ));
        }
        validate_segment("catalog namespace", namespace)?;
        validate_segment("set name", set_name)?;
        validate_segment("channel", channel)?;
        Ok(Self {
            registry_node: registry_node.to_owned(),
            namespace: namespace.to_owned(),
            set_name: set_name.to_owned(),
            channel: channel.to_owned(),
        })
    }

    /// The key of the channel `pointer` names, as served by `registry_node`.
    pub(super) fn for_pointer(
        registry_node: &str,
        pointer: &SignedCatalogChannelPointer,
    ) -> Result<Self, PullRefusal> {
        Self::new(
            registry_node,
            &pointer.body.catalog_namespace,
            &pointer.body.set_name,
            &pointer.body.channel,
        )
    }

    fn base(app_root: &Path) -> PathBuf {
        ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf())
            .state()
            .join("registry-channels")
    }

    /// The directories from the base down to the channel's file, shallowest
    /// first, and the file.
    fn locate(&self, app_root: &Path) -> (Vec<PathBuf>, PathBuf) {
        let base = Self::base(app_root);
        let registry = base.join(&self.registry_node);
        let namespace = registry.join(&self.namespace);
        let set = namespace.join(&self.set_name);
        let file = set.join(format!("{}.json", self.channel));
        (vec![base, registry, namespace, set], file)
    }

    pub(super) fn path(&self, app_root: &Path) -> PathBuf {
        self.locate(app_root).1
    }
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ChannelHighWater {
    sequence: u64,
    /// The catalog publication attestation of the coordinate admitted at
    /// `sequence`: the root the content-store sweep keeps.
    catalog_publication_attestation_hash: String,
}

fn high_water_guard(path: &Path) -> Arc<Mutex<()>> {
    static GUARDS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    GUARDS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .entry(path.to_path_buf())
        .or_default()
        .clone()
}

fn read_high_water_file(path: &Path) -> Result<Option<ChannelHighWater>, PullRefusal> {
    let unusable = |reason: String| {
        PullRefusal::ChannelHighWater(format!(
            "{} is present but cannot be used ({reason}). The high-water is never reset on its \
             own; restore the file, or remove it to accept any pointer for this channel again",
            path.display()
        ))
    };
    match lillux::read_optional_regular_file_bounded_no_follow(path, MAX_HIGH_WATER_BYTES)
        .map_err(|error| unusable(format!("{error:#}")))?
    {
        Some(bytes) => {
            let seen: ChannelHighWater = serde_json::from_slice(&bytes)
                .map_err(|error| unusable(format!("not a high-water record: {error}")))?;
            if !lillux::valid_hash(&seen.catalog_publication_attestation_hash) {
                return Err(unusable(
                    "its attestation hash is not a SHA-256 digest".into(),
                ));
            }
            Ok(Some(seen))
        }
        None => Ok(None),
    }
}

/// The highest sequence this node accepted for the channel, or `None` before
/// the first. Reads only; nothing is created. A present file that cannot be
/// read is refused, never treated as absent.
pub(super) fn read_channel_high_water(
    app_root: &Path,
    key: &ChannelKey,
) -> Result<Option<u64>, PullRefusal> {
    let path = key.path(app_root);
    let guard = high_water_guard(&path);
    let _held = guard.lock().unwrap_or_else(|p| p.into_inner());
    Ok(read_high_water_file(&path)?.map(|seen| seen.sequence))
}

/// Step 3: the pointer has not expired at `now` (the index's clock skew
/// applies) and its sequence is not below the stored high-water `seen`.
pub(super) fn check_pointer_current(
    pointer: &SignedCatalogChannelPointer,
    key: &ChannelKey,
    seen: Option<u64>,
    now: u64,
) -> Result<(), PullRefusal> {
    pointer
        .body
        .check_not_expired(now)
        .map_err(|_| PullRefusal::ChannelExpired)?;
    check_not_rolled_back(key, pointer.body.sequence, seen)
}

/// Refuse a `sequence` below the stored high-water.
pub(super) fn check_not_rolled_back(
    key: &ChannelKey,
    sequence: u64,
    seen: Option<u64>,
) -> Result<(), PullRefusal> {
    match seen {
        Some(seen) if sequence < seen => Err(PullRefusal::ChannelRollback {
            registry_node: key.registry_node.clone(),
            namespace: key.namespace.clone(),
            set_name: key.set_name.clone(),
            channel: key.channel.clone(),
            served: sequence,
            seen,
        }),
        _ => Ok(()),
    }
}

/// Raise the channel's high-water to `sequence`, admitted for the coordinate
/// whose catalog publication attestation is `attestation_hash`. It never moves
/// down: a stored sequence above `sequence` is left alone. A second coordinate
/// at the stored sequence is refused (`catalog_channel_equivocation_refused`):
/// one sequence names one coordinate. The file is mode 0600 and written
/// atomically; each directory above it is created with mode 0700 when absent.
/// `.ryeos/state` must already exist.
pub(super) fn advance_channel_high_water(
    app_root: &Path,
    key: &ChannelKey,
    sequence: u64,
    attestation_hash: &str,
) -> Result<(), PullRefusal> {
    let (directories, path) = key.locate(app_root);
    let guard = high_water_guard(&path);
    let _held = guard.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(seen) = read_high_water_file(&path)? {
        if seen.sequence > sequence {
            return Ok(());
        }
        if seen.sequence == sequence {
            if seen.catalog_publication_attestation_hash == attestation_hash {
                return Ok(());
            }
            return Err(PullRefusal::Coordinate {
                code: "catalog_channel_equivocation_refused",
                detail: format!(
                    "sequence {sequence} of this channel was already admitted for catalog \
                     publication attestation {}; the publisher signed a second coordinate at \
                     the same sequence",
                    seen.catalog_publication_attestation_hash
                ),
            });
        }
    }
    let failed = |error: &dyn std::fmt::Display| {
        PullRefusal::ChannelHighWater(format!("write {}: {error}", path.display()))
    };
    for directory in &directories {
        lillux::create_dir_exact_mode(directory, HIGH_WATER_DIR_MODE)
            .map_err(|error| failed(&format!("{error:#}")))?;
    }
    let text = serde_json::to_vec(&ChannelHighWater {
        sequence,
        catalog_publication_attestation_hash: attestation_hash.to_owned(),
    })
    .map_err(|error| failed(&format!("encode: {error}")))?;
    lillux::atomic_write_with_mode(&path, &text, HIGH_WATER_FILE_MODE)
        .map_err(|error| failed(&error))?;
    Ok(())
}

/// The catalog publication attestations every stored channel high-water
/// names: roots the content-store sweep keeps, so a staged closure survives
/// until a later admitted pointer for its channel replaces it. A record that
/// cannot be read fails the call, so a sweep never runs without one.
pub(crate) fn staged_channel_roots(app_root: &Path) -> anyhow::Result<BTreeSet<String>> {
    let mut roots = BTreeSet::new();
    let base = ChannelKey::base(app_root);
    let mut directories = vec![(base, 0usize)];
    while let Some((directory, depth)) = directories.pop() {
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && depth == 0 => {
                return Ok(roots);
            }
            Err(error) => {
                anyhow::bail!("read {}: {error}", directory.display());
            }
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type()?;
            // registry node / namespace / set / channel.json
            if depth < 3 && kind.is_dir() {
                directories.push((path, depth + 1));
            } else if depth == 3 && kind.is_file() {
                let seen = read_high_water_file(&path)
                    .map_err(|refusal| anyhow::anyhow!("{refusal}"))?
                    .ok_or_else(|| anyhow::anyhow!("{} vanished", path.display()))?;
                roots.insert(seen.catalog_publication_attestation_hash);
            } else {
                anyhow::bail!(
                    "{} is not part of the channel high-water layout",
                    path.display()
                );
            }
        }
    }
    Ok(roots)
}

// ── Step 4: the closure ─────────────────────────────────────────────

/// The hashes the walk from `root` still lacks in the content store, each with
/// whether it is an object (`true`) or a blob; `None` when the closure is
/// complete.
fn missing_members(
    state: &AppState,
    root: &str,
) -> Result<Option<Vec<(String, bool)>>, PullRefusal> {
    let invalid = |detail: String| PullRefusal::Coordinate {
        code: "catalog_closure_invalid",
        detail,
    };
    let report = crate::published::with_cas(state, |cas| {
        crate::objects_read_scope::walk_object_closure(cas, [root.to_owned()])
    })
    .map_err(|error| PullRefusal::ChannelStage(format!("walk the closure: {error:#}")))?;
    if !report.malformed_objects.is_empty() || !report.unsupported_objects.is_empty() {
        return Err(invalid(
            "the fetched closure holds an object this node cannot read or follow".into(),
        ));
    }
    if !report.large_object_hashes.is_empty() {
        return Err(invalid(
            "the closure names large objects, which a keyless fetch does not carry".into(),
        ));
    }
    if report.is_complete() {
        return Ok(None);
    }
    let objects: BTreeSet<&str> = report
        .missing_objects
        .iter()
        .map(|item| item.hash.as_str())
        .collect();
    let blobs: BTreeSet<&str> = report
        .missing_blobs
        .iter()
        .map(|item| item.hash.as_str())
        .collect();
    Ok(Some(
        objects
            .into_iter()
            .map(|hash| (hash.to_owned(), true))
            .chain(blobs.into_iter().map(|hash| (hash.to_owned(), false)))
            .collect(),
    ))
}

/// Store fetched members whose bytes already hashed to their names.
fn store_members(state: &AppState, members: &[(String, bool, Vec<u8>)]) -> Result<(), PullRefusal> {
    let stage = |error: String| PullRefusal::ChannelStage(error);
    let authority = state
        .state_store
        .pinned_state_authority()
        .map_err(|error| stage(format!("{error:#}")))?;
    let _guard = authority
        .acquire_shared_guard()
        .map_err(|error| stage(format!("{error:#}")))?;
    let cas = authority
        .cas_store()
        .map_err(|error| stage(format!("{error:#}")))?;
    for (hash, is_object, bytes) in members {
        let stored = if *is_object {
            cas.store_canonical_object_bytes_bounded(
                bytes,
                ryeos_state::object_closure::REMOTE_CLOSURE_MAX_OBJECT_BYTES as usize,
            )
            .map_err(|error| stage(format!("store object {hash}: {error:#}")))?
        } else {
            cas.put_blob(bytes)
                .map_err(|error| stage(format!("store blob {hash}: {error:#}")))?
                .hash
        };
        if stored != *hash {
            return Err(stage(format!("{hash} was stored under another hash")));
        }
    }
    Ok(())
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, PullRefusal> + Send + 'static,
) -> Result<T, PullRefusal> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| PullRefusal::ChannelStage(format!("a closure worker failed: {error}")))?
}

/// Fetch the closure of `root` from the publication `id`, one GET per object
/// and blob, until the walk from `root` is complete. Each member is hashed
/// against the name it was asked for before it is written to the store.
async fn fetch_closure(
    http: &PublicHttp,
    target: &PullTarget,
    max_read: u64,
    root: &str,
    state: &Arc<AppState>,
) -> Result<(), PullRefusal> {
    let mut fetched_bytes = 0_u64;
    for _ in 0..MAX_CLOSURE_ROUNDS {
        let (walk_state, walk_root) = (state.clone(), root.to_owned());
        let Some(missing) = blocking(move || missing_members(&walk_state, &walk_root)).await?
        else {
            return Ok(());
        };
        if missing.is_empty() {
            return Err(PullRefusal::ChannelStage(
                "the closure is incomplete but names nothing to fetch".into(),
            ));
        }
        let mut fetched = Vec::with_capacity(missing.len());
        for (hash, is_object) in missing {
            let url = format!("{}/published/{}/blob/{hash}", target.origin, target.id);
            let bytes = http.get_bounded(&url, max_read).await?.ok_or_else(|| {
                PullRefusal::BlobMismatch(format!(
                    "{hash} is longer than the {max_read} bytes the record allows a read"
                ))
            })?;
            fetched_bytes = fetched_bytes.saturating_add(bytes.len() as u64);
            if fetched_bytes > MAX_CLOSURE_FETCH_BYTES {
                return Err(PullRefusal::Coordinate {
                    code: "catalog_closure_too_large",
                    detail: format!(
                        "the closure is larger than the {MAX_CLOSURE_FETCH_BYTES} bytes a fetch \
                         may bring in"
                    ),
                });
            }
            if lillux::sha256_hex(&bytes) != hash {
                return Err(PullRefusal::BlobMismatch(format!(
                    "the bytes served for {hash} do not hash to it"
                )));
            }
            fetched.push((hash, is_object, bytes));
        }
        let store_state = state.clone();
        blocking(move || store_members(&store_state, &fetched)).await?;
    }
    Err(PullRefusal::Coordinate {
        code: "catalog_closure_invalid",
        detail: format!("the closure is still incomplete after {MAX_CLOSURE_ROUNDS} fetch rounds"),
    })
}

/// Verify the exact coordinate against the node's catalog high-water for
/// `namespace`, with an object reader over the node's content store and the
/// consumer policy compiled from the applied node policy. A catalog rollback
/// keeps its own code; allow-rollback is never set.
fn verify_coordinate(
    state: &AppState,
    namespace: &str,
    coordinate: &ResolvedSetCoordinate,
) -> Result<u64, PullRefusal> {
    let refused = |error: anyhow::Error| match error.downcast_ref::<CatalogRollbackRefusal>() {
        Some(rollback) => PullRefusal::Coordinate {
            code: rollback.code(),
            detail: rollback.to_string(),
        },
        None => PullRefusal::Coordinate {
            code: "catalog_coordinate_refused",
            detail: format!("{error:#}"),
        },
    };
    let app_root = &state.config.app_root;
    let completion = ryeos_node::verify_init_completion(app_root)
        .map_err(refused)?
        .ok_or_else(|| {
            refused(anyhow::anyhow!(
                "this node has no verified initialization completion"
            ))
        })?;
    let policy = CurrentConsumerPublicationPolicy::from_verified_snapshot(
        &state.node_policy,
        &state.engine.node_trust_store,
        namespace,
        &completion.operator_fingerprint,
    )
    .map_err(refused)?;
    let authority = state
        .state_store
        .pinned_state_authority()
        .map_err(|error| PullRefusal::ChannelStage(format!("{error:#}")))?;
    let _guard = authority
        .acquire_shared_guard()
        .map_err(|error| PullRefusal::ChannelStage(format!("{error:#}")))?;
    let cas = authority
        .cas_store()
        .map_err(|error| PullRefusal::ChannelStage(format!("{error:#}")))?;
    let active = ryeos_node::bundle_set_update::load_active_published_set(app_root, &cas)
        .map_err(refused)?;
    let high_water = active
        .as_ref()
        .and_then(|(selection, _, _)| selection.catalog_high_water.get(namespace));
    verify_exact_coordinate(coordinate, namespace, high_water, false, &cas, &policy)
        .map(|resolution| resolution.catalog_publication_sequence)
        .map_err(refused)
}

// ── The pull ────────────────────────────────────────────────────────

/// What steps 1 to 3 resolved a channel to.
#[derive(Debug)]
pub(super) struct ResolvedChannel {
    pub key: ChannelKey,
    pub namespace: String,
    pub sequence: u64,
    pub not_after: String,
    pub coordinate: ChannelPointerCoordinate,
    pub pointer_hash: String,
    pub max_read: u64,
}

fn coordinate_json(coordinate: &ChannelPointerCoordinate) -> Value {
    json!({
        "catalog_publication_attestation_hash": coordinate.catalog_publication_attestation_hash,
        "catalog_publication_hash": coordinate.catalog_publication_hash,
        "catalog_snapshot_hash": coordinate.catalog_snapshot_hash,
        "set_attestation_hash": coordinate.set_attestation_hash,
        "set_hash": coordinate.set_hash,
    })
}

pub(super) fn receipt(
    status: &str,
    resolved: &ResolvedChannel,
    indexed: &IndexedPull,
    target: &PullTarget,
    pins: &Pins,
) -> Value {
    let mut receipt = json!({
        "status": status,
        "registry": indexed.registry,
        "registry_node": pins.node,
        "catalog_namespace": resolved.namespace,
        "set": resolved.key.set_name,
        "channel": resolved.key.channel,
        "sequence": resolved.sequence,
        "not_after": resolved.not_after,
        "coordinate": coordinate_json(&resolved.coordinate),
        "publication_id": target.id,
        "record_hash": pins.expect,
        "pointer_hash": resolved.pointer_hash,
        "index_sequence": indexed.sequence,
    });
    if status == "native_install_staged" {
        receipt["statement"] = json!(NATIVE_STAGE_STATEMENT);
    }
    receipt
}

/// Steps 1 to 3: the exact coordinate the registry's pointer for the entry
/// names, once the record, the signer and the sequence are accepted.
#[allow(clippy::too_many_arguments)]
pub(super) async fn resolve_channel(
    http: &PublicHttp,
    key_doc: &PublicKeyDoc,
    pins: &Pins,
    target: &PullTarget,
    indexed: &IndexedPull,
    app_root: &Path,
    catalog_publisher: &(dyn Fn(&str) -> Option<String> + Sync),
    trust: &TrustStore,
) -> HandlerResult<ResolvedChannel> {
    let refuse = PullRefusal::into_handler_error;
    let node_key = check_public_key(key_doc, &pins.node).map_err(refuse)?;
    let described = http
        .get_json(
            &format!("{}/published/{}", target.origin, target.id),
            DESCRIBE_MAX_BYTES,
        )
        .await
        .map_err(refuse)?;
    let (served, pointer_hash) =
        verify_pointer_record(&described, &node_key, pins, lillux::time::unix_secs_now())
            .map_err(refuse)?;
    if served.record.id != target.id {
        return Err(refuse(PullRefusal::Malformed(
            "the record's id is not the id in the URL".into(),
        )));
    }
    check_entry_against_pointer_record(&indexed.entry, &served.record).map_err(refuse)?;

    let blob_url = format!(
        "{}/published/{}/blob/{pointer_hash}",
        target.origin, target.id
    );
    let bytes = http
        .get_bounded(&blob_url, MAX_CATALOG_CHANNEL_POINTER_BYTES as u64)
        .await
        .map_err(refuse)?
        .ok_or_else(|| {
            refuse(PullRefusal::BlobMismatch(
                "the pointer is longer than a pointer document may be".into(),
            ))
        })?;
    if lillux::sha256_hex(&bytes) != pointer_hash {
        return Err(refuse(PullRefusal::HashMismatch(
            "the served pointer does not hash to the record's pointer_hash".into(),
        )));
    }

    let pointer = admit_pointer(
        &bytes,
        &served.record,
        &indexed.entry,
        catalog_publisher,
        trust,
    )
    .map_err(refuse)?;

    let key = ChannelKey::for_pointer(&pins.node, &pointer).map_err(refuse)?;
    let seen = read_channel_high_water(app_root, &key).map_err(refuse)?;
    check_pointer_current(&pointer, &key, seen, lillux::time::unix_secs_now()).map_err(refuse)?;
    Ok(ResolvedChannel {
        key,
        namespace: pointer.body.catalog_namespace.clone(),
        sequence: pointer.body.sequence,
        not_after: pointer.body.not_after.clone(),
        coordinate: pointer.body.coordinate.clone(),
        pointer_hash,
        max_read: served.record.limits.max_bytes_per_read,
    })
}

/// The native pull of one channel entry: resolve it, and unless `resolve_only`
/// fetch and verify its closure and advance the channel's high-water.
pub(super) async fn pull_channel(
    http: PublicHttp,
    key_doc: PublicKeyDoc,
    pins: Pins,
    target: PullTarget,
    indexed: IndexedPull,
    resolve_only: bool,
    state: &Arc<AppState>,
) -> HandlerResult<Value> {
    let refuse = PullRefusal::into_handler_error;
    let publisher = |namespace: &str| policy_catalog_publisher(state, namespace);
    let resolved = resolve_channel(
        &http,
        &key_doc,
        &pins,
        &target,
        &indexed,
        &state.config.app_root,
        &publisher,
        &state.engine.node_trust_store,
    )
    .await?;
    if resolve_only {
        return Ok(receipt(
            "native_channel_resolved",
            &resolved,
            &indexed,
            &target,
            &pins,
        ));
    }
    fetch_closure(
        &http,
        &target,
        resolved.max_read,
        &resolved.coordinate.catalog_publication_attestation_hash,
        state,
    )
    .await
    .map_err(refuse)?;
    let coordinate = ResolvedSetCoordinate {
        catalog_publication_attestation_hash: resolved
            .coordinate
            .catalog_publication_attestation_hash
            .clone(),
        catalog_publication_hash: resolved.coordinate.catalog_publication_hash.clone(),
        catalog_snapshot_hash: resolved.coordinate.catalog_snapshot_hash.clone(),
        set_attestation_hash: resolved.coordinate.set_attestation_hash.clone(),
        set_hash: resolved.coordinate.set_hash.clone(),
    };
    let (verify_state, verify_namespace) = (state.clone(), resolved.namespace.clone());
    let catalog_sequence =
        blocking(move || verify_coordinate(&verify_state, &verify_namespace, &coordinate))
            .await
            .map_err(refuse)?;
    // The pointer's sequence is the catalog publication's own, which only
    // rises; a pointer that states another cannot be ordered against it.
    if catalog_sequence != resolved.sequence {
        return Err(refuse(PullRefusal::Coordinate {
            code: "catalog_channel_sequence_mismatch",
            detail: format!(
                "the pointer states sequence {} but the catalog publication it names is \
                 sequence {catalog_sequence}",
                resolved.sequence
            ),
        }));
    }
    advance_channel_high_water(
        &state.config.app_root,
        &resolved.key,
        resolved.sequence,
        &resolved.coordinate.catalog_publication_attestation_hash,
    )
    .map_err(refuse)?;
    Ok(receipt(
        "native_install_staged",
        &resolved,
        &indexed,
        &target,
        &pins,
    ))
}
