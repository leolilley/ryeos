//! The `/published` read routes: what a stranger may fetch of a publication.
//!
//! This is its own route table, built here in code. It is not read from bundle
//! route YAML, so no bundle can add a route to it, and it is matched before
//! the bundle-driven table is consulted. Its handlers take no caller: no
//! signed request, session, seat, thread, journal, vault or policy is read,
//! except the one node-policy number that caps the bytes served in a day.
//!
//! A read walks these checks in order: the publication exists, is not retired,
//! has not passed `not_after`, and its recorded operator key is still an
//! active operator; then, for a blob, the requested hash is looked up in the
//! record's closure, derived in memory. A bundle export's closure is its
//! frozen manifest and every entry blob. A catalog channel pointer's closure
//! is the pointer document and the catalog publication closure its coordinate
//! names. Any blob request outside a live record's closure is refused with
//! `object_not_in_scope`: the same status and code whatever the hash is,
//! whether or not the store holds it, and whether the record named is
//! unknown, retired, expired or no longer backed by an active operator, so a
//! closure is served only while a live record names it. Nothing about the
//! requested hash is read before that answer. Bytes are reserved against the
//! node-wide rolling 24-hour cap before they are read and served, and one read
//! never exceeds the record's `max_bytes_per_read`.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use axum::extract::Request;
use axum::http::{Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ryeos_app::state::AppState;
use ryeos_engine::bundle_requirement::BundleRequirement;
use ryeos_engine::trust::{
    CatalogChannelPointerBody, Closure, INDEX_VALIDITY_SECS, IndexEntry, IndexLane,
    MAX_CATALOG_CHANNEL_POINTER_BYTES, MAX_PUBLICATION_MANIFEST_BYTES, PUBLICATION_INDEX_SCHEMA,
    PublicationIndexBody, PublicationLedger, PublicationManifest, PublicationRecord,
    PublicationRefusal, PublicationRoot, PublicationStatus, ServedIndex,
    SignedCatalogChannelPointer, StoredPublication, is_publication_hash, is_publication_id,
    load_publication, served_ledger_path,
};
use ryeos_node_runtime::node_policy::sections::publication::PublicationPolicy;
use serde_json::{Value, json};

mod node;

/// The path prefix this table owns.
pub const PUBLISHED_PREFIX: &str = "/published";

const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// How many reservations are appended before the journal is rewritten.
const COMPACT_AFTER_APPENDS: usize = 8192;
/// Most manifests kept derived in memory.
const MAX_CACHED_MANIFESTS: usize = 16;

/// Whether `path` belongs to this table.
pub fn is_published_path(path: &str) -> bool {
    path == PUBLISHED_PREFIX
        || path
            .strip_prefix(PUBLISHED_PREFIX)
            .is_some_and(|rest| rest.starts_with('/'))
}

// ── The route table ─────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishedRoute {
    List,
    Index,
    Describe,
    Blob,
    Node,
}

/// Every route this table serves, all GET. A `{name}` segment captures.
pub const PUBLISHED_ROUTES: &[(PublishedRoute, &str)] = &[
    (PublishedRoute::List, "/published"),
    // The literal route is matched before the capturing one.
    (PublishedRoute::Index, "/published/index"),
    (PublishedRoute::Node, "/published/node"),
    (PublishedRoute::Describe, "/published/{id}"),
    (PublishedRoute::Blob, "/published/{id}/blob/{hash}"),
];

/// Match `path` against the table.
pub fn match_route(path: &str) -> Option<(PublishedRoute, BTreeMap<&'static str, String>)> {
    let path = path
        .strip_suffix('/')
        .filter(|p| !p.is_empty())
        .unwrap_or(path);
    let given: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    'routes: for (route, pattern) in PUBLISHED_ROUTES {
        let wanted: Vec<&'static str> = pattern.trim_start_matches('/').split('/').collect();
        if wanted.len() != given.len() {
            continue;
        }
        let mut captures = BTreeMap::new();
        for (want, got) in wanted.iter().zip(&given) {
            if let Some(name) = want.strip_prefix('{').and_then(|w| w.strip_suffix('}')) {
                if got.is_empty() {
                    continue 'routes;
                }
                captures.insert(name, (*got).to_owned());
            } else if want != got {
                continue 'routes;
            }
        }
        return Some((*route, captures));
    }
    None
}

// ── The daily byte cap ──────────────────────────────────────────────

/// Mode of a served-bytes journal: node state, owner-only. Set when the file is
/// created and on every open, never left to the umask.
pub const LEDGER_FILE_MODE: u32 = 0o600;
/// Mode of a journal's directory when the journal creates it.
pub const LEDGER_DIR_MODE: u32 = 0o700;

/// A rolling 24-hour journal of bytes reserved by reads, kept in a file so a
/// restart does not reset the day. A reservation is made before the bytes are
/// read and is never returned: bytes that were reserved and then not served
/// still count, so the cap bounds the worst case.
#[derive(Debug)]
pub struct ByteLedger {
    path: PathBuf,
    entries: VecDeque<(i64, u64)>,
    sum: u64,
    appended: usize,
}

/// A reservation that did not fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapExhausted {
    pub used: u64,
    pub cap: u64,
}

impl ByteLedger {
    pub fn load(path: PathBuf, now_ms: i64) -> Self {
        let mut ledger = Self {
            path,
            entries: VecDeque::new(),
            sum: 0,
            appended: 0,
        };
        if let Ok(text) = std::fs::read_to_string(&ledger.path) {
            for line in text.lines() {
                let mut parts = line.split(' ');
                if let (Some(at), Some(bytes), None) = (parts.next(), parts.next(), parts.next())
                    && let (Ok(at), Ok(bytes)) = (at.parse::<i64>(), bytes.parse::<u64>())
                {
                    ledger.entries.push_back((at, bytes));
                    ledger.sum = ledger.sum.saturating_add(bytes);
                }
            }
        }
        ledger.prune(now_ms);
        ledger
    }

    fn prune(&mut self, now_ms: i64) {
        while let Some((at, bytes)) = self.entries.front().copied() {
            if at > now_ms.saturating_sub(DAY_MS) {
                break;
            }
            self.entries.pop_front();
            self.sum = self.sum.saturating_sub(bytes);
        }
    }

    /// Bytes reserved in the last 24 hours.
    pub fn used(&mut self, now_ms: i64) -> u64 {
        self.prune(now_ms);
        self.sum
    }

    /// Reserve `bytes` against `cap`, recording it durably, or refuse.
    pub fn reserve(
        &mut self,
        now_ms: i64,
        bytes: u64,
        cap: u64,
    ) -> Result<Result<(), CapExhausted>, String> {
        self.prune(now_ms);
        if self.sum.saturating_add(bytes) > cap {
            return Ok(Err(CapExhausted {
                used: self.sum,
                cap,
            }));
        }
        self.append(now_ms, bytes)?;
        self.entries.push_back((now_ms, bytes));
        self.sum = self.sum.saturating_add(bytes);
        Ok(Ok(()))
    }

    fn append(&mut self, now_ms: i64, bytes: u64) -> Result<(), String> {
        use std::io::Write as _;
        if self.appended >= COMPACT_AFTER_APPENDS {
            let mut text = String::new();
            for (at, size) in &self.entries {
                text.push_str(&format!("{at} {size}\n"));
            }
            text.push_str(&format!("{now_ms} {bytes}\n"));
            lillux::atomic_write_with_mode(&self.path, text.as_bytes(), LEDGER_FILE_MODE)
                .map_err(|error| format!("compact the served-bytes journal: {error:?}"))?;
            self.appended = 0;
            return Ok(());
        }
        if let Some(parent) = self.path.parent() {
            lillux::create_dir_exact_mode(parent, LEDGER_DIR_MODE).map_err(|error| {
                format!("create the served-bytes journal's directory: {error:#}")
            })?;
        }
        let mut file = lillux::open_append_exact_mode(&self.path, LEDGER_FILE_MODE)
            .map_err(|error| format!("open the served-bytes journal: {error:#}"))?;
        file.write_all(format!("{now_ms} {bytes}\n").as_bytes())
            .map_err(|error| format!("append to the served-bytes journal: {error}"))?;
        self.appended += 1;
        Ok(())
    }
}

type SharedLedger = Arc<Mutex<ByteLedger>>;

fn ledger_for(app_root: &Path, now_ms: i64) -> SharedLedger {
    static LEDGERS: OnceLock<Mutex<HashMap<PathBuf, SharedLedger>>> = OnceLock::new();
    let mut map = LEDGERS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    map.entry(app_root.to_path_buf())
        .or_insert_with(|| {
            Arc::new(Mutex::new(ByteLedger::load(
                served_ledger_path(app_root),
                now_ms,
            )))
        })
        .clone()
}

// ── The in-flight limit ─────────────────────────────────────────────

/// A node-wide limit on `/published` requests worked at once. The table sits
/// outside the bundle-driven route table, whose per-route semaphore therefore
/// does not cover it, and the outer router carries no concurrency layer.
fn limiter_for(app_root: &Path, size: u32) -> Arc<tokio::sync::Semaphore> {
    static LIMITERS: OnceLock<Mutex<HashMap<PathBuf, Arc<tokio::sync::Semaphore>>>> =
        OnceLock::new();
    LIMITERS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .entry(app_root.to_path_buf())
        .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(size as usize)))
        .clone()
}

/// Take one in-flight slot or answer `publication_busy`.
fn take_slot(
    limiter: &Arc<tokio::sync::Semaphore>,
) -> Result<tokio::sync::OwnedSemaphorePermit, Refused> {
    limiter.clone().try_acquire_owned().map_err(|_| {
        let mut refused = Refused::new(StatusCode::SERVICE_UNAVAILABLE, "publication_busy");
        refused.retry_after = true;
        refused
    })
}

// ── Derived manifests ───────────────────────────────────────────────

/// A frozen manifest read from the content store, verified against its hash,
/// with the closure derived from it.
#[derive(Debug)]
pub struct LoadedManifest {
    pub bytes: Vec<u8>,
    pub manifest: PublicationManifest,
    pub closure: Closure,
}

fn manifest_cache() -> &'static Mutex<HashMap<String, Arc<LoadedManifest>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Arc<LoadedManifest>>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// Run `f` with the node's content store under the shared guard.
pub(crate) fn with_cas<T>(
    app: &AppState,
    f: impl FnOnce(&lillux::cas::CasStore) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let authority = app.state_store.with_state_db(|db| db.pinned_authority())?;
    let _guard = authority.acquire_shared_guard()?;
    let cas = authority.cas_store()?;
    f(&cas)
}

/// The manifest object `manifest_hash` names, verified and derived. The
/// derivation depends only on the hash-checked bytes, so it is cached by hash.
pub(crate) fn load_manifest(
    app: &AppState,
    manifest_hash: &str,
) -> Result<Arc<LoadedManifest>, PublicationRefusal> {
    if let Some(found) = manifest_cache()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(manifest_hash)
    {
        return Ok(found.clone());
    }
    let bytes = with_cas(app, |cas| {
        cas.get_object_bytes_bounded(manifest_hash, MAX_PUBLICATION_MANIFEST_BYTES)
    })
    .map_err(|error| PublicationRefusal::Store(format!("{error:#}")))?
    .ok_or_else(|| PublicationRefusal::Store("the frozen manifest is not in the store".into()))?;
    let (manifest, closure) = PublicationManifest::from_object_bytes(manifest_hash, &bytes)?;
    let loaded = Arc::new(LoadedManifest {
        bytes,
        manifest,
        closure,
    });
    let mut cache = manifest_cache().lock().unwrap_or_else(|p| p.into_inner());
    if cache.len() >= MAX_CACHED_MANIFESTS {
        cache.clear();
    }
    cache.insert(manifest_hash.to_owned(), loaded.clone());
    Ok(loaded)
}

// ── Channel pointer closures ────────────────────────────────────────

/// Most pointer closures kept derived in memory.
const MAX_CACHED_POINTER_CLOSURES: usize = 16;

/// A catalog channel pointer read from the content store, with the closure a
/// publication of it serves: the pointer document itself plus the catalog
/// publication closure its coordinate names, walked from the catalog
/// publication attestation.
#[derive(Debug)]
pub struct PointerClosure {
    pub pointer_hash: String,
    /// The pointer's exact stored bytes.
    pub bytes: Vec<u8>,
    /// The pointer as parsed. Its signature was verified when it was
    /// published; nothing here re-verifies it.
    pub pointer: SignedCatalogChannelPointer,
    /// Objects of the catalog publication closure the store holds.
    pub objects: BTreeSet<String>,
    /// Blobs of the catalog publication closure the store holds.
    pub blobs: BTreeSet<String>,
    /// Whether the walk found every object and blob it reached, with none
    /// malformed or of a kind it cannot follow.
    pub complete: bool,
}

/// What one member of a pointer closure is in the content store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointerClosureMember {
    /// The pointer document, held as a blob and kept in memory.
    Pointer,
    /// An object of the catalog publication closure.
    Object,
    /// A blob of the catalog publication closure.
    Blob,
}

impl PointerClosure {
    /// What `hash` is in this closure, or `None` when it is outside it.
    pub fn member(&self, hash: &str) -> Option<PointerClosureMember> {
        if hash == self.pointer_hash {
            Some(PointerClosureMember::Pointer)
        } else if self.objects.contains(hash) {
            Some(PointerClosureMember::Object)
        } else if self.blobs.contains(hash) {
            Some(PointerClosureMember::Blob)
        } else {
            None
        }
    }
}

fn pointer_closure_cache() -> &'static Mutex<HashMap<String, Arc<PointerClosure>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Arc<PointerClosure>>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// The pointer document `pointer_hash` names, read bounded from the store and
/// parsed without a key. The bytes are checked against the hash by the read.
pub(crate) fn load_pointer(
    app: &AppState,
    pointer_hash: &str,
) -> Result<(Vec<u8>, SignedCatalogChannelPointer), PublicationRefusal> {
    let bytes = with_cas(app, |cas| {
        cas.get_blob_bounded(pointer_hash, MAX_CATALOG_CHANNEL_POINTER_BYTES as u64)
    })
    .map_err(|error| PublicationRefusal::Store(format!("{error:#}")))?
    .ok_or_else(|| PublicationRefusal::Store("the channel pointer is not in the store".into()))?;
    let pointer = SignedCatalogChannelPointer::parse_unverified(&bytes).map_err(|refusal| {
        PublicationRefusal::Store(format!(
            "the stored channel pointer is unreadable: {refusal}"
        ))
    })?;
    Ok((bytes, pointer))
}

/// The closure of the pointer `pointer_hash` names. Only a complete closure is
/// cached, by pointer hash: the derivation depends only on content-addressed
/// objects, so a complete one cannot change.
pub(crate) fn pointer_closure(
    app: &AppState,
    pointer_hash: &str,
) -> Result<Arc<PointerClosure>, PublicationRefusal> {
    if let Some(found) = pointer_closure_cache()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(pointer_hash)
    {
        return Ok(found.clone());
    }
    let (bytes, pointer) = load_pointer(app, pointer_hash)?;
    let root = pointer
        .body
        .coordinate
        .catalog_publication_attestation_hash
        .clone();
    let report = with_cas(app, |cas| {
        crate::objects_read_scope::walk_object_closure(cas, [root])
    })
    .map_err(|error| PublicationRefusal::Store(format!("{error:#}")))?;
    let complete = report.is_complete();
    let missing_objects: BTreeSet<&str> = report
        .missing_objects
        .iter()
        .map(|item| item.hash.as_str())
        .collect();
    let missing_blobs: BTreeSet<&str> = report
        .missing_blobs
        .iter()
        .map(|item| item.hash.as_str())
        .collect();
    let objects = report
        .object_hashes
        .iter()
        .filter(|hash| !missing_objects.contains(hash.as_str()))
        .cloned()
        .collect();
    let blobs = report
        .blob_hashes
        .iter()
        .filter(|hash| !missing_blobs.contains(hash.as_str()))
        .cloned()
        .collect();
    let closure = Arc::new(PointerClosure {
        pointer_hash: pointer_hash.to_owned(),
        bytes,
        pointer,
        objects,
        blobs,
        complete,
    });
    if complete {
        let mut cache = pointer_closure_cache()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if cache.len() >= MAX_CACHED_POINTER_CLOSURES {
            cache.clear();
        }
        cache.insert(pointer_hash.to_owned(), closure.clone());
    }
    Ok(closure)
}

/// What the content store must keep for the live publications.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublicationRoots {
    /// Object roots: each walked through its registered links.
    pub objects: BTreeSet<String>,
    /// Blob roots: kept as they are, never parsed.
    pub blobs: BTreeSet<String>,
}

/// The roots that keep the whole closure of every publication that is
/// neither retired nor past `not_after` at `now`. A bundle export is rooted at
/// its frozen manifest object, which reaches every entry blob through its
/// links. A catalog channel pointer is rooted at the pointer blob and at the
/// catalog publication attestation its coordinate names, which reaches that
/// publication's closure. A store or pointer that cannot be read fails the
/// call, so a sweep never runs without a live record's roots.
pub fn live_publication_roots(app: &AppState, now: u64) -> anyhow::Result<PublicationRoots> {
    let ledger = PublicationLedger::load(
        &app.config.app_root,
        &app.identity.signing_key().verifying_key(),
    )
    .map_err(|error| anyhow::anyhow!("read the publication store: {error}"))?;
    let mut roots = PublicationRoots::default();
    for stored in ledger.live_publications(now) {
        match &stored.record.root {
            PublicationRoot::BundleExport { manifest_hash } => {
                roots.objects.insert(manifest_hash.clone());
            }
            PublicationRoot::CatalogChannelPointer { pointer_hash } => {
                let (_, pointer) = load_pointer(app, pointer_hash).map_err(|error| {
                    anyhow::anyhow!(
                        "read the channel pointer of publication {}: {error}",
                        stored.record.id
                    )
                })?;
                roots.blobs.insert(pointer_hash.clone());
                roots
                    .objects
                    .insert(pointer.body.coordinate.catalog_publication_attestation_hash);
            }
            PublicationRoot::QualifiedProduct {
                product_publication_hash,
                testimony_hash,
            } => {
                roots.objects.insert(product_publication_hash.clone());
                roots.objects.insert(testimony_hash.clone());
            }
        }
    }
    Ok(roots)
}

/// What a describe of a channel pointer publication discloses of the
/// pointer: the six catalog fields, the coordinate, the sequence and
/// `not_after`, and nothing else.
fn pointer_disclosure(body: &CatalogChannelPointerBody) -> Value {
    json!({
        "catalog_namespace": body.catalog_namespace,
        "catalog_publication_attestation_hash": body.catalog_publication_attestation_hash,
        "catalog_snapshot_hash": body.catalog_snapshot_hash,
        "set_name": body.set_name,
        "channel": body.channel,
        "set_attestation_hash": body.set_attestation_hash,
        "coordinate": body.coordinate,
        "sequence": body.sequence,
        "not_after": body.not_after,
    })
}

// ── Answers ─────────────────────────────────────────────────────────

#[derive(Debug)]
struct Refused {
    status: StatusCode,
    code: &'static str,
    extra: Value,
    retry_after: bool,
}

impl Refused {
    fn new(status: StatusCode, code: &'static str) -> Self {
        Self {
            status,
            code,
            extra: json!({}),
            retry_after: false,
        }
    }

    fn with(mut self, extra: Value) -> Self {
        self.extra = extra;
        self
    }

    /// Anything that went wrong inside the node. The cause stays in the log;
    /// a stranger is told only that the publication is unavailable.
    fn unavailable(cause: impl std::fmt::Display) -> Self {
        tracing::error!(cause = %cause, "published read failed");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "publication_unavailable")
    }

    fn out_of_scope() -> Self {
        Self::new(StatusCode::NOT_FOUND, "object_not_in_scope")
    }

    fn from_refusal(refusal: PublicationRefusal) -> Self {
        match refusal {
            PublicationRefusal::NotFound => {
                Self::new(StatusCode::NOT_FOUND, "publication_not_found")
            }
            PublicationRefusal::Retired { retired_at, reason } => {
                Self::new(StatusCode::GONE, "publication_retired")
                    .with(json!({ "retired_at": retired_at, "reason": reason.as_str() }))
            }
            PublicationRefusal::Expired => Self::new(StatusCode::GONE, "publication_expired"),
            PublicationRefusal::SignerNotOperator => {
                Self::new(StatusCode::FORBIDDEN, "publication_signer_not_operator")
            }
            PublicationRefusal::PublisherKeyMismatch { .. } => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "publication_publisher_key_mismatch",
            ),
            PublicationRefusal::RootKindUnsupported { found, .. } => {
                Self::new(StatusCode::NOT_FOUND, "publication_root_kind_unsupported")
                    .with(json!({ "root_kind": found.as_str() }))
            }
            other => Self::unavailable(other),
        }
    }

    fn into_response(self) -> Response {
        let mut body = json!({ "code": self.code });
        if let (Some(into), Some(from)) = (body.as_object_mut(), self.extra.as_object()) {
            into.extend(from.clone());
        }
        let mut response = (self.status, axum::Json(json!({ "error": body }))).into_response();
        if self.retry_after {
            response.headers_mut().insert(
                header::RETRY_AFTER,
                header::HeaderValue::from_static("3600"),
            );
        }
        response
    }
}

struct Served {
    content_type: &'static str,
    bytes: Vec<u8>,
}

impl Served {
    fn json(value: &Value) -> Result<Self, Refused> {
        Ok(Self {
            content_type: "application/json",
            bytes: serde_json::to_vec(value).map_err(Refused::unavailable)?,
        })
    }
}

fn reserve(app: &AppState, bytes: u64) -> Result<(), Refused> {
    let cap = app
        .node_policy
        .require::<PublicationPolicy>()
        .map_err(Refused::unavailable)?
        .daily_bytes;
    let now_ms = lillux::time::timestamp_millis();
    let ledger = ledger_for(&app.config.app_root, now_ms);
    let outcome = ledger
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .reserve(now_ms, bytes, cap)
        .map_err(Refused::unavailable)?;
    match outcome {
        Ok(()) => Ok(()),
        Err(_) => {
            let mut refused =
                Refused::new(StatusCode::TOO_MANY_REQUESTS, "publication_quota_exhausted");
            refused.retry_after = true;
            Err(refused)
        }
    }
}

/// The live publication `id`, whose operator key is still active, or the
/// refusal that says why there is none.
fn load_live_record(app: &AppState, id: &str) -> Result<StoredPublication, PublicationRefusal> {
    let node_key = app.identity.signing_key().verifying_key();
    let state = load_publication(&app.config.app_root, &node_key, id)?;
    let stored = state.live(lillux::time::unix_secs_now())?.clone();
    stored.check_operator(&app.engine.trust_store)?;
    Ok(stored)
}

/// [`load_live_record`], answered as a describe answers.
fn load_live(app: &AppState, id: &str) -> Result<StoredPublication, Refused> {
    load_live_record(app, id).map_err(Refused::from_refusal)
}

fn list(app: &AppState) -> Result<Served, Refused> {
    let node_key = app.identity.signing_key().verifying_key();
    let ledger =
        PublicationLedger::load(&app.config.app_root, &node_key).map_err(Refused::from_refusal)?;
    let now = lillux::time::unix_secs_now();
    let mut live: Vec<Value> = Vec::new();
    for stored in &ledger.publications {
        let state = ledger.state_of(&stored.record.id);
        if matches!(state.status(now), PublicationStatus::Live(_))
            && stored.check_operator(&app.engine.trust_store).is_ok()
        {
            live.push(json!({
                "id": stored.record.id,
                "root_kind": stored.record.root_kind().as_str(),
                "bundle_name": stored.record.bundle_name,
                "version": stored.record.version,
                "not_after": stored.record.not_after,
            }));
        }
    }
    live.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    let served = Served::json(&json!({ "publications": live }))?;
    reserve(app, served.bytes.len() as u64)?;
    Ok(served)
}

/// What the index remembers between requests: the sequence it last served and
/// the digest of the entries that sequence named. The sequence moves up only
/// when the entries change, so it is stable across requests and restarts.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct IndexState {
    sequence: u64,
    entries_digest: String,
}

fn index_state_path(app_root: &Path) -> PathBuf {
    ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf())
        .state()
        .join("publication-index.state")
}

/// The sequence for `entries_digest`: the stored one if the entries are
/// unchanged, else the next, written durably before it is served. Serialized
/// per app root.
fn index_sequence(app_root: &Path, entries_digest: &str) -> Result<u64, String> {
    static GUARDS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let guard = GUARDS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .entry(app_root.to_path_buf())
        .or_default()
        .clone();
    let _held = guard.lock().unwrap_or_else(|p| p.into_inner());
    let path = index_state_path(app_root);
    // A missing state starts the sequence; a state that is present and
    // unreadable is refused, never reset, because a reset sequence would be
    // refused by every puller that has seen a higher one.
    let current: IndexState = match std::fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text).map_err(|e| {
            format!(
                "the index state at {} is unreadable ({e}); the index sequence is not reset. \
                 Restore the file, or write {{\"sequence\": N, \"entries_digest\": \"\"}} \
                 with N above the last sequence this node served",
                path.display()
            )
        })?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => IndexState::default(),
        Err(error) => return Err(format!("read the index state: {error}")),
    };
    if current.sequence > 0 && current.entries_digest == entries_digest {
        return Ok(current.sequence);
    }
    let next = IndexState {
        sequence: current.sequence.saturating_add(1),
        entries_digest: entries_digest.to_owned(),
    };
    let text = serde_json::to_string(&next).map_err(|e| format!("encode the index state: {e}"))?;
    lillux::atomic_fs::atomic_write_private(&path, text.as_bytes())
        .map_err(|e| format!("write the index state: {e}"))?;
    Ok(next.sequence)
}

/// The bundle manifest's path inside a frozen export.
const BUNDLE_MANIFEST_PATH: &str = ".ryeos/manifest.yaml";

type Requires = Arc<Vec<BundleRequirement>>;

/// Cached by export manifest hash, up to one per entry an index can list.
fn requires_cache() -> &'static Mutex<HashMap<String, Requires>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Requires>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// The `requires_bundles` of the bundle manifest a frozen export carries, read
/// from the store, checked against its entry hash and parsed by the same
/// reader the puller uses. It depends only on hash-checked bytes, so it is
/// cached by the export manifest's hash.
fn frozen_requires(app: &AppState, loaded: &LoadedManifest) -> Result<Requires, String> {
    let key = loaded.closure.manifest_hash().to_owned();
    if let Some(found) = requires_cache()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&key)
    {
        return Ok(found.clone());
    }
    let entry = loaded
        .manifest
        .entries
        .iter()
        .find(|entry| entry.path == BUNDLE_MANIFEST_PATH)
        .ok_or_else(|| format!("the export has no {BUNDLE_MANIFEST_PATH}"))?;
    let bytes = with_cas(app, |cas| cas.get_blob_bounded(&entry.hash, entry.size))
        .map_err(|error| format!("read the bundle manifest: {error:#}"))?
        .ok_or_else(|| "the bundle manifest is not in the store".to_owned())?;
    if lillux::sha256_hex(&bytes) != entry.hash {
        return Err("the bundle manifest does not hash to its entry".into());
    }
    let text =
        std::str::from_utf8(&bytes).map_err(|_| "the bundle manifest is not UTF-8".to_owned())?;
    let manifest = ryeos_bundle::manifest::parse_manifest_text(
        text,
        Path::new(BUNDLE_MANIFEST_PATH),
        &loaded.manifest.bundle_name,
    )
    .map_err(|error| format!("the bundle manifest: {error:#}"))?;
    let requires = Arc::new(manifest.requires_bundles);
    let mut cache = requires_cache().lock().unwrap_or_else(|p| p.into_inner());
    if cache.len() >= ryeos_engine::trust::MAX_INDEX_ENTRIES {
        cache.clear();
    }
    cache.insert(key, requires.clone());
    Ok(requires)
}

/// What a publication's root object adds to its index entry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RootListing {
    publisher: String,
    requires: Vec<BundleRequirement>,
}

/// The listing of a catalog channel pointer root: the bytes must be the
/// object `pointer_hash` names, parse as a pointer, and name the record's own
/// set and channel. The publisher is the catalog publisher the pointer names;
/// as with a bundle export's publisher it is a hint, and a reader verifies the
/// pointer under the key it trusts. A set requires no bundles here.
fn pointer_listing(
    record: &PublicationRecord,
    pointer_hash: &str,
    bytes: &[u8],
) -> Result<RootListing, String> {
    if lillux::sha256_hex(bytes) != pointer_hash {
        return Err("the pointer bytes do not hash to the record's pointer_hash".into());
    }
    let pointer =
        SignedCatalogChannelPointer::parse_unverified(bytes).map_err(|error| error.to_string())?;
    record
        .check_publisher_key(&pointer.publisher)
        .map_err(|error| error.to_string())?;
    if pointer.body.set_name != record.bundle_name || pointer.body.channel != record.version {
        return Err("the pointer names another set or channel than the record".into());
    }
    Ok(RootListing {
        publisher: pointer.publisher,
        requires: Vec::new(),
    })
}

/// One index entry for `record`. The lane follows the root kind: a catalog
/// channel pointer is listed in the native lane, a bundle export in the
/// publication lane.
fn index_entry(
    record: &PublicationRecord,
    record_hash: String,
    listing: RootListing,
) -> IndexEntry {
    let root_kind = record.root_kind();
    IndexEntry {
        lane: IndexLane::for_root_kind(root_kind),
        root_kind,
        id: record.id.clone(),
        record_hash,
        name: record.bundle_name.clone(),
        version: record.version.clone(),
        publisher: listing.publisher,
        requires: listing.requires,
        not_after: record.not_after.clone(),
    }
}

/// The node-signed index of the live publications, by root kind, name and
/// version. It is derived here from the same checks `list` applies. A bundle
/// export entry's publisher is read from the frozen manifest the record
/// binds, and its requirements from the bundle manifest that frozen manifest
/// carries; a catalog channel pointer entry's publisher from the pointer.
fn index(app: &AppState) -> Result<Served, Refused> {
    let node_key = app.identity.signing_key().verifying_key();
    let ledger =
        PublicationLedger::load(&app.config.app_root, &node_key).map_err(Refused::from_refusal)?;
    let now = lillux::time::unix_secs_now();
    let mut entries: Vec<IndexEntry> = Vec::new();
    for stored in &ledger.publications {
        let state = ledger.state_of(&stored.record.id);
        if !matches!(state.status(now), PublicationStatus::Live(_))
            || stored.check_operator(&app.engine.trust_store).is_err()
        {
            continue;
        }
        let listing = match &stored.record.root {
            PublicationRoot::BundleExport { manifest_hash } => {
                let loaded = match load_manifest(app, manifest_hash) {
                    Ok(loaded) => loaded,
                    Err(error) => {
                        tracing::warn!(id = %stored.record.id, error = %error, "a publication is left out of the index: its manifest is unreadable");
                        continue;
                    }
                };
                let requires = match frozen_requires(app, &loaded) {
                    Ok(requires) => requires,
                    Err(error) => {
                        tracing::warn!(id = %stored.record.id, error = %error, "a publication is left out of the index: its bundle manifest is unreadable");
                        continue;
                    }
                };
                if let Err(error) = stored
                    .record
                    .check_publisher_key(&loaded.manifest.publisher_fingerprint)
                {
                    tracing::warn!(id = %stored.record.id, error = %error, "a publication is left out of the index: its publisher key does not match its manifest");
                    continue;
                }
                RootListing {
                    publisher: loaded.manifest.publisher_fingerprint.clone(),
                    requires: requires.as_ref().clone(),
                }
            }
            PublicationRoot::QualifiedProduct { .. } => {
                tracing::warn!(id = %stored.record.id, "a publication is left out of the index: this node does not serve qualified_product records");
                continue;
            }
            PublicationRoot::CatalogChannelPointer { pointer_hash } => {
                let listed = with_cas(app, |cas| {
                    cas.get_blob_bounded(pointer_hash, MAX_CATALOG_CHANNEL_POINTER_BYTES as u64)
                })
                .map_err(|error| format!("{error:#}"))
                .and_then(|bytes| bytes.ok_or_else(|| "the pointer is not in the store".to_owned()))
                .and_then(|bytes| pointer_listing(&stored.record, pointer_hash, &bytes));
                match listed {
                    Ok(listing) => listing,
                    Err(error) => {
                        tracing::warn!(id = %stored.record.id, error = %error, "a publication is left out of the index: its channel pointer is unreadable");
                        continue;
                    }
                }
            }
        };
        let record_hash = stored.record.body_hash().map_err(Refused::from_refusal)?;
        entries.push(index_entry(&stored.record, record_hash, listing));
    }
    // The index is ordered by (root_kind, name, version). The sort is stable
    // over the ledger's publication order, so of two live publications of one
    // such triple the earlier published is listed and the other is left out
    // until the first is retired.
    let key = |entry: &IndexEntry| (entry.root_kind, entry.name.clone(), entry.version.clone());
    entries.sort_by_key(key);
    entries.dedup_by(|later, earlier| key(later) == key(earlier));
    let mut body = PublicationIndexBody {
        schema: PUBLICATION_INDEX_SCHEMA.to_owned(),
        node_fingerprint: lillux::signature::compute_fingerprint(&node_key),
        sequence: 0,
        generated_at: lillux::time::iso8601_from_unix_secs(now),
        valid_until: lillux::time::iso8601_from_unix_secs(now + INDEX_VALIDITY_SECS),
        entries,
    };
    let digest = body.entries_digest().map_err(Refused::unavailable)?;
    body.sequence = index_sequence(&app.config.app_root, &digest).map_err(Refused::unavailable)?;
    let signed =
        ServedIndex::sign(body, app.identity.signing_key()).map_err(Refused::unavailable)?;
    let served = Served::json(&serde_json::to_value(&signed).map_err(Refused::unavailable)?)?;
    reserve(app, served.bytes.len() as u64)?;
    Ok(served)
}

fn describe(app: &AppState, id: &str) -> Result<Served, Refused> {
    let stored = load_live(app, id)?;
    check_stored_publisher_key(app, &stored.record)?;
    let served = stored.served().map_err(Refused::from_refusal)?;
    let mut body = serde_json::to_value(&served).map_err(Refused::unavailable)?;
    match &stored.record.root {
        PublicationRoot::BundleExport { manifest_hash } => {
            let loaded = load_manifest(app, manifest_hash).map_err(Refused::from_refusal)?;
            body["manifest"] =
                serde_json::to_value(&loaded.manifest).map_err(Refused::unavailable)?;
        }
        PublicationRoot::CatalogChannelPointer { pointer_hash } => {
            let (_, pointer) = load_pointer(app, pointer_hash).map_err(Refused::from_refusal)?;
            body["pointer"] = pointer_disclosure(&pointer.body);
        }
        PublicationRoot::QualifiedProduct { .. } => return Err(qualified_product_unserved()),
    }
    let served = Served::json(&body)?;
    reserve(app, served.bytes.len() as u64)?;
    Ok(served)
}

/// The answer for a qualified-product record, a root kind this node records
/// but does not serve.
fn qualified_product_unserved() -> Refused {
    Refused::from_refusal(PublicationRefusal::RootKindUnsupported {
        found: ryeos_engine::trust::PublicationRootKind::QualifiedProduct,
        supported: ryeos_engine::trust::PublicationRootKind::BundleExport,
    })
}

/// A stored record's `publisher_public` must still be the key of its root's
/// signer: the frozen manifest's publisher, or the channel pointer's signer.
fn check_stored_publisher_key(app: &AppState, record: &PublicationRecord) -> Result<(), Refused> {
    let expected = match &record.root {
        PublicationRoot::BundleExport { manifest_hash } => load_manifest(app, manifest_hash)
            .map_err(Refused::from_refusal)?
            .manifest
            .publisher_fingerprint
            .clone(),
        PublicationRoot::CatalogChannelPointer { pointer_hash } => {
            let (_, pointer) = load_pointer(app, pointer_hash).map_err(Refused::from_refusal)?;
            pointer.publisher.clone()
        }
        PublicationRoot::QualifiedProduct { .. } => return Err(qualified_product_unserved()),
    };
    record
        .check_publisher_key(&expected)
        .map_err(Refused::from_refusal)
}

/// Where the bytes of one closure member come from, with their size.
enum Member {
    /// The record's root document, already read and checked.
    Held(Vec<u8>),
    /// A content-store object.
    Object(u64),
    /// A content-store blob.
    Blob(u64),
}

impl Member {
    fn size(&self) -> u64 {
        match self {
            Self::Held(bytes) => bytes.len() as u64,
            Self::Object(size) | Self::Blob(size) => *size,
        }
    }
}

/// The size of the object or blob `hash`, which the closure walk found in the
/// store. Called only once `hash` is known to be in a live closure.
fn stored_size(app: &AppState, hash: &str, object: bool) -> Result<u64, Refused> {
    let opened = with_cas(app, |cas| {
        let opened = if object {
            cas.open_object(hash)?
        } else {
            cas.open_blob(hash)?
        };
        Ok(opened.map(|(_, size)| size))
    })
    .map_err(Refused::unavailable)?;
    opened.ok_or_else(|| Refused::unavailable("a closure member is missing from the store"))
}

/// One blob of a live record's closure. A request for any hash outside it,
/// or naming a record that is not live, is answered `object_not_in_scope`.
fn blob(app: &AppState, id: &str, hash: &str) -> Result<Served, Refused> {
    let stored = load_live_record(app, id).map_err(|refusal| match refusal {
        PublicationRefusal::NotFound
        | PublicationRefusal::Retired { .. }
        | PublicationRefusal::Expired
        | PublicationRefusal::SignerNotOperator => Refused::out_of_scope(),
        other => Refused::from_refusal(other),
    })?;
    // The blob route answers anything outside a live, sound publication the
    // same way, so a record whose publisher key no longer matches its root is
    // out of scope here, never a distinct code.
    check_stored_publisher_key(app, &stored.record).map_err(|_| Refused::out_of_scope())?;
    // Membership comes first and is answered from memory: nothing about the
    // requested hash is looked up in the store until it is in the closure.
    if !is_publication_hash(hash) {
        return Err(Refused::out_of_scope());
    }
    let member = match &stored.record.root {
        PublicationRoot::BundleExport { manifest_hash } => {
            let loaded = load_manifest(app, manifest_hash).map_err(Refused::from_refusal)?;
            if loaded.closure.is_manifest(hash) {
                Member::Held(loaded.bytes.clone())
            } else {
                match loaded.closure.blob_size(hash) {
                    Some(size) => Member::Blob(size),
                    None => return Err(Refused::out_of_scope()),
                }
            }
        }
        PublicationRoot::CatalogChannelPointer { pointer_hash } => {
            let closure = pointer_closure(app, pointer_hash).map_err(Refused::from_refusal)?;
            match closure.member(hash) {
                None => return Err(Refused::out_of_scope()),
                Some(PointerClosureMember::Pointer) => Member::Held(closure.bytes.clone()),
                Some(PointerClosureMember::Object) => Member::Object(stored_size(app, hash, true)?),
                Some(PointerClosureMember::Blob) => Member::Blob(stored_size(app, hash, false)?),
            }
        }
        // This node serves no qualified-product closure, so every blob under
        // such a record gets the one answer any blob outside a live closure
        // gets.
        PublicationRoot::QualifiedProduct { .. } => return Err(Refused::out_of_scope()),
    };
    let limit = stored.record.limits.max_bytes_per_read;
    let size = member.size();
    if size > limit {
        return Err(
            Refused::new(StatusCode::PAYLOAD_TOO_LARGE, "publication_read_too_large")
                .with(json!({ "max_bytes_per_read": limit })),
        );
    }
    reserve(app, size)?;
    let bytes = match member {
        Member::Held(bytes) => bytes,
        Member::Object(size) => with_cas(app, |cas| cas.get_object_bytes_bounded(hash, size))
            .map_err(Refused::unavailable)?
            .ok_or_else(|| Refused::unavailable("a closure object is missing from the store"))?,
        Member::Blob(size) => with_cas(app, |cas| cas.get_blob_bounded(hash, size))
            .map_err(Refused::unavailable)?
            .ok_or_else(|| Refused::unavailable("a closure blob is missing from the store"))?,
    };
    if bytes.len() as u64 != size {
        return Err(Refused::unavailable("a closure blob changed size"));
    }
    Ok(Served {
        content_type: "application/octet-stream",
        bytes,
    })
}

fn handle(
    app: &AppState,
    route: PublishedRoute,
    captures: &BTreeMap<&'static str, String>,
) -> Result<Served, Refused> {
    let id = captures.get("id").map(String::as_str).unwrap_or_default();
    match route {
        PublishedRoute::List | PublishedRoute::Index | PublishedRoute::Node => {}
        // A blob under an id that names no record gets the one answer every
        // blob outside a live closure gets.
        PublishedRoute::Blob if !is_publication_id(id) => return Err(Refused::out_of_scope()),
        _ if !is_publication_id(id) => {
            return Err(Refused::new(StatusCode::NOT_FOUND, "publication_not_found"));
        }
        _ => {}
    }
    match route {
        PublishedRoute::List => list(app),
        PublishedRoute::Index => index(app),
        PublishedRoute::Node => node::node(app),
        PublishedRoute::Describe => describe(app, id),
        PublishedRoute::Blob => blob(
            app,
            id,
            captures.get("hash").map(String::as_str).unwrap_or_default(),
        ),
    }
}

/// Serve one `/published` request. The request is read for its method and
/// path only.
pub async fn serve(app: Arc<AppState>, request: Request) -> Response {
    // The slot is taken before anything else, so a flood of invalid ids or
    // refused requests is bounded like any other.
    let slots = match app.node_policy.require::<PublicationPolicy>() {
        Ok(policy) => limiter_for(&app.config.app_root, policy.max_in_flight),
        Err(error) => return Refused::unavailable(error).into_response(),
    };
    let slot = match take_slot(&slots) {
        Ok(slot) => slot,
        Err(refused) => return refused.into_response(),
    };
    if request.method() != Method::GET {
        let mut response =
            Refused::new(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed").into_response();
        response
            .headers_mut()
            .insert(header::ALLOW, header::HeaderValue::from_static("GET"));
        return response;
    }
    let path = request.uri().path().to_owned();
    drop(request);
    let Some((route, captures)) = match_route(&path) else {
        return Refused::new(StatusCode::NOT_FOUND, "not_found").into_response();
    };
    // The node descriptor route is off unless the signed `public_routes`
    // policy names it; off, it answers exactly as a path that is not a route.
    if route == PublishedRoute::Node && !node::enabled(&app) {
        return Refused::new(StatusCode::NOT_FOUND, "not_found").into_response();
    }
    let outcome = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        handle(&app, route, &captures)
    })
    .await;
    match outcome {
        Ok(Ok(served)) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, served.content_type),
                (header::CACHE_CONTROL, "no-store"),
            ],
            Body::from(served.bytes),
        )
            .into_response(),
        Ok(Err(refused)) => refused.into_response(),
        Err(error) => Refused::unavailable(error).into_response(),
    }
}

#[cfg(test)]
pub(crate) mod pointer_fixture;
#[cfg(test)]
mod tests;
