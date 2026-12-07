//! `records.get`, `records.list` and `records.definitions`: read a signed record of
//! this node by its record definition, and say what was checked.
//!
//! A record definition is a signed `config` item shipped by an installed
//! bundle at `config:ryeos/core/records/<record_definition>`. It names a closed
//! reader of this build and states how the reader's answers are shaped: the
//! summary pointers, the holder rule and the derived collections. Where a
//! record is kept, which verifier proves it, how its key is formed, which
//! freshness rule applies and how large it may be are Rust, in the closed
//! reader; an item that declares any of them is refused, and an item naming a
//! reader this build does not have is reported unusable, never guessed at.
//!
//! Every answer carries a `verify` object. A record whose verification fails
//! is not disclosed: the answer states the failure and withholds the body,
//! unless the caller holds the capability to inspect unverified records and
//! asks for them.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::handler_error::{HandlerError, HandlerResult};
use crate::read_envelope::{
    Coverage, CoverageState, Page, ReadEnvelope, SignerEntry, TotalBasis, authorization_digest,
    filter_digest, key_id, not_modified, revision_of, signers_table,
};
use crate::registry::ServiceDescriptor;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node::capability_report::{ReportReadFailure, SignedNodeCapabilityReport};

/// Bare-id prefix under which installed bundles declare record definitions.
const DEFINITION_ID_PREFIX: &str = "ryeos/core/records/";
/// Capability that lets a caller ask for the body of a record whose
/// verification failed.
pub(crate) const INCLUDE_UNVERIFIED_CAP: &str = "ryeos.read.records.unverified";
/// The key of a singleton record.
const SINGLETON_KEY: &str = "singleton";
const DEFAULT_LIST_LIMIT: usize = 50;
const MAX_LIST_LIMIT: usize = 200;
const GET_SCHEMA: &str = "ryeos.read.records.get/v1";
const LIST_SCHEMA: &str = "ryeos.read.records.list/v1";
const DEFINITIONS_SCHEMA: &str = "ryeos.read.records.definitions/v1";

/// Where a record is kept. A reader of this build keeps its records in a file
/// of the node's own state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Storage {
    NodeFile,
}

impl Storage {
    fn name(self) -> &'static str {
        match self {
            Self::NodeFile => "node_file",
        }
    }

    /// The `stored_as` word an answer uses.
    fn stored_as(self) -> &'static str {
        match self {
            Self::NodeFile => "file",
        }
    }
}

/// How a record is proved. Only the schemes this build implements exist as
/// variants; a declared name outside this set makes its kind unusable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verifier {
    /// A JSON record carrying its own digest and the node key's signature
    /// over it, read through the node's own verifying reader.
    NodeSignedJsonDigest,
}

impl Verifier {
    fn name(self) -> &'static str {
        match self {
            Self::NodeSignedJsonDigest => "node_signed_json_digest",
        }
    }
}

/// How a record's key is formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyRule {
    /// One record of this kind exists.
    Singleton,
}

impl KeyRule {
    fn name(self) -> &'static str {
        match self {
            Self::Singleton => "singleton",
        }
    }
}

/// Whether and how a record can have gone stale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Freshness {
    /// Stale when the node policy generation it was made under is not the
    /// current one.
    NodePolicyGeneration,
}

impl Freshness {
    fn name(self) -> &'static str {
        match self {
            Self::NodePolicyGeneration => "node_policy_generation",
        }
    }
}

/// The shape of one record definition's answers, as the signed item states
/// it. Where a record is kept, how it is proved, how its key is formed, how it
/// goes stale and how large it may be are not here: those belong to the
/// closed reader the definition names, in Rust. An item that declares any of
/// them is refused, never read as a hint.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DefinitionDecl {
    #[serde(default, rename = "category")]
    _category: Option<String>,
    #[serde(default, rename = "version")]
    _version: Option<String>,
    #[serde(default, rename = "description")]
    _description: Option<String>,
    record_definition: String,
    #[serde(default)]
    holder: Option<String>,
    #[serde(default)]
    summary: Vec<String>,
    /// Named lists the answer derives from maps in the body, so a client that
    /// can bind a list but not a map still reads them row by row.
    #[serde(default)]
    collections: Vec<CollectionDecl>,
}

/// One derived list: the object at `from` becomes one row per entry, the entry's
/// key in `key_field`, the entry's own fields beside it (a scalar entry rides
/// in `value`). A mechanism over the declared pointer; it names no record
/// field of its own.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectionDecl {
    name: String,
    from: String,
    key_field: String,
}

/// A record definition whose declaration this build can serve.
#[derive(Debug)]
struct UsableDefinition {
    decl: DefinitionDecl,
    storage: Storage,
    verifier: Verifier,
    key: KeyRule,
    freshness: Freshness,
    /// The record file relative to the node's app root.
    path: PathBuf,
    /// The largest the record's file may be.
    max_bytes: u64,
}

/// What a record definition reads, and how: one entry per record this build can
/// serve. A reader is Rust, not data: a signed definition names one by its
/// id and adds only how its answers are shaped, so no installed item can point
/// the node at a file of its own choosing.
struct ClosedReader {
    definition: &'static str,
    storage: Storage,
    /// The record file relative to the node's app root.
    path: &'static str,
    verifier: Verifier,
    key: KeyRule,
    freshness: Freshness,
    max_bytes: u64,
}

const CLOSED_READERS: &[ClosedReader] = &[ClosedReader {
    definition: "capability_report",
    storage: Storage::NodeFile,
    path: ".ryeos/state/node-capability-report.json",
    verifier: Verifier::NodeSignedJsonDigest,
    key: KeyRule::Singleton,
    freshness: Freshness::NodePolicyGeneration,
    max_bytes: 1_048_576,
}];

fn closed_reader(definition: &str) -> Option<&'static ClosedReader> {
    CLOSED_READERS
        .iter()
        .find(|reader| reader.definition == definition)
}

/// One declared kind: usable, or unusable with the reason stated.
#[derive(Debug)]
struct LoadedDefinition {
    name: String,
    usable: Result<UsableDefinition, String>,
}

fn pointer_is_valid(pointer: &str) -> bool {
    pointer.is_empty() || pointer.starts_with('/')
}

fn resolve_decl(name: &str, value: Value) -> Result<UsableDefinition, String> {
    let decl: DefinitionDecl = serde_json::from_value(value)
        .map_err(|error| format!("declaration is invalid: {error}"))?;
    if decl.record_definition != name {
        return Err(format!(
            "record_definition `{}` does not match its item id `{name}`",
            decl.record_definition
        ));
    }
    let reader = closed_reader(&decl.record_definition).ok_or_else(|| {
        format!(
            "no reader of this build serves record definition `{}`",
            decl.record_definition
        )
    })?;
    if let Some(holder) = decl.holder.as_deref().filter(|h| !pointer_is_valid(h)) {
        return Err(format!("holder `{holder}` is not a JSON pointer"));
    }
    if let Some(bad) = decl
        .summary
        .iter()
        .find(|pointer| !pointer_is_valid(pointer))
    {
        return Err(format!("summary entry `{bad}` is not a JSON pointer"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for collection in &decl.collections {
        let name_ok = !collection.name.is_empty()
            && collection.name.len() <= 64
            && collection
                .name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
        if !name_ok || !seen.insert(collection.name.as_str()) {
            return Err(format!(
                "collection name `{}` must be unique lowercase letters, digits and underscores",
                collection.name
            ));
        }
        if !collection.from.starts_with('/') || collection.key_field.is_empty() {
            return Err(format!(
                "collection `{}` needs a JSON pointer in `from` and a `key_field`",
                collection.name
            ));
        }
    }
    Ok(UsableDefinition {
        decl,
        storage: reader.storage,
        verifier: reader.verifier,
        key: reader.key,
        freshness: reader.freshness,
        path: PathBuf::from(reader.path),
        max_bytes: reader.max_bytes,
    })
}

fn load_definition(engine: &ryeos_engine::engine::Engine, name: &str) -> LoadedDefinition {
    let usable =
        match engine.load_trusted_bundle_config(&format!("{DEFINITION_ID_PREFIX}{name}.yaml")) {
            Ok(Some(value)) => resolve_decl(name, value),
            Ok(None) => Err("the declaration is no longer installed".to_owned()),
            Err(error) => Err(format!("the declaration did not load: {error}")),
        };
    LoadedDefinition {
        name: name.to_owned(),
        usable,
    }
}

/// Every record definition the installed bundles declare, each judged.
fn load_definitions(engine: &ryeos_engine::engine::Engine) -> HandlerResult<Vec<LoadedDefinition>> {
    let ids = engine
        .installed_bundle_config_ids(DEFINITION_ID_PREFIX)
        .map_err(|error| HandlerError::Internal(format!("list record definitions: {error}")))?;
    Ok(ids
        .iter()
        .filter_map(|id| id.strip_prefix(DEFINITION_ID_PREFIX))
        .filter(|name| !name.is_empty() && !name.contains('/'))
        .map(|name| load_definition(engine, name))
        .collect())
}

fn find_definition<'a>(
    kinds: &'a [LoadedDefinition],
    record_definition: &str,
) -> HandlerResult<&'a LoadedDefinition> {
    kinds
        .iter()
        .find(|kind| kind.name == record_definition)
        .ok_or(HandlerError::NotFound)
}

/// What a read of one record found.
enum Found {
    /// No such record.
    Absent,
    /// The record is there and verified.
    Verified {
        record: Box<SignedNodeCapabilityReport>,
        body: Value,
        bytes: usize,
        fresh: Option<bool>,
        stale_reason: Option<String>,
    },
    /// The record is there and did not verify, for the stated reason.
    Failed { code: &'static str, message: String },
}

fn read_record(kind: &UsableDefinition, app_root: &Path, policy_generation: &str) -> Found {
    let path = app_root.join(&kind.path);
    match kind.verifier {
        Verifier::NodeSignedJsonDigest => {
            match SignedNodeCapabilityReport::read_verified_from(&path, app_root, kind.max_bytes) {
                Ok(None) => Found::Absent,
                Ok(Some(signed)) => {
                    let body = match serde_json::to_value(&signed.report) {
                        Ok(body) => body,
                        Err(error) => {
                            return Found::Failed {
                                code: "unreadable",
                                message: format!("the verified record cannot be rendered: {error}"),
                            };
                        }
                    };
                    let bytes = serde_json::to_vec(&body).map_or(usize::MAX, |bytes| bytes.len());
                    if bytes as u64 > kind.max_bytes {
                        return Found::Failed {
                            code: "oversized",
                            message: "the record is larger than its kind allows".to_owned(),
                        };
                    }
                    let (fresh, stale_reason) = match kind.freshness {
                        Freshness::NodePolicyGeneration => {
                            match signed.staleness(Some(policy_generation)) {
                                Ok(None) => (Some(true), None),
                                Ok(Some(reason)) => (Some(false), Some(reason)),
                                Err(error) => (Some(false), Some(format!("{error:#}"))),
                            }
                        }
                    };
                    Found::Verified {
                        record: Box::new(signed),
                        body,
                        bytes,
                        fresh,
                        stale_reason,
                    }
                }
                Err(error) => match ReportReadFailure::find(&error) {
                    Some(failure) => Found::Failed {
                        code: failure.code(),
                        message: failure.to_string(),
                    },
                    None => Found::Failed {
                        code: "unreadable",
                        message: format!("{error:#}"),
                    },
                },
            }
        }
    }
}

fn digest_of(found: &Found) -> Option<&str> {
    match found {
        Found::Verified { record, .. } => Some(record.digest.as_str()),
        _ => None,
    }
}

fn signer_of(found: &Found) -> Option<&str> {
    match found {
        Found::Verified { record, .. } => Some(record.signer.as_str()),
        _ => None,
    }
}

/// The signer's standing at read time. The node's own key is `node`: the
/// verifier pins that signer to this node's identity. A signer whose standing
/// can change (an operator or a publisher key) reports `active`, `retired` or
/// `revoked` once such a kind exists and its resolver is in; no kind that needs
/// it is declared yet. `signing_principal` is absent, never null, until a
/// person-signed kind exists.
fn signer_status_of(kind: &UsableDefinition, found: &Found) -> Option<&'static str> {
    match (found, kind.verifier) {
        (Found::Verified { .. }, Verifier::NodeSignedJsonDigest) => Some("node"),
        _ => None,
    }
}

/// The stable code of a stale report's reason. The reason's sentence names a
/// policy generation or says the host restarted; a seat reads the code, and the
/// sentence stays in `detail` for the operator.
fn stale_code(reason: &str) -> &'static str {
    if reason.starts_with("the host restarted") {
        "host_restarted"
    } else if reason.starts_with("node policy generation is now") {
        "policy_generation_changed"
    } else if reason.starts_with("the current node policy generation is unreadable") {
        "policy_generation_unreadable"
    } else {
        "stale"
    }
}

fn verify_object(kind: &UsableDefinition, found: &Found) -> Value {
    let (status, reason, detail, fresh) = match found {
        Found::Verified {
            fresh,
            stale_reason,
            ..
        } => (
            "verified",
            stale_reason.as_deref().map(stale_code).map(str::to_owned),
            stale_reason.clone(),
            *fresh,
        ),
        Found::Failed { code, message } => (
            "failed",
            Some((*code).to_owned()),
            Some(message.clone()),
            None,
        ),
        Found::Absent => ("failed", Some("absent".to_owned()), None, None),
    };
    json!({
        "status": status,
        "scheme": kind.verifier.name(),
        "signer": signer_of(found),
        "signer_status": signer_status_of(kind, found),
        "reason": reason,
        "detail": detail,
        "fresh": fresh,
    })
}

/// The derived lists of a verified body: one array per declared collection, and
/// per collection a coverage word: `present`, `not_reported` (the body has no
/// such map), `not_a_map` (the pointer names an array or a scalar) or
/// `key_field_collision` (an entry has a field named like the key field; that
/// field is left out of its row, and this word says so).
fn collections_of(kind: &UsableDefinition, body: &Value) -> (Value, Value) {
    let mut lists = serde_json::Map::new();
    let mut coverage = serde_json::Map::new();
    for collection in &kind.decl.collections {
        let mut rows = Vec::new();
        // `present` is the normal case; the others say why the list is what it
        // is, so a format change reads as a shape error and a dropped field is
        // never silent.
        let mut state = "present";
        match body.pointer(&collection.from) {
            Some(Value::Object(entries)) => {
                for (key, entry) in entries {
                    let mut row = serde_json::Map::new();
                    row.insert(collection.key_field.clone(), Value::String(key.clone()));
                    match entry {
                        Value::Object(fields) => {
                            for (name, value) in fields {
                                if name == &collection.key_field {
                                    state = "key_field_collision";
                                } else {
                                    row.insert(name.clone(), value.clone());
                                }
                            }
                        }
                        other => {
                            row.insert("value".to_owned(), other.clone());
                        }
                    }
                    rows.push(Value::Object(row));
                }
            }
            Some(_) => state = "not_a_map",
            None => state = "not_reported",
        }
        lists.insert(collection.name.clone(), Value::Array(rows));
        coverage.insert(collection.name.clone(), Value::String(state.to_owned()));
    }
    (Value::Object(lists), Value::Object(coverage))
}

fn summary_of(kind: &UsableDefinition, body: &Value) -> Value {
    let mut summary = serde_json::Map::new();
    for pointer in &kind.decl.summary {
        if let Some(value) = body.pointer(pointer) {
            summary.insert(pointer.clone(), value.clone());
        }
    }
    Value::Object(summary)
}

/// Whether a record answers the read's key and hash. A key or hash that names
/// nothing here answers as absent, the same as a record that does not exist.
fn selected(kind: &UsableDefinition, key: Option<&str>, hash: Option<&str>, found: &Found) -> bool {
    match kind.key {
        KeyRule::Singleton => {
            if key.is_some_and(|key| key != SINGLETON_KEY) {
                return false;
            }
        }
    }
    match hash {
        Some(hash) => digest_of(found) == Some(hash),
        None => true,
    }
}

fn holder_matches(kind: &UsableDefinition, holder: Option<&str>, found: &Found) -> bool {
    let (Some(wanted), Some(pointer)) = (holder, kind.decl.holder.as_deref()) else {
        return true;
    };
    match found {
        Found::Verified { body, .. } => {
            body.pointer(pointer).and_then(Value::as_str) == Some(wanted)
        }
        _ => false,
    }
}

fn refuse_unsupported_holder(kind: &UsableDefinition, holder: Option<&str>) -> HandlerResult<()> {
    if holder.is_some() && kind.decl.holder.is_none() {
        return Err(HandlerError::BadRequest(format!(
            "records_definition_has_no_holder: `{}` records have no holder to filter by",
            kind.decl.record_definition
        )));
    }
    Ok(())
}

/// A caller may ask for the body of an unverified record only with the
/// capability that says so.
fn require_unverified_authority(include_unverified: bool, holds_cap: bool) -> HandlerResult<()> {
    if include_unverified && !holds_cap {
        return Err(HandlerError::Forbidden(format!(
            "records_unverified_requires_capability: reading an unverified record needs {INCLUDE_UNVERIFIED_CAP}"
        )));
    }
    Ok(())
}

fn unverified_definition_answer(name: &str, reason: &str) -> Value {
    json!({
        "record_definition": name,
        "key": null,
        "hash": null,
        "stored_as": null,
        "bytes": null,
        "verify": {
            "status": "unverified_definition",
            "scheme": null,
            "signer": null,
            "signer_status": null,
            "reason": reason,
            "fresh": null,
        },
        "truncated": false,
    })
}

/// What a record claims to say, read without verification and within the
/// kind's size bound. `None` when the file is absent, over the bound or not
/// JSON: an oversized record is never partly disclosed.
fn unverified_body(kind: &UsableDefinition, app_root: &Path) -> Option<Value> {
    use std::io::Read as _;
    let file = std::fs::File::open(app_root.join(&kind.path)).ok()?;
    let mut bytes = Vec::new();
    file.take(kind.max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > kind.max_bytes {
        return None;
    }
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    Some(value.get("report").cloned().unwrap_or(value))
}

/// A failed record's body appears only when the caller asked for it and held
/// the capability, and then beside a `verify.status` of `failed`.
fn record_answer(kind: &UsableDefinition, found: &Found, unverified: Option<Value>) -> Value {
    let mut answer = json!({
        "record_definition": kind.decl.record_definition,
        "key": SINGLETON_KEY,
        "hash": digest_of(found),
        "stored_as": kind.storage.stored_as(),
        "bytes": match found { Found::Verified { bytes, .. } => json!(bytes), _ => Value::Null },
        "verify": verify_object(kind, found),
        "truncated": false,
    });
    if let Found::Verified { body, .. } = found {
        answer["body"] = body.clone();
        if !kind.decl.collections.is_empty() {
            let (collections, coverage) = collections_of(kind, body);
            answer["collections"] = collections;
            answer["collections_coverage"] = coverage;
        }
    } else if let Some(body) = unverified {
        answer["body"] = body;
    }
    answer
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetRequest {
    pub record_definition: String,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub hash: Option<String>,
    #[serde(default)]
    pub holder: Option<String>,
    #[serde(default)]
    pub include_unverified: bool,
    #[serde(default)]
    pub if_revision: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListRequest {
    pub record_definition: String,
    #[serde(default)]
    pub holder: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub if_revision: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct DefinitionsRequest {
    pub if_revision: Option<String>,
}

fn holds_unverified_cap(ctx: &HandlerContext, state: &AppState) -> bool {
    state
        .authorizer
        .authorize(
            &ctx.scopes,
            &ryeos_runtime::authorizer::AuthorizationPolicy::require(INCLUDE_UNVERIFIED_CAP),
        )
        .is_ok()
}

fn policy_generation(state: &AppState) -> String {
    format!("sha256:{}", state.node_policy.generation_digest())
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> HandlerResult<T> + Send + 'static,
) -> HandlerResult<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| HandlerError::Internal(format!("records read task failed: {error}")))?
}

/// The state of a record as a revision tip. A verified record is its digest;
/// a failed one is its failure code, plus the digest of the unverified body
/// when one is served, so a changed refusal or a changed served body never
/// shares a revision with an earlier one; an absent record is `absent`.
fn record_tip(found: &Found, unverified: Option<&Value>) -> HandlerResult<String> {
    Ok(match found {
        Found::Verified { .. } => digest_of(found).unwrap_or("absent").to_owned(),
        Found::Failed { code, .. } => match unverified {
            Some(body) => format!("failed:{code}:{}", filter_digest(body)?),
            None => format!("failed:{code}"),
        },
        Found::Absent => "absent".to_owned(),
    })
}

/// How much of a single record the answer holds. A verified record read in
/// full is `complete`; one whose body was cut is `partial`, since a reader
/// must not take the body for the whole; a record that failed verification is
/// `partial` with its own reason.
fn record_coverage(verified: bool, answer: &Value) -> Coverage {
    match verified {
        true if answer["truncated"] == json!(true) => {
            Coverage::with_reason(CoverageState::Partial, "body_truncated")
        }
        true => Coverage::complete(),
        false => Coverage::with_reason(CoverageState::Partial, "record_unverified"),
    }
}

/// The signers side table for the signers an answer names. A value that is
/// not a key fingerprint is left out: the table refuses such values, and the
/// answer's own `verify.signer` still states it.
// The keys of the signers table are key fingerprints: public identity, shown
// to a principal on purpose (the old tier withheld `/verify/signer`, the text
// of the signer; the fingerprint a record names is not secret). A signer's
// label and role stay free text.
fn signers_for(signers: &[&str], state: &AppState) -> HandlerResult<BTreeMap<String, SignerEntry>> {
    let valid: Vec<&str> = signers
        .iter()
        .copied()
        .filter(|signer| key_id(signer).is_ok())
        .collect();
    if valid.is_empty() {
        return Ok(BTreeMap::new());
    }
    let view = ryeos_node::trust_registry::load_view(&state.config.app_root)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    signers_table(valid, &view, state.identity.fingerprint())
}

/// The not-modified answer, when the caller's token is the current revision.
fn unchanged(if_revision: Option<&str>, revision: &str) -> HandlerResult<Option<Value>> {
    not_modified(if_revision, revision)
        .map(|unchanged| {
            serde_json::to_value(unchanged)
                .map_err(|error| HandlerError::Internal(error.to_string()))
        })
        .transpose()
}

fn envelope_json(envelope: ReadEnvelope<Value>) -> HandlerResult<Value> {
    serde_json::to_value(envelope).map_err(|error| HandlerError::Internal(error.to_string()))
}

fn authorization_of(ctx: &HandlerContext, state: &AppState) -> String {
    authorization_digest(
        &ctx.fingerprint,
        &ctx.scopes,
        state.node_policy.generation_digest(),
    )
}

pub async fn get(
    req: GetRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    ctx.require_verified()?;
    require_unverified_authority(req.include_unverified, holds_unverified_cap(&ctx, &state))?;
    let authorization = authorization_of(&ctx, &state);
    blocking(move || {
        let kinds = load_definitions(&state.engine)?;
        let loaded = find_definition(&kinds, &req.record_definition)?;
        let filter = filter_digest(&json!({
            "record_definition": req.record_definition,
            "key": req.key,
            "hash": req.hash,
            "holder": req.holder,
            "include_unverified": req.include_unverified,
        }))?;
        let kind = match &loaded.usable {
            Ok(kind) => kind,
            Err(reason) => {
                let revision = revision_of(
                    "records_get",
                    &authorization,
                    &[("unverified_definition", reason.as_str())],
                    &filter,
                );
                if let Some(value) = unchanged(req.if_revision.as_deref(), &revision)? {
                    return Ok(value);
                }
                return envelope_json(ReadEnvelope::record(
                    GET_SCHEMA,
                    revision,
                    Coverage::with_reason(CoverageState::Unavailable, "unverified_definition"),
                    unverified_definition_answer(&loaded.name, reason),
                    BTreeMap::new(),
                ));
            }
        };
        refuse_unsupported_holder(kind, req.holder.as_deref())?;
        let found = read_record(kind, &state.config.app_root, &policy_generation(&state));
        if matches!(found, Found::Absent)
            || !selected(kind, req.key.as_deref(), req.hash.as_deref(), &found)
            || !holder_matches(kind, req.holder.as_deref(), &found)
        {
            return Err(HandlerError::NotFound);
        }
        let unverified = (req.include_unverified && matches!(found, Found::Failed { .. }))
            .then(|| unverified_body(kind, &state.config.app_root))
            .flatten();
        let tip = record_tip(&found, unverified.as_ref())?;
        let revision = revision_of(
            "records_get",
            &authorization,
            &[("record", tip.as_str())],
            &filter,
        );
        if let Some(value) = unchanged(req.if_revision.as_deref(), &revision)? {
            return Ok(value);
        }
        let answer = record_answer(kind, &found, unverified);
        let coverage = record_coverage(matches!(found, Found::Verified { .. }), &answer);
        let signers = signers_for(&signer_of(&found).into_iter().collect::<Vec<_>>(), &state)?;
        envelope_json(ReadEnvelope::record(
            GET_SCHEMA, revision, coverage, answer, signers,
        ))
    })
    .await
}

pub async fn list(
    req: ListRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    ctx.require_verified()?;
    let limit = req.limit.unwrap_or(DEFAULT_LIST_LIMIT);
    if limit == 0 || limit > MAX_LIST_LIMIT {
        return Err(HandlerError::BadRequest(format!(
            "records_limit_out_of_range: limit must be between 1 and {MAX_LIST_LIMIT}"
        )));
    }
    let offset = match req.cursor.as_deref() {
        None => 0,
        Some(cursor) => cursor.parse::<usize>().map_err(|_| {
            HandlerError::BadRequest(
                "records_cursor_invalid: the cursor is not one this service issued".to_owned(),
            )
        })?,
    };
    let authorization = authorization_of(&ctx, &state);
    blocking(move || {
        let kinds = load_definitions(&state.engine)?;
        let loaded = find_definition(&kinds, &req.record_definition)?;
        let filter = filter_digest(&json!({
            "record_definition": req.record_definition,
            "holder": req.holder,
        }))?;
        let kind = match &loaded.usable {
            Ok(kind) => kind,
            Err(reason) => {
                let revision = revision_of(
                    "records_list",
                    &authorization,
                    &[("unverified_definition", reason.as_str())],
                    &filter,
                );
                if let Some(value) = unchanged(req.if_revision.as_deref(), &revision)? {
                    return Ok(value);
                }
                return envelope_json(ReadEnvelope::rows(
                    LIST_SCHEMA,
                    revision,
                    Coverage::with_reason(CoverageState::Unavailable, "unverified_definition"),
                    Vec::new(),
                    Page {
                        next_cursor: None,
                        total: Some(0),
                        total_basis: TotalBasis::Exact,
                    },
                    BTreeMap::new(),
                ));
            }
        };
        refuse_unsupported_holder(kind, req.holder.as_deref())?;
        let found = read_record(kind, &state.config.app_root, &policy_generation(&state));
        let tip = record_tip(&found, None)?;
        let revision = revision_of(
            "records_list",
            &authorization,
            &[("record", tip.as_str())],
            &filter,
        );
        if let Some(value) = unchanged(req.if_revision.as_deref(), &revision)? {
            return Ok(value);
        }
        // A kind with a singleton key has at most one record.
        let mut records = Vec::new();
        if !matches!(found, Found::Absent) && holder_matches(kind, req.holder.as_deref(), &found) {
            let summary = match &found {
                Found::Verified { body, .. } => summary_of(kind, body),
                _ => Value::Null,
            };
            records.push(json!({
                "record_definition": kind.decl.record_definition,
                "key": SINGLETON_KEY,
                "hash": digest_of(&found),
                "summary": summary,
                "verify": verify_object(kind, &found),
            }));
        }
        let total = records.len();
        let page: Vec<Value> = records.into_iter().skip(offset).take(limit).collect();
        let next = offset.saturating_add(page.len());
        let named: Vec<&str> = page
            .iter()
            .filter_map(|row| row["verify"]["signer"].as_str())
            .collect();
        let signers = signers_for(&named, &state)?;
        envelope_json(ReadEnvelope::rows(
            LIST_SCHEMA,
            revision,
            Coverage::complete(),
            page,
            Page {
                next_cursor: (next < total).then(|| next.to_string()),
                total: Some(total as u64),
                total_basis: TotalBasis::Exact,
            },
            signers,
        ))
    })
    .await
}

pub async fn definitions(
    req: DefinitionsRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    ctx.require_verified()?;
    let authorization = authorization_of(&ctx, &state);
    blocking(move || {
        let kinds = load_definitions(&state.engine)?;
        let rows: Vec<Value> = kinds
            .iter()
            .map(|loaded| match &loaded.usable {
                Ok(kind) => json!({
                    "record_definition": loaded.name,
                    "usable": true,
                    "reason": null,
                    "storage": kind.storage.name(),
                    "verifier": kind.verifier.name(),
                    "key": kind.key.name(),
                    "holder": kind.decl.holder,
                    "freshness": kind.freshness.name(),
                    "max_bytes": kind.max_bytes,
                }),
                Err(reason) => json!({
                    "record_definition": loaded.name,
                    "usable": false,
                    "reason": reason,
                }),
            })
            .collect();
        let rows_digest = filter_digest(&rows)?;
        let revision = revision_of(
            "records_definitions",
            &authorization,
            &[("definitions", rows_digest.as_str())],
            &filter_digest(&json!({}))?,
        );
        if let Some(value) = unchanged(req.if_revision.as_deref(), &revision)? {
            return Ok(value);
        }
        let total = rows.len() as u64;
        envelope_json(ReadEnvelope::rows(
            DEFINITIONS_SCHEMA,
            revision,
            Coverage::complete(),
            rows,
            Page {
                next_cursor: None,
                total: Some(total),
                total_basis: TotalBasis::Exact,
            },
            BTreeMap::new(),
        ))
    })
    .await
}

pub const GET_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:records/get",
    endpoint: "records.get",
    availability: ServiceAvailability::Both,
    required_caps: &["ryeos.execute.service.records/get"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: GetRequest = crate::handler_error::parse_request(params)?;
            get(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const LIST_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:records/list",
    endpoint: "records.list",
    availability: ServiceAvailability::Both,
    required_caps: &["ryeos.execute.service.records/list"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: ListRequest = crate::handler_error::parse_request(params)?;
            list(req, ctx, state).await.map_err(Into::into)
        })
    },
};

pub const DEFINITIONS_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:records/definitions",
    endpoint: "records.definitions",
    availability: ServiceAvailability::Both,
    required_caps: &["ryeos.execute.service.records/definitions"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: DefinitionsRequest = if params.is_null() {
                DefinitionsRequest::default()
            } else {
                crate::handler_error::parse_request(params)?
            };
            definitions(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    fn declaration() -> Value {
        json!({
            "category": "ryeos/core/records",
            "version": "1.0.0",
            "description": "fixture",
            "record_definition": "capability_report",
            "holder": null,
            "summary": ["/schema"],
        })
    }

    fn usable(value: Value) -> UsableDefinition {
        resolve_decl("capability_report", value).unwrap()
    }

    fn with(field: &str, value: Value) -> Value {
        let mut decl = declaration();
        decl[field] = value;
        decl
    }

    #[test]
    fn a_collection_turns_a_map_into_rows_with_the_key_as_a_field() {
        let kind = usable(with(
            "collections",
            json!([
                {"name": "provided", "from": "/provided", "key_field": "name"},
                {"name": "capacity", "from": "/capacity", "key_field": "name"},
                {"name": "unmet", "from": "/floor/unmet", "key_field": "label"},
                {"name": "gone", "from": "/nothing", "key_field": "name"},
            ]),
        ));
        let body = json!({
            "provided": {
                "isolation:pid_ns": {"source": "kernel", "provider": "p1", "basis": "probe"},
            },
            "capacity": {"memory_bytes": 4096},
            "floor": {"unmet": {"quiescence": "never provided", "other": "reason"}},
        });
        let (lists, coverage) = collections_of(&kind, &body);
        assert_eq!(
            lists["provided"],
            json!([{"name": "isolation:pid_ns", "source": "kernel", "provider": "p1", "basis": "probe"}])
        );
        assert_eq!(
            lists["capacity"],
            json!([{"name": "memory_bytes", "value": 4096}])
        );
        assert_eq!(
            lists["unmet"],
            json!([
                {"label": "other", "value": "reason"},
                {"label": "quiescence", "value": "never provided"}
            ])
        );
        assert_eq!(lists["gone"], json!([]));
        assert_eq!(coverage["provided"], "present");
        assert_eq!(coverage["gone"], "not_reported");

        let shaped = json!({
            "provided": ["not", "a", "map"],
            "capacity": {"memory_bytes": {"name": "clash", "bytes": 1}},
        });
        let (lists, coverage) = collections_of(&kind, &shaped);
        assert_eq!(coverage["provided"], "not_a_map");
        assert_eq!(lists["provided"], json!([]));
        assert_eq!(coverage["capacity"], "key_field_collision");
        assert_eq!(
            lists["capacity"],
            json!([{"name": "memory_bytes", "bytes": 1}])
        );
    }

    #[test]
    fn a_collection_with_a_bad_name_or_pointer_makes_the_kind_unusable() {
        for bad in [
            json!([{"name": "Bad", "from": "/a", "key_field": "name"}]),
            json!([{"name": "a", "from": "a", "key_field": "name"}]),
            json!([{"name": "a", "from": "/a", "key_field": ""}]),
            json!([
                {"name": "a", "from": "/a", "key_field": "n"},
                {"name": "a", "from": "/b", "key_field": "n"}
            ]),
        ] {
            assert!(resolve_decl("capability_report", with("collections", bad)).is_err());
        }
    }

    #[test]
    fn a_stale_reasons_sentence_stays_in_detail_and_its_code_is_the_reason() {
        for (sentence, code) in [
            ("the host restarted since this report", "host_restarted"),
            (
                "node policy generation is now a, not b",
                "policy_generation_changed",
            ),
            (
                "the current node policy generation is unreadable",
                "policy_generation_unreadable",
            ),
            ("anything else, /home/x", "stale"),
        ] {
            assert_eq!(stale_code(sentence), code);
        }
    }

    #[test]
    fn a_failed_read_has_no_signer_standing_and_no_signing_principal() {
        let kind = usable(declaration());
        let verify = verify_object(&kind, &Found::Absent);
        assert!(verify["signer_status"].is_null());
        assert!(verify.get("signing_principal").is_none());
    }

    #[test]
    fn the_shipped_shape_of_a_declaration_resolves() {
        let kind = usable(declaration());
        assert_eq!(kind.verifier, Verifier::NodeSignedJsonDigest);
        assert_eq!(kind.storage, Storage::NodeFile);
        assert_eq!(kind.freshness, Freshness::NodePolicyGeneration);
        assert_eq!(
            kind.path,
            PathBuf::from(".ryeos/state/node-capability-report.json")
        );
    }

    #[test]
    fn a_definition_declaring_how_it_is_read_is_refused() {
        // Where a record is kept, how it is proved, how its key is formed, how
        // it goes stale and how large it may be belong to the closed reader.
        // A signed item that states any of them is refused, never read as a hint.
        for (field, value) in [
            (
                "storage",
                json!({"type": "node_file", "path": "../outside.json", "format": "json"}),
            ),
            ("verifier", json!("node_signed_json_digest")),
            ("key", json!("singleton")),
            ("freshness", json!("node_policy_generation")),
            ("max_bytes", json!(1048576)),
        ] {
            let error = resolve_decl("capability_report", with(field, value)).unwrap_err();
            assert!(
                error.contains("unknown field") && error.contains(field),
                "{field}: {error}"
            );
        }
    }

    #[test]
    fn a_definition_no_reader_serves_is_unusable() {
        let mut decl = declaration();
        decl["record_definition"] = json!("invented");
        let error = resolve_decl("invented", decl).unwrap_err();
        assert!(error.contains("no reader of this build"), "{error}");
    }

    #[test]
    fn a_declaration_that_mismatches_is_unusable() {
        assert!(resolve_decl("other_name", declaration()).is_err());
        assert!(resolve_decl("capability_report", with("extra", json!(1))).is_err());
    }

    #[test]
    fn an_unknown_kind_answers_as_absent() {
        let kinds = vec![LoadedDefinition {
            name: "capability_report".to_owned(),
            usable: Ok(usable(declaration())),
        }];
        assert!(find_definition(&kinds, "capability_report").is_ok());
        assert!(matches!(
            find_definition(&kinds, "objects_of_any_kind"),
            Err(HandlerError::NotFound)
        ));
        assert!(matches!(
            find_definition(&[], "capability_report"),
            Err(HandlerError::NotFound)
        ));
    }

    #[test]
    fn an_absent_record_reads_as_absent() {
        let root = tempfile::tempdir().unwrap();
        let kind = usable(declaration());
        assert!(matches!(
            read_record(&kind, root.path(), "sha256:current"),
            Found::Absent
        ));
    }

    fn record_file(root: &Path, kind: &UsableDefinition, bytes: &[u8]) {
        let path = root.join(&kind.path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn a_stale_format_is_a_failed_verification_with_no_body() {
        let root = tempfile::tempdir().unwrap();
        let kind = usable(declaration());
        record_file(
            root.path(),
            &kind,
            br#"{"report":{"schema":"ryeos.node.capability-report/v6","host":{"version":5}}}"#,
        );
        let found = read_record(&kind, root.path(), "sha256:current");
        assert!(matches!(
            &found,
            Found::Failed {
                code: "stale_format",
                ..
            }
        ));
        let answer = record_answer(&kind, &found, None);
        assert_eq!(answer["verify"]["status"], "failed");
        assert_eq!(answer["verify"]["reason"], "stale_format");
        assert_eq!(answer["verify"]["scheme"], "node_signed_json_digest");
        assert!(answer.get("body").is_none());
        assert_eq!(answer["truncated"], false);
    }

    #[test]
    fn an_oversized_record_fails_whole_and_discloses_nothing() {
        let root = tempfile::tempdir().unwrap();
        let mut kind = usable(declaration());
        kind.max_bytes = 16;
        record_file(root.path(), &kind, &[b' '; 64]);
        let found = read_record(&kind, root.path(), "sha256:current");
        assert!(matches!(
            &found,
            Found::Failed {
                code: "oversized",
                ..
            }
        ));
        let answer = record_answer(&kind, &found, None);
        assert_eq!(answer["verify"]["status"], "failed");
        assert_eq!(answer["verify"]["reason"], "oversized");
        assert!(answer.get("body").is_none());
        assert_eq!(answer["truncated"], false);
    }

    #[test]
    fn an_unreadable_record_is_a_failed_verification() {
        let root = tempfile::tempdir().unwrap();
        let kind = usable(declaration());
        record_file(root.path(), &kind, b"not json");
        let found = read_record(&kind, root.path(), "sha256:current");
        assert!(matches!(
            &found,
            Found::Failed {
                code: "unreadable",
                ..
            }
        ));
    }

    #[test]
    fn the_unverified_body_needs_the_capability() {
        assert!(matches!(
            require_unverified_authority(true, false),
            Err(HandlerError::Forbidden(_))
        ));
        assert!(require_unverified_authority(true, true).is_ok());
        assert!(require_unverified_authority(false, false).is_ok());
    }

    #[test]
    fn a_key_or_hash_that_names_nothing_answers_as_absent() {
        let kind = usable(declaration());
        let failed = Found::Failed {
            code: "unreadable",
            message: String::new(),
        };
        assert!(selected(&kind, None, None, &failed));
        assert!(selected(&kind, Some("singleton"), None, &failed));
        assert!(!selected(&kind, Some("other"), None, &failed));
        // A record that did not verify has no trustworthy hash to match.
        assert!(!selected(&kind, None, Some("sha256:abc"), &failed));
    }

    #[test]
    fn a_holder_filter_on_a_kind_without_a_holder_is_refused() {
        let kind = usable(declaration());
        assert!(refuse_unsupported_holder(&kind, None).is_ok());
        assert!(matches!(
            refuse_unsupported_holder(&kind, Some("fp:abc")),
            Err(HandlerError::BadRequest(_))
        ));
    }

    #[test]
    fn an_unusable_definition_answers_unverified_definition_with_its_reason() {
        let answer = unverified_definition_answer(
            "capability_report",
            "verifier `x` is not implemented on this node",
        );
        assert_eq!(answer["verify"]["status"], "unverified_definition");
        assert!(answer.get("body").is_none());
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    fn shown(verified: bool, truncated: bool) -> Value {
        let coverage = record_coverage(verified, &json!({ "truncated": truncated }));
        serde_json::to_value(&coverage).unwrap()
    }

    #[test]
    fn a_verified_record_read_in_full_is_complete() {
        let value = shown(true, false);
        assert_eq!(value["state"], "complete");
        assert_eq!(value["reason"], Value::Null);
    }

    #[test]
    fn a_verified_record_with_a_cut_body_is_partial() {
        let value = shown(true, true);
        assert_eq!(value["state"], "partial");
        assert_eq!(value["reason"], "body_truncated");
    }

    #[test]
    fn a_record_that_failed_verification_is_partial_whatever_its_body() {
        for truncated in [false, true] {
            let value = shown(false, truncated);
            assert_eq!(value["state"], "partial");
            assert_eq!(value["reason"], "record_unverified");
        }
    }
}

#[cfg(test)]
mod revision_tests {
    use super::*;

    fn failed(code: &'static str) -> Found {
        Found::Failed {
            code,
            message: "m".to_owned(),
        }
    }

    #[test]
    fn a_changed_failure_never_shares_a_revision_with_an_earlier_one() {
        let a = record_tip(&failed("record_oversized"), None).unwrap();
        let b = record_tip(&failed("record_unreadable"), None).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, record_tip(&Found::Absent, None).unwrap());
        let one = revision_of("records_get", "auth", &[("record", a.as_str())], "f");
        let two = revision_of("records_get", "auth", &[("record", b.as_str())], "f");
        assert_ne!(one, two);
    }

    #[test]
    fn a_served_unverified_body_is_part_of_the_tip() {
        let found = failed("record_unverified");
        let first = record_tip(&found, Some(&json!({"a": 1}))).unwrap();
        let second = record_tip(&found, Some(&json!({"a": 2}))).unwrap();
        let none = record_tip(&found, None).unwrap();
        assert_ne!(first, second);
        assert_ne!(first, none);
    }
}
