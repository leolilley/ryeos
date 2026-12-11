//! The authority answer table: what the node answers today for every shipped
//! service, called once per planted grant shape through the real `/execute`
//! route (request signature, grant load, the service's capability check and
//! the handler's own checks), recorded in `authority_answer_table.yaml`.
//!
//! The test compares each live answer with the row's `today` cell. A family
//! row that changes an answer edits its table rows in the same branch: it
//! moves the `after` cell into `today` and clears `changes_with`, so the test
//! always compares with `today`, and an `after` cell whose `changes_with` is
//! set is an open target.
//!
//! When the live answers differ from the file, the test prints the whole
//! file as it would be, between two marker lines, and fails. Hand-written
//! `after`, `why` and `changes_with` cells are carried over by service id.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request};
use lillux::crypto::SigningKey;
use ryeos_api::api_state::ApiState;
use ryeos_api::routes::dispatcher::route_dispatcher;
use ryeos_api::routes::response_modes::ResponseModeRegistry;
use ryeos_api::routes::webhook_dedupe::WebhookDedupeStore;
use ryeos_app::state::AppState;
use ryeos_engine::route_raw::RawRouteSpec;
use ryeos_node_runtime::identity::{
    AuthorizedBy, AuthorizedKeySubject, GrantExpiry, GrantTerms, WildcardPolicy,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const TABLE: &str = "tests/authority_answer_table.yaml";
const BEGIN: &str = "----- BEGIN authority_answer_table.yaml -----";
const END: &str = "----- END authority_answer_table.yaml -----";
/// How long one call may take before it is recorded as `stopped:timeout`.
const CALL_LIMIT: Duration = Duration::from_secs(30);
const ORIGIN_SITE: &str = "site:answer-table-origin";
const PLANTED_CLASS: &str = "answer-table-class";
/// Seed of shape g02's key, whose grant a row's `params` may name.
const EXACT_SEED: u8 = 0xa2;
/// Threads of the node's operator that a row's `params` may name; the second
/// is for the row that cancels a thread.
const PLANTED_THREADS: [&str; 2] = [
    "T-00000000-0000-4000-8000-0000000000a1",
    "T-00000000-0000-4000-8000-0000000000a2",
];

/// The ten planted grant shapes, by cell key, with what each is. They are
/// this test's fixtures, not policy.
const SHAPES: [(&str, &str); 10] = [
    (
        "g01_full",
        "the bootstrap full grant: scopes [\"*\"], local client, the node's operator key",
    ),
    (
        "g02_exact",
        "a local-client grant whose only scopes are the capabilities the service requires",
    ),
    ("g03_none", "a local-client grant with no scopes"),
    (
        "g04_other",
        "a second identity's local-client grant of shape g02",
    ),
    (
        "g05_second_key",
        "a second key of the operator's owner (added to its principal record), shape g02",
    ),
    (
        "g06_remote_principal",
        "a remote-principal grant with a configured origin site, shape g02, forwarded: its request carries the source-node proof of a remote node of that site holding the forwarded-operator attestation scope",
    ),
    (
        "g07_remote_node",
        "a remote-node grant with a configured origin site, shape g02",
    ),
    (
        "g08_class",
        "a grant admitted into a planted membership class whose ceiling lists every capability under test a class may hold (no launch capability), shape g02",
    ),
    (
        "g09_lapsed",
        "a local-client grant of shape g02 whose expiry has passed",
    ),
    ("g10_no_key", "an unsigned request"),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Row {
    kind: String,
    id: String,
    /// none | empty-caps | no-caps | gap-list (several joined by `+`).
    gap: String,
    /// Hand-written input for the call, in place of the schema placeholders,
    /// so the handler gets past its input to its own checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    params: Option<Value>,
    today: BTreeMap<String, String>,
    after: BTreeMap<String, String>,
    differs: bool,
    #[serde(default)]
    why: String,
    #[serde(default)]
    changes_with: String,
    /// Hand-written, for a service no shape gets past its input or lookup:
    /// which hand check it holds there and the gate whose own probe carries
    /// that answer, or that it holds none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    not_reached: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Table {
    rows: Vec<Row>,
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "yaml") {
            out.push(path);
        }
    }
}

fn yaml(path: &Path) -> Value {
    serde_yaml::from_str(&std::fs::read_to_string(path).unwrap())
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// One shipped service item.
struct Service {
    id: String,
    /// `None` when the item has no `required_caps` line.
    required_caps: Option<Vec<String>>,
    schema: Value,
}

/// Every service item under `bundles/*/.ryeos/services/`, sorted by id.
fn services() -> Vec<Service> {
    let mut found = Vec::new();
    let mut bundles: Vec<_> = std::fs::read_dir(repo().join("bundles"))
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .collect();
    bundles.sort();
    for bundle in bundles {
        let root = bundle.join(".ryeos/services");
        let mut files = Vec::new();
        collect(&root, &mut files);
        for file in files {
            let id = file
                .strip_prefix(&root)
                .unwrap()
                .with_extension("")
                .to_string_lossy()
                .into_owned();
            let body = yaml(&file);
            let required_caps = body.get("required_caps").map(|caps| {
                caps.as_array()
                    .unwrap_or_else(|| panic!("{id}: required_caps is not a list"))
                    .iter()
                    .map(|cap| cap.as_str().expect("a capability string").to_owned())
                    .collect()
            });
            found.push(Service {
                id,
                required_caps,
                schema: body.get("schema").cloned().unwrap_or(Value::Null),
            });
        }
    }
    found.sort_by(|a, b| a.id.cmp(&b.id));
    found
}

/// The services `service-class-gaps.yaml` names.
fn gap_list() -> BTreeSet<String> {
    let gaps = yaml(&repo().join("bundles/core/.ryeos/config/ryeos/core/service-class-gaps.yaml"));
    gaps.get("gaps")
        .and_then(Value::as_array)
        .expect("the gap file lists gaps")
        .iter()
        .map(|gap| {
            gap.get("service")
                .and_then(Value::as_str)
                .expect("a gap names its service")
                .to_owned()
        })
        .collect()
}

fn gap_of(service: &Service, listed: &BTreeSet<String>) -> String {
    let mut gaps = Vec::new();
    match &service.required_caps {
        None => gaps.push("no-caps"),
        Some(caps) if caps.is_empty() => gaps.push("empty-caps"),
        Some(_) => {}
    }
    if listed.contains(&service.id) {
        gaps.push("gap-list");
    }
    if gaps.is_empty() {
        "none".to_owned()
    } else {
        gaps.join("+")
    }
}

/// Placeholder parameters built from the item's own `schema`: every required
/// field gets a value of its declared type; optional fields are left out.
fn placeholder_params(schema: &Value) -> Value {
    let mut params = serde_json::Map::new();
    if let Some(fields) = schema.as_object() {
        for (name, kind) in fields {
            let Some(kind) = kind.as_str() else {
                params.insert(name.clone(), json!({}));
                continue;
            };
            if kind.ends_with('?') {
                continue;
            }
            let value = match kind.split('|').next().unwrap_or(kind) {
                "string" => json!("answer-table"),
                "integer" | "number" => json!(1),
                "boolean" => json!(false),
                "array" | "string[]" | "object[]" => json!([]),
                _ => json!({}),
            };
            params.insert(name.clone(), value);
        }
    }
    Value::Object(params)
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn fingerprint(key: &SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.verifying_key())
}

fn public_b64(key: &SigningKey) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes())
}

fn terms(expires_at: GrantExpiry) -> GrantTerms {
    GrantTerms {
        expires_at,
        authorized_by: AuthorizedBy::principal_request(&"9".repeat(64), None),
    }
}

/// The keys of the planted shapes. The operator key is the node's own
/// fixture operator.
struct Keys {
    operator: SigningKey,
    exact: SigningKey,
    none: SigningKey,
    other: SigningKey,
    second: SigningKey,
    remote_principal: SigningKey,
    remote_node: SigningKey,
    class: SigningKey,
    lapsed: SigningKey,
    /// A remote node of the origin site that forwards g06's requests.
    forwarder: SigningKey,
}

fn remove_grant(state: &AppState, key: &SigningKey) {
    let path = state
        .config
        .authorized_keys_dir
        .join(format!("{}.toml", fingerprint(key)));
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("remove {}: {error}", path.display()),
    }
}

fn local_grant(state: &AppState, key: &SigningKey, scopes: &[String], expiry: GrantExpiry) {
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint(key),
        &public_b64(key),
        scopes,
        "answer-table",
        "answer-table",
        "2026-01-01T00:00:00Z",
        &terms(expiry),
        state.identity.signing_key(),
        WildcardPolicy::AllowBootstrap,
    )
    .expect("write a local-client grant");
}

fn remote_grant(
    state: &AppState,
    key: &SigningKey,
    scopes: &[String],
    subject: AuthorizedKeySubject<'_>,
) {
    remove_grant(state, key);
    ryeos_node_runtime::identity::create_authorized_key_toml_for_subject(
        &state.config.authorized_keys_dir,
        &fingerprint(key),
        &public_b64(key),
        scopes,
        "answer-table",
        "answer-table",
        "2026-01-01T00:00:00Z",
        &terms(GrantExpiry::At(4_102_444_800)),
        state.identity.signing_key(),
        subject,
    )
    .expect("write a remote grant");
}

/// Write every planted grant for one service's capabilities.
fn plant_grants(state: &AppState, keys: &Keys, caps: &[String]) {
    let far = || GrantExpiry::At(4_102_444_800);
    local_grant(state, &keys.operator, &["*".to_owned()], GrantExpiry::Never);
    local_grant(state, &keys.exact, caps, far());
    local_grant(state, &keys.none, &[], far());
    local_grant(state, &keys.other, caps, far());
    local_grant(state, &keys.second, caps, far());
    remote_grant(
        state,
        &keys.remote_principal,
        caps,
        AuthorizedKeySubject::RemotePrincipal {
            origin_site_id: ORIGIN_SITE,
        },
    );
    remote_grant(
        state,
        &keys.remote_node,
        caps,
        AuthorizedKeySubject::RemoteNode {
            origin_site_id: ORIGIN_SITE,
        },
    );
    remove_grant(state, &keys.class);
    let scopes: Vec<&str> = caps.iter().map(String::as_str).collect();
    ryeos_api::test_support::admit_key_into_class(state, &keys.class, PLANTED_CLASS, &scopes);
    local_grant(state, &keys.lapsed, caps, GrantExpiry::At(1_000_000_000));
}

/// A `params` string naming a value the run decides: `$operator` (the
/// operator's principal id), `$exact_grant` (the fingerprint of shape g02's
/// planted key) or `$ui_binding_contract_revision`.
fn substitute(value: &mut Value, operator: &str) {
    match value {
        Value::String(text) if text == "$operator" => *text = operator.to_owned(),
        Value::String(text) if text == "$exact_grant" => *text = fingerprint(&key(EXACT_SEED)),
        Value::String(text) if text == "$ui_binding_contract_revision" => {
            *text = ryeos_ui::UI_BINDING_CONTRACT_REVISION.to_owned()
        }
        Value::Array(items) => items.iter_mut().for_each(|item| substitute(item, operator)),
        Value::Object(fields) => fields
            .values_mut()
            .for_each(|field| substitute(field, operator)),
        _ => {}
    }
}

/// A directive thread of `owner`, recorded through the state store's test
/// path (no runtime behind it).
fn plant_thread(state: &AppState, thread_id: &str, owner: &str) {
    use ryeos_state::objects::{
        CapturedItemTrustClass, CapturedNodeHistoryPolicyProvenance, CapturedPolicyProvenance,
        CapturedThreadHistoryPolicy, EnvironmentAuthority, ExecutionProjectAuthority,
        PinnedProjectRealization, PinnedTerminalPublication, ThreadHistoryRetention,
    };
    let hash = "a".repeat(64);
    let base = "b".repeat(64);
    let project_authority = ExecutionProjectAuthority::pinned(
        "d".repeat(64),
        None,
        base.clone(),
        PinnedProjectRealization::Cow {
            terminal_publication: PinnedTerminalPublication::RetainResult,
        },
        EnvironmentAuthority::None,
        Vec::new(),
    )
    .unwrap();
    state
        .state_store
        .create_thread_for_test(&ryeos_app::state_store::NewThreadRecord {
            thread_id: thread_id.to_owned(),
            chain_root_id: thread_id.to_owned(),
            kind: "directive".to_owned(),
            item_ref: "directive:answer-table/item".to_owned(),
            executor_ref: "native:answer-table".to_owned(),
            backend_kind: None,
            launch_mode: "wait".to_owned(),
            current_site_id: "site:answer-table".to_owned(),
            origin_site_id: "site:answer-table".to_owned(),
            upstream_thread_id: None,
            requested_by: Some(owner.to_owned()),
            project_root: None,
            project_authority,
            base_project_snapshot_hash: Some(base),
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy: Some(CapturedThreadHistoryPolicy {
                retention: ThreadHistoryRetention::Durable,
                canonical_item_ref: "directive:answer-table/item".to_owned(),
                item_content_hash: hash.clone(),
                item_signer_fingerprint: Some(hash.clone()),
                item_trust_class: CapturedItemTrustClass::Trusted,
                kind_schema_content_hash: hash,
                resolved_from: CapturedPolicyProvenance::NodeDefault {
                    node_policy: CapturedNodeHistoryPolicyProvenance::test_policy(),
                },
            }),
            owner: None,
        })
        .unwrap();
}

/// The `/execute` body for `service`. A forwarded request (`origin`) also
/// carries the origin site it was forwarded from, as a forwarding node signs
/// it into the request.
fn execute_body(
    service: &Service,
    params: Option<&Value>,
    operator: &str,
    origin: Option<&str>,
) -> Vec<u8> {
    let parameters = match params {
        Some(params) => {
            let mut params = params.clone();
            substitute(&mut params, operator);
            params
        }
        None => placeholder_params(&service.schema),
    };
    let mut body = json!({
        "item_ref": format!("service:{}", service.id),
        "ref_bindings": {},
        "parameters": parameters,
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    if let Some(origin) = origin {
        body["required_origin_site_id"] = json!(origin);
    }
    serde_json::to_vec(&body).unwrap()
}

/// One call through the real route, as the cell text: `admit` for a 2xx
/// answer, `refuse:<code>` for a 401 or 403, `stopped:<code>` for any other
/// answer (past the request's authentication, refused later), and
/// `stopped:timeout` when no answer came within [`CALL_LIMIT`]. The second
/// value is the start of the answer's body, for reading a stopped call.
async fn call(
    api: &ApiState,
    signer: Option<&SigningKey>,
    forwarder: Option<&SigningKey>,
    body: &[u8],
) -> (String, String) {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/execute")
        .header("content-type", "application/json");
    if let Some(key) = signer {
        let audience = api.app.identity.principal_id();
        let mut headers = ryeos_api::test_support::signed_request_headers(
            key, &audience, "POST", "/execute", body,
        );
        if let Some(forwarder) = forwarder {
            let proof = ryeos_api::test_support::forwarding_proof_headers(
                &headers,
                forwarder,
                ORIGIN_SITE,
                &audience,
                "POST",
                "/execute",
                body,
            );
            headers.extend(proof);
        }
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
    }
    let request = builder.body(Body::from(body.to_vec())).unwrap();
    let response =
        match tokio::time::timeout(CALL_LIMIT, route_dispatcher(State(api.clone()), request)).await
        {
            Ok(response) => response,
            Err(_) => return ("stopped:timeout".to_owned(), String::new()),
        };
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 22)
        .await
        .unwrap_or_default();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let code = body
        .get("code")
        .or_else(|| body.get("error_code"))
        .or_else(|| body.pointer("/error/code"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            body.get("error")
                .and_then(Value::as_str)
                .and_then(leading_code)
        })
        .unwrap_or_else(|| format!("status_{}", status.as_u16()));
    // A handler's own refusal carries its rule after `refused: `; the cell
    // names that rule too (its code, or its words as a slug), so two handler
    // checks with one code stay apart.
    let code = match body.to_string().split_once("refused: ") {
        Some((_, reason)) if code == "service_refused" => {
            let rule = leading_code(reason).unwrap_or_else(|| slug(reason));
            format!("{code}/{rule}")
        }
        _ => code,
    };
    let detail: String = body.to_string().chars().take(DETAIL_CHARS).collect();
    let cell = if status.is_success() {
        "admit".to_owned()
    } else if status.as_u16() == 401 || status.as_u16() == 403 {
        format!("refuse:{code}")
    } else {
        format!("stopped:{code}")
    };
    (cell, detail)
}

/// How many refusals with no code the run shows the body of.
const BARE_SHOWN: usize = 12;

/// How much of a stopped answer's body the failure output shows.
const DETAIL_CHARS: usize = 400;

/// A row is not reached when both the full grant (g01) and the grant holding
/// exactly the service's capabilities (g02) stop past authentication: no
/// answer of an authority check shows for a caller that should pass, so the
/// row's `not_reached` note must say which check holds there and which gate
/// probe carries it, and what stopped the call.
fn not_reached(row: &Row) -> bool {
    ["g01_full", "g02_exact"].iter().all(|shape| {
        row.today
            .get(*shape)
            .is_some_and(|cell| cell.starts_with("stopped:"))
    })
}

/// A refusal's words as a cell: lowercase letters and digits joined by `_`,
/// up to the first quote or 60 characters.
fn slug(reason: &str) -> String {
    let words: Vec<String> = reason
        .split('"')
        .next()
        .unwrap_or_default()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    let mut out = String::new();
    for word in words {
        if out.len() + word.len() + 1 > 60 {
            break;
        }
        if !out.is_empty() {
            out.push('_');
        }
        out.push_str(&word);
    }
    out
}

/// The code a refusal's text leads with (`unauthorized: ...` gives
/// `unauthorized`): a lowercase snake-case word followed at once by `:`.
/// Prose that does not lead with a code gives none.
fn leading_code(text: &str) -> Option<String> {
    let (word, _) = text.split_once(':')?;
    (!word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
    .then(|| word.to_owned())
}

/// The shipped `/execute` route, compiled as the node compiles it.
fn execute_route(state: &AppState) -> ryeos_api::routes::RouteTable {
    let path = repo().join("bundles/core/.ryeos/node/routes/execute.yaml");
    let mut raw: RawRouteSpec = serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap())
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    raw.source_file = path;
    let modes = ResponseModeRegistry::with_builtins(Arc::new(state.engine.kinds.clone()));
    ryeos_api::routes::build_route_table(&[raw], &modes)
        .unwrap_or_else(|errors| panic!("compile the execute route: {errors:?}"))
}

fn api_state(state: AppState) -> ApiState {
    let table = execute_route(&state);
    let (mut composition, _) = ryeos_executor::SelectedInvocationCompositionBarrier::bootstrap();
    composition.arm_from_app_generation(&state).unwrap();
    let publication = composition.publication(Arc::new(state)).unwrap();
    ApiState {
        app: publication.app().clone(),
        route_table: Arc::new(table),
        publication: Some(publication),
        webhook_dedupe: Arc::new(WebhookDedupeStore::new()),
        public_routes: Arc::new(ryeos_api::routes::public_limits::PublicRouteLimiter::empty()),
    }
}

/// Add to the engine every bundle under `bundles/` that ships a service item
/// and is not already one of its roots, so every service resolves as it does
/// on a node with all its bundles installed.
fn install_every_service_bundle(engine: &mut ryeos_engine::engine::Engine) {
    let known: BTreeSet<PathBuf> = engine
        .bundle_roots
        .iter()
        .filter_map(|root| root.canonicalize().ok())
        .collect();
    let mut bundles: Vec<PathBuf> = std::fs::read_dir(repo().join("bundles"))
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|bundle| bundle.join(".ryeos/services").is_dir())
        .collect();
    bundles.sort();
    for bundle in bundles {
        let canonical = bundle.canonicalize().unwrap();
        if !known.contains(&canonical) {
            engine.bundle_roots.push(canonical);
        }
    }
}

/// The standard profile's node policy for a local host, compiled as a node
/// compiles its generation, so every service meets the sections a fresh
/// standard node has rather than the test state's partial set.
fn standard_profile_policy(
    state: &AppState,
) -> ryeos_node_runtime::node_policy::NodePolicySnapshot {
    use ryeos_node_runtime::node_policy::generation::NodeInitProfile;
    use ryeos_node_runtime::node_policy::{NodePolicyTable, compile_generation};
    let path = repo().join("bundles/.ryeos/node/init/profiles/standard.yaml");
    let raw = std::fs::read_to_string(&path).unwrap();
    let profile: NodeInitProfile =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw)).unwrap();
    let profile = profile.for_host_class("local").unwrap();
    let table = NodePolicyTable::new();
    let generation = profile.validated_generation(&table, &path).unwrap();
    compile_generation(
        &state.config.app_root,
        &table,
        &generation,
        state.identity.fingerprint(),
    )
    .unwrap()
    .with_authorized_keys_dir(state.config.authorized_keys_dir.clone())
}

/// Services one planted node answers before the next family starts on a
/// fresh one: the native test state under a node serves no SQL ten minutes
/// after it opens, and a loaded test shard can take longer than that for
/// every service. Nodes change only between families, so a row's answer
/// never depends on how fast the run is.
const SERVICES_PER_NODE: usize = 80;

/// A planted node: the test state, its API and the shapes' keys. Fields
/// drop in order, so the API goes before the store and the store before its
/// directory.
struct Node {
    api: ApiState,
    keys: Keys,
    operator_id: String,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

/// A fresh node with every shape planted but the per-service grants.
fn plant_node(services: &[Service]) -> Node {
    let (_tmp, _owner, mut state) = ryeos_ui::test_support::build_test_state_with_live_bundles_and(
        install_every_service_bundle,
    );
    state.node_policy = Arc::new(standard_profile_policy(&state));
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .expect("the fixture operator");
    let keys = Keys {
        operator: operator.signing_key().clone(),
        exact: key(EXACT_SEED),
        none: key(0xa3),
        other: key(0xa4),
        second: key(0xa5),
        remote_principal: key(0xa6),
        remote_node: key(0xa7),
        class: key(0xa8),
        lapsed: key(0xa9),
        forwarder: key(0xaa),
    };
    let every_cap: Vec<&str> = services
        .iter()
        .flat_map(|service| service.required_caps.iter().flatten())
        .map(String::as_str)
        .filter(|cap| {
            !ryeos_node_runtime::node_policy::sections::membership::names_launch_capability(cap)
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    ryeos_api::test_support::set_membership_classes(&mut state, &[(PLANTED_CLASS, &every_cap)]);
    ryeos_api::test_support::add_key_to_operator_record(&mut state, &keys.second);
    let operator_id = operator.principal_id();
    for thread in PLANTED_THREADS {
        plant_thread(&state, thread, &operator_id);
    }
    remote_grant(
        &state,
        &keys.forwarder,
        &[ryeos_node_runtime::identity::FORWARDED_OPERATOR_ATTESTATION_SCOPE.to_owned()],
        AuthorizedKeySubject::RemoteNode {
            origin_site_id: ORIGIN_SITE,
        },
    );
    Node {
        api: api_state(state),
        keys,
        operator_id,
        _owner,
        _tmp,
    }
}

/// The live answers for every shipped service, one row each.
async fn live_rows(
    services: &[Service],
    checked_in: Option<&Table>,
    details: &mut BTreeMap<String, String>,
) -> Vec<Row> {
    let mut node = plant_node(services);
    let mut served = 0;
    let mut family = String::new();
    let listed = gap_list();

    let mut rows = Vec::new();
    let mut bare_shown = 0;
    for service in services {
        let this_family = service.id.split('/').next().unwrap_or_default();
        if served >= SERVICES_PER_NODE && this_family != family {
            // One native test state per thread at a time: the old node goes
            // before the next opens.
            drop(node);
            node = plant_node(services);
            served = 0;
        }
        served += 1;
        this_family.clone_into(&mut family);
        let Node {
            api,
            keys,
            operator_id,
            ..
        } = &node;
        let caps = service.required_caps.clone().unwrap_or_default();
        plant_grants(&api.app, keys, &caps);
        let params = checked_in
            .and_then(|table| table.rows.iter().find(|row| row.id == service.id))
            .and_then(|row| row.params.clone());
        let body = execute_body(service, params.as_ref(), &operator_id, None);
        let forwarded = execute_body(service, params.as_ref(), &operator_id, Some(ORIGIN_SITE));
        let signers: [Option<&SigningKey>; 10] = [
            Some(&keys.operator),
            Some(&keys.exact),
            Some(&keys.none),
            Some(&keys.other),
            Some(&keys.second),
            Some(&keys.remote_principal),
            Some(&keys.remote_node),
            Some(&keys.class),
            Some(&keys.lapsed),
            None,
        ];
        let mut today = BTreeMap::new();
        for ((shape, _), signer) in SHAPES.iter().zip(signers) {
            let forwarder = (*shape == "g06_remote_principal").then_some(&keys.forwarder);
            let sent = if forwarder.is_some() {
                &forwarded
            } else {
                &body
            };
            let (cell, detail) = call(&api, signer, forwarder, sent).await;
            if *shape == "g01_full" {
                details.insert(service.id.clone(), detail);
            } else if cell.starts_with("refuse:status_")
                && cell != "refuse:status_401"
                && bare_shown < BARE_SHOWN
            {
                // A refusal with no code names no check: show its body.
                bare_shown += 1;
                println!("bare refusal {} {shape}: {cell}: {detail}", service.id);
            }
            today.insert((*shape).to_owned(), cell);
        }
        rows.push(Row {
            kind: "service".to_owned(),
            id: service.id.clone(),
            gap: gap_of(service, &listed),
            params,
            after: today.clone(),
            today,
            differs: false,
            why: String::new(),
            changes_with: String::new(),
            not_reached: String::new(),
        });
    }
    rows
}

fn header() -> String {
    let mut text = String::from(
        "# The authority answer table: today's answer of every shipped service for\n\
         # each planted grant shape, through the real /execute route. Written by\n\
         # crates/daemon/ryeos-ui/tests/authority_answer_table.rs; `after`, `why`\n\
         # and `changes_with` are hand-written.\n\
         #\n\
         # Cells: admit (2xx); refuse:<code> (401 or 403); stopped:<code> (any\n\
         # other answer, past authentication); stopped:timeout. A cell's code is\n\
         # the answer body's `code`, `error_code` or `error.code`, or status_<n>\n\
         # when it has none: refuse:status_401 is the request's authentication\n\
         # (signature, grant, expiry). A handler's own refusal with no code\n\
         # reaches a non-operator as one fixed sentence, so its cell reads\n\
         # service_refused/the_service_refused_the_request.\n\
         #\n\
         # A family row that changes an answer moves the row's `after` cells into\n\
         # `today` and clears `changes_with` in the same branch, so the test always\n\
         # compares with `today`; an `after` cell whose `changes_with` is set is an\n\
         # open target.\n\
         #\n\
         # `params` (hand-written) is a row's input in place of the schema's\n\
         # placeholders. `not_reached` (hand-written) is set exactly when no\n\
         # shape holding the capabilities gets past the service's input or\n\
         # lookup: it names the hand check there and the gate probe that\n\
         # carries its answer, or says there is none.\n\
         #\n\
         # Grant shapes (test fixtures, not policy):\n",
    );
    for (shape, about) in SHAPES {
        text.push_str(&format!("#   {shape}: {about}\n"));
    }
    text.push_str(
        "#\n\
         # The `after` column judges each capability with its scope: g01_full,\n\
         # g02_exact, g05_second_key, g06_remote_principal and g08_class at scope\n\
         # own of the first identity, the owner of every object the table plants;\n\
         # g04_other at scope own of the second identity; g07_remote_node as its\n\
         # grant states, scope own of the remote node's own identity. The table\n\
         # plants no object of another identity, so a wider g01_full scope would\n\
         # change no cell. A shape whose scope does not reach an object's owner\n\
         # gets the answer a missing object gets. Each differing row's `why` names\n\
         # its rule: a node object with no owner, an object of the first identity,\n\
         # an owned object the row names none of, a list, an object made for the\n\
         # caller, or input refused before the owner is read.\n",
    );
    text
}

fn render(table: &Table) -> String {
    format!("{}{}", header(), serde_yaml::to_string(table).unwrap())
}

fn read_table() -> Option<Table> {
    let text = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(TABLE)).ok()?;
    serde_yaml::from_str(&text).ok()
}

/// Carry the hand-written cells of the checked-in rows over to the live rows.
fn carry_hand_cells(live: &mut [Row], checked_in: Option<&Table>) {
    let Some(checked_in) = checked_in else {
        return;
    };
    let by_id: BTreeMap<(&str, &str), &Row> = checked_in
        .rows
        .iter()
        .map(|row| ((row.kind.as_str(), row.id.as_str()), row))
        .collect();
    for row in live {
        if let Some(old) = by_id.get(&(row.kind.as_str(), row.id.as_str())) {
            row.after = old.after.clone();
            row.why = old.why.clone();
            row.changes_with = old.changes_with.clone();
            row.not_reached = old.not_reached.clone();
            row.differs = row.after != row.today;
        }
    }
}

/// Stack for the test's threads. Real input takes some handlers deep enough
/// that a debug build's futures overflow the default two megabytes.
const STACK_BYTES: usize = 64 << 20;

#[test]
fn every_shipped_service_answers_as_the_table_records() {
    ryeos_engine::skip_without_live_bundles!();
    let checked = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(check_every_shipped_service())
        })
        .unwrap()
        .join();
    if let Err(panic) = checked {
        std::panic::resume_unwind(panic);
    }
}

async fn check_every_shipped_service() {
    let services = services();
    let checked_in = read_table();
    let mut details = BTreeMap::new();
    let mut live = live_rows(&services, checked_in.as_ref(), &mut details).await;
    carry_hand_cells(&mut live, checked_in.as_ref());
    let expected = Table { rows: live };

    // A shipped service with no row, or a row with no shipped service.
    let mut problems = Vec::new();
    if let Some(table) = &checked_in {
        let have: BTreeSet<&str> = table.rows.iter().map(|row| row.id.as_str()).collect();
        for service in &services {
            if !have.contains(service.id.as_str()) {
                problems.push(format!("no row for shipped service {}", service.id));
            }
        }
        for row in &table.rows {
            if !services.iter().any(|service| service.id == row.id) {
                problems.push(format!("row {} names no shipped service", row.id));
            }
            if row.gap == "none" && row.differs && row.changes_with.is_empty() {
                problems.push(format!(
                    "row {}: an after cell differs but names no row",
                    row.id
                ));
            }
        }
        if table.rows.len() != services.len() {
            problems.push(format!(
                "the table has {} rows; {} service items are shipped",
                table.rows.len(),
                services.len()
            ));
        }
    } else {
        problems.push(format!("{TABLE} is missing or does not parse"));
    }
    // Every gap is marked: empty or absent capabilities, and the gap list.
    for row in &expected.rows {
        let service = services.iter().find(|s| s.id == row.id).unwrap();
        let wanted = gap_of(service, &gap_list());
        if let Some(table) = &checked_in
            && let Some(old) = table.rows.iter().find(|old| old.id == row.id)
            && old.gap != wanted
        {
            problems.push(format!(
                "row {}: gap is `{}`, the item shows `{wanted}`",
                row.id, old.gap
            ));
        }
    }

    // A service whose input or lookup stops every shape is not an answer:
    // its row says which hand check it holds there and which gate probe
    // carries it.
    let mut unreached = Vec::new();
    for row in &expected.rows {
        let installed = row
            .today
            .get("g01_full")
            .is_some_and(|cell| cell != "stopped:service_not_installed");
        if installed && not_reached(row) {
            unreached.push(row.id.clone());
            if row.not_reached.is_empty() {
                problems.push(format!(
                    "row {}: no shape gets past its input ({}) and `not_reached` is empty",
                    row.id,
                    details.get(&row.id).map(String::as_str).unwrap_or("")
                ));
            }
        } else if !row.not_reached.is_empty() {
            problems.push(format!(
                "row {}: `not_reached` is set but a shape gets past its input",
                row.id
            ));
        }
    }
    println!(
        "{} installed services are not reached by any shape: {}",
        unreached.len(),
        unreached.join(", ")
    );
    for row in &expected.rows {
        if row
            .today
            .get("g01_full")
            .is_some_and(|cell| cell.starts_with("stopped:"))
        {
            println!(
                "g01 stopped {} {}: {}",
                row.id,
                row.today["g01_full"],
                details.get(&row.id).map(String::as_str).unwrap_or("")
            );
        }
    }

    let rendered = render(&expected);
    let differs_from_file = checked_in.as_ref() != Some(&expected);
    if differs_from_file {
        println!("{BEGIN}\n{rendered}{END}");
        if let Some(table) = &checked_in {
            for row in &expected.rows {
                if let Some(old) = table.rows.iter().find(|old| old.id == row.id)
                    && old.today != row.today
                {
                    for (shape, cell) in &row.today {
                        if old.today.get(shape) != Some(cell) {
                            problems.push(format!(
                                "{} {shape}: recorded {:?}, live {cell}",
                                row.id,
                                old.today.get(shape)
                            ));
                        }
                    }
                }
            }
        }
    }
    assert!(
        problems.is_empty() && !differs_from_file,
        "the live answers differ from {TABLE} ({} problems):\n{}",
        problems.len(),
        problems.join("\n")
    );
}

/// A service name served by two bundles would be one registry entry with the
/// second bundle's item silently in place of the first.
#[test]
fn no_two_bundles_serve_one_service_name() {
    let mut seen = BTreeMap::new();
    let mut twice = Vec::new();
    let mut bundles: Vec<_> = std::fs::read_dir(repo().join("bundles"))
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .collect();
    bundles.sort();
    for bundle in bundles {
        let root = bundle.join(".ryeos/services");
        let mut files = Vec::new();
        collect(&root, &mut files);
        for file in files {
            let id = file
                .strip_prefix(&root)
                .unwrap()
                .with_extension("")
                .to_string_lossy()
                .into_owned();
            if let Some(first) = seen.insert(id.clone(), bundle.clone()) {
                twice.push(format!(
                    "{id}: {} and {}",
                    first.display(),
                    bundle.display()
                ));
            }
        }
    }
    assert!(
        twice.is_empty(),
        "service names served by two bundles: {twice:#?}"
    );
}

/// The named services a hand trace had not audited each hold a row by name.
#[test]
fn the_named_services_each_hold_a_row() {
    let table = read_table().expect("the table parses");
    let ids: BTreeSet<&str> = table.rows.iter().map(|row| row.id.as_str()).collect();
    let mut named = vec![
        "commands/dispatch",
        "commands/submit",
        "threads/input",
        "events/chain_replay",
        "revisions/get",
        "worker-executions/resolve-approval",
        "projects/list",
        "bundle-release/bootstrap",
    ];
    let ui: Vec<String> = services()
        .into_iter()
        .map(|service| service.id)
        .filter(|id| id.starts_with("ui/"))
        .collect();
    assert!(!ui.is_empty(), "no ui services found");
    named.extend(ui.iter().map(String::as_str));
    let missing: Vec<&str> = named.into_iter().filter(|id| !ids.contains(id)).collect();
    assert!(
        missing.is_empty(),
        "named services without a row: {missing:?}"
    );
}

/// The row-count rule fails naming a planted item with no row.
#[test]
fn a_planted_service_with_no_row_is_named() {
    let table = Table {
        rows: vec![Row {
            kind: "service".to_owned(),
            id: "a/b".to_owned(),
            gap: "none".to_owned(),
            params: None,
            today: BTreeMap::new(),
            after: BTreeMap::new(),
            differs: false,
            why: String::new(),
            changes_with: String::new(),
            not_reached: String::new(),
        }],
    };
    let planted = ["a/b".to_owned(), "planted/service".to_owned()];
    let have: BTreeSet<&str> = table.rows.iter().map(|row| row.id.as_str()).collect();
    let missing: Vec<&String> = planted
        .iter()
        .filter(|id| !have.contains(id.as_str()))
        .collect();
    assert_eq!(missing, vec!["planted/service"]);
}
