//! One call through the shipped `/execute` route as a planted shape's key,
//! and the threads those calls read: shared by the authority tables and the
//! family tests that run against the same planted node. Fixtures, not policy.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request};
use lillux::crypto::Ed25519SigningKey;
use ryeos_api::api_state::ApiState;
use ryeos_api::routes::dispatcher::route_dispatcher;
use ryeos_api::routes::response_modes::ResponseModeRegistry;
use ryeos_api::routes::webhook_dedupe::WebhookDedupeStore;
use ryeos_app::state::AppState;
use ryeos_engine::route_raw::RawRouteSpec;
use serde_json::{Value, json};

use super::shapes::{ORIGIN_SITE, repo};

/// How long one call may take before it is recorded as `stopped:timeout`.
pub const CALL_LIMIT: Duration = Duration::from_secs(30);

/// The `/execute` body calling `service:<service_id>` with `parameters`. A
/// forwarded request (`origin`) also carries the origin site it was
/// forwarded from, as a forwarding node signs it into the request.
pub fn request_body(service_id: &str, parameters: Value, origin: Option<&str>) -> Vec<u8> {
    let mut body = json!({
        "item_ref": format!("service:{service_id}"),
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

/// A directive thread of `owner`, recorded through the state store's test
/// path (no runtime behind it).
pub fn plant_thread(state: &AppState, thread_id: &str, owner: &str) {
    plant_thread_in_chain(state, thread_id, thread_id, owner);
}

/// A directive thread of `owner` inside the chain rooted at `chain_root_id`.
pub fn plant_thread_in_chain(state: &AppState, thread_id: &str, chain_root_id: &str, owner: &str) {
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
            chain_root_id: chain_root_id.to_owned(),
            kind: "directive".to_owned(),
            item_ref: "directive:answer-table/item".to_owned(),
            executor_ref: "native:answer-table".to_owned(),
            backend_kind: None,
            launch_mode: "wait".to_owned(),
            current_site_id: "site:answer-table".to_owned(),
            origin_site_id: "site:answer-table".to_owned(),
            upstream_thread_id: (thread_id != chain_root_id).then(|| chain_root_id.to_owned()),
            requested_by: Some(owner.to_owned()),
            project_root: None,
            project_authority,
            base_project_snapshot_hash: Some(base),
            usage_subject: None,
            usage_subject_asserted_by: None,
            // Only a chain root carries the captured history policy.
            captured_history_policy: (thread_id == chain_root_id).then(|| {
                CapturedThreadHistoryPolicy {
                    retention: ThreadHistoryRetention::Durable,
                    canonical_item_ref: "directive:answer-table/item".to_owned(),
                    item_content_hash: hash.clone(),
                    item_signer_fingerprint: Some(hash.clone()),
                    item_trust_class: CapturedItemTrustClass::Trusted,
                    kind_schema_content_hash: hash,
                    resolved_from: CapturedPolicyProvenance::NodeDefault {
                        node_policy: CapturedNodeHistoryPolicyProvenance::test_policy(),
                    },
                }
            }),
            owner: state
                .engine
                .trust_store
                .owner_for(owner)
                .ok()
                .map(|owner| owner.principal),
        })
        .unwrap();
}

/// Placeholder parameters built from the item's own `schema`: every required
/// field gets a value of its declared type; optional fields are left out.
pub fn placeholder_params(schema: &Value) -> Value {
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

/// One call through the real route, as the cell text: `admit` for a 2xx
/// answer, `refuse:<code>` for a 401 or 403, `stopped:<code>` for any other
/// answer (past the request's authentication, refused later), and
/// `stopped:timeout` when no answer came within [`CALL_LIMIT`]. The second
/// value is the start of the answer's body, for reading a stopped call.
pub async fn call(
    api: &ApiState,
    signer: Option<&Ed25519SigningKey>,
    forwarder: Option<&Ed25519SigningKey>,
    body: &[u8],
) -> (String, String) {
    let Some((status, body)) = send(api, signer, forwarder, body).await else {
        return ("stopped:timeout".to_owned(), String::new());
    };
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

/// How much of a stopped answer's body the failure output shows.
pub const DETAIL_CHARS: usize = 400;

/// A refusal's words as a cell: lowercase letters and digits joined by `_`,
/// up to the first quote or 60 characters.
pub fn slug(reason: &str) -> String {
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
pub fn leading_code(text: &str) -> Option<String> {
    let (word, _) = text.split_once(':')?;
    (!word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
    .then(|| word.to_owned())
}

/// The shipped `/execute` route, compiled as the node compiles it.
pub fn execute_route(state: &AppState) -> ryeos_api::routes::RouteTable {
    let path = repo().join("bundles/core/.ryeos/node/routes/execute.yaml");
    let mut raw: RawRouteSpec = serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap())
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    raw.source_file = path;
    let modes = ResponseModeRegistry::with_builtins(Arc::new(state.engine.kinds.clone()));
    ryeos_api::routes::build_route_table(&[raw], &modes)
        .unwrap_or_else(|errors| panic!("compile the execute route: {errors:?}"))
}

pub fn api_state(state: AppState) -> ApiState {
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

/// One signed `/execute` request through the real route: the answer's
/// status and its body as JSON (`Null` when it is not JSON), or `None` when
/// no answer came within [`CALL_LIMIT`]. `forwarder` signs the source-node
/// proof of a forwarded request.
pub async fn send(
    api: &ApiState,
    signer: Option<&Ed25519SigningKey>,
    forwarder: Option<&Ed25519SigningKey>,
    body: &[u8],
) -> Option<(axum::http::StatusCode, Value)> {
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
    let response = tokio::time::timeout(CALL_LIMIT, route_dispatcher(State(api.clone()), request))
        .await
        .ok()?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 22)
        .await
        .unwrap_or_default();
    Some((
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    ))
}
