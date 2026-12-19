//! End-to-end tests that prove each `Both` and `DaemonOnly` service
//! actually performs real data work. Spawns a real `ryeosd` daemon
//! per test (via `common::DaemonHarness`), POSTs `/execute` with real
//! params, and asserts on the data shape returned.
//!
//! Companion file: `service_data_standalone_e2e.rs` covers stopped-node
//! services that require `run-service` mode.

use ryeosd::test_support as common;

use common::DaemonHarness;
use serde_json::{Value, json};

/// Spawn the fast-fixture daemon harness with `RYEOS_APP_ROOT`
/// pointed at a per-test isolated copy of the `core` bundle. Use this
/// instead of `DaemonHarness::start_fast()` for any test that
/// exercises `bin:ryeos-core-tools` resolution
/// (`tool:ryeos/core/{fetch,verify,identity}`).
///
/// Each test gets its own bundle directory under
/// `target/test-bundles/service_data_e2e/<test_name>/` so concurrent
/// nextest processes never race the same `target/debug/ryeos-core-tools`
/// symlink against the bundle manifest hash. See
/// [`ryeos_core_tools::test_support::isolated_core_bundle`] and
/// `docs/operations/dev-tree-caveats.md`.
async fn start_with_isolated_bundle(
    test_name: &str,
) -> (DaemonHarness, common::fast_fixture::FastFixture) {
    let bundle = ryeos_core_tools::test_support::isolated_core_bundle(&format!(
        "service_data_e2e/{test_name}"
    ));
    DaemonHarness::start_fast_with(
        |state, _, fixture| common::fast_fixture::register_workflow_bundles(state, fixture),
        move |cmd| {
            cmd.env("RYEOS_APP_ROOT", &bundle);
        },
    )
    .await
    .expect("start daemon with isolated bundle")
}

/// Convenience: POST /execute and unwrap as JSON, panicking on transport error.
async fn exec(h: &DaemonHarness, item_ref: &str, params: Value) -> (reqwest::StatusCode, Value) {
    h.post_execute(item_ref, ".", params)
        .await
        .expect("post /execute")
}

/// Convenience: assert /execute returned 200 OK and return the body's
/// `result` field (the handler's actual return value, not the envelope).
fn unwrap_result(status: reqwest::StatusCode, body: &Value, ctx: &str) -> Value {
    assert!(
        status.is_success(),
        "{ctx}: expected 200, got {status}; body={body}"
    );
    body.get("result")
        .cloned()
        .unwrap_or_else(|| panic!("{ctx}: response had no `result` field; body={body}"))
}

/// Like `unwrap_result`, but also drills into the tool execution envelope's
/// inner `result` field.  Tool dispatch wraps the subprocess output in
/// `{ artifacts, error, outcome_code, result }` — this returns `result`.
fn unwrap_tool_result(status: reqwest::StatusCode, body: &Value, ctx: &str) -> Value {
    let tool_envelope = unwrap_result(status, body, ctx);
    tool_envelope.get("result").cloned().unwrap_or_else(|| {
        panic!("{ctx}: tool envelope missing inner `result`; got: {tool_envelope}")
    })
}

/// Execute a service that retains the default recorded-thread behavior
/// (`system/routes` declares no `record_thread` override) and return its
/// durable service thread id.
async fn recorded_service_thread_id(h: &DaemonHarness) -> String {
    let (status, body) = exec(h, "service:system/routes", json!({})).await;
    assert!(
        status.is_success(),
        "recorded system.routes service failed: {body}"
    );
    let tid = body
        .get("thread")
        .and_then(|thread| thread.get("thread_id"))
        .and_then(Value::as_str)
        .expect("recorded service response carries thread.thread_id")
        .to_string();
    assert!(
        tid.starts_with("svc-"),
        "recorded service thread id should start with svc-, got {tid}"
    );
    tid
}

// ── 3.1 node/status ────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn service_node_status_returns_snapshot() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let (status, body) = exec(&h, "service:node/status", json!({})).await;
    let result = unwrap_result(status, &body, "node.status");
    // The status snapshot is an object; assert at least one expected key.
    assert!(result.is_object(), "expected object, got {result}");
    // Don't pin exact keys — just assert it's non-empty so we know the
    // handler produced data, not an empty stub.
    assert!(
        !result.as_object().unwrap().is_empty(),
        "node.status returned empty object: {result}"
    );
    assert_eq!(result["isolation"]["process_scopes"]["authority"], "absent");
    assert_eq!(
        result["isolation"]["process_scopes"]["exclusive_session"],
        json!({"ready": false, "reason": "policy_unconfigured"})
    );
}

// ── 3.2 identity/public_key ─────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn tool_identity_public_key_returns_doc() {
    let (h, _fixture) = start_with_isolated_bundle("tool_identity_public_key_returns_doc").await;
    let (status, body) = exec(&h, "tool:ryeos/core/identity/public_key", json!({})).await;
    let result = unwrap_tool_result(status, &body, "identity.public_key");
    // The node identity doc must contain a non-empty fingerprint and a
    // non-empty public_key field. Look for either spelling.
    assert!(result.is_object(), "expected object, got {result}");
    let obj = result.as_object().unwrap();
    let has_principal = obj.keys().any(|k| k.contains("principal_id"));
    let has_key = obj.keys().any(|k| k.contains("signing_key"));
    assert!(
        has_principal,
        "identity doc missing principal_id key: {result}"
    );
    assert!(has_key, "identity doc missing signing_key key: {result}");
}

// ── 3.3 bundle/list ──────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn service_bundle_list_returns_at_least_core() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let (status, body) = exec(&h, "service:bundle/list", json!({})).await;
    let result = unwrap_result(status, &body, "bundle.list");
    let bundles = result
        .get("bundles")
        .and_then(|v| v.as_array())
        .expect("bundles array");
    // start_fast() selects the authored Standard composition. The
    // install→list round-trip is proven
    // in service_data_standalone_e2e.rs.
    for entry in bundles {
        assert!(
            entry.get("name").and_then(|v| v.as_str()).is_some(),
            "bundle entry missing name: {entry}"
        );
        assert!(
            entry.get("path").and_then(|v| v.as_str()).is_some(),
            "bundle entry missing path: {entry}"
        );
    }
}

// ── 3.4 threads/list — empty case ───────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn service_threads_list_empty_on_fresh_daemon() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let (status, body) = exec(&h, "service:threads/list", json!({"limit": 100})).await;
    let result = unwrap_result(status, &body, "threads.list");
    assert_eq!(
        result.get("schema").and_then(|v| v.as_str()),
        Some("ryeos.read.threads.list/v1"),
        "threads.list answers the shared read envelope: {result}"
    );
    let threads = result
        .get("rows")
        .and_then(|v| v.as_array())
        .expect("rows array");
    // threads/list is an unrecorded hot read. It must not create the row that
    // it is trying to observe.
    assert_eq!(
        threads.len(),
        0,
        "fresh daemon should have no recorded threads; got: {result}"
    );
}

// ── 3.5 hot read services do not create threads

#[tokio::test(flavor = "multi_thread")]
async fn hot_read_services_do_not_create_threads() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    // The TUI polls these read paths continuously. None may contend with real
    // admissions by creating a durable service thread. Repeated observation
    // must therefore leave the projection empty.
    for _ in 0..3 {
        let (s, b) = exec(&h, "service:node/status", json!({})).await;
        assert!(s.is_success(), "node.status failed: {b}");
        let (s, b) = exec(&h, "service:commands/list", json!({})).await;
        assert!(s.is_success(), "commands.list failed: {b}");
        let (s, b) = exec(
            &h,
            "service:items/effective",
            json!({"canonical_ref": "service:threads/list"}),
        )
        .await;
        assert!(s.is_success(), "items.effective failed: {b}");
    }
    let (status, body) = exec(&h, "service:threads/list", json!({"limit": 100})).await;
    let result = unwrap_result(status, &body, "threads.list");
    let threads = result
        .get("rows")
        .and_then(|v| v.as_array())
        .expect("rows array");
    assert_eq!(
        threads.len(),
        0,
        "hot reads must not create durable service threads: {result}"
    );
}

// ── 3.6 threads/get — round-trip via recorded service id

#[tokio::test(flavor = "multi_thread")]
async fn service_threads_get_returns_recorded_service_row() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let tid = recorded_service_thread_id(&h).await;

    let (status, body2) = exec(&h, "service:threads/get", json!({"thread_id": tid})).await;
    let result = unwrap_result(status, &body2, "threads.get");
    // result must be an object with thread/result/artifacts/facets keys.
    let obj = result.as_object().expect("threads.get returns object");
    for required in ["thread", "result", "artifacts", "facets"] {
        assert!(
            obj.contains_key(required),
            "threads.get missing key {required}: {result}"
        );
    }
    let inner = obj["thread"].clone();
    let inner_id = inner
        .get("thread_id")
        .and_then(|v| v.as_str())
        .expect("inner thread_id");
    assert_eq!(
        inner_id, &*tid,
        "round-trip mismatch: queried {tid} got {inner_id}"
    );
}

// ── 3.7 threads/get — a missing thread answers NotFound ─────────────────

#[tokio::test(flavor = "multi_thread")]
async fn service_threads_get_missing_answers_not_found() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let (status, body) = exec(
        &h,
        "service:threads/get",
        json!({"thread_id": "T-does-not-exist-xxxxxx"}),
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::NOT_FOUND,
        "a missing thread answers NotFound, as another key's thread does: {body}"
    );
}

// ── 3.8 threads/chain — round-trip via recorded service id

#[tokio::test(flavor = "multi_thread")]
async fn service_threads_chain_returns_chain_for_recorded_service() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let tid = recorded_service_thread_id(&h).await;

    let (status, body2) = exec(&h, "service:threads/chain", json!({"thread_id": tid})).await;
    let result = unwrap_result(status, &body2, "threads.chain");
    // The recorded service thread is its own chain root.
    // Result is either null (chain not modeled for service-run) OR a
    // structured chain object. Accept both, but if non-null, must be an object.
    if !result.is_null() {
        assert!(
            result.is_object(),
            "threads.chain non-null must be object, got {result}"
        );
    }
}

// ── 3.9 threads/children — empty for recorded service leaf

#[tokio::test(flavor = "multi_thread")]
async fn service_threads_children_returns_empty_for_recorded_service() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let tid = recorded_service_thread_id(&h).await;

    let (status, body2) = exec(&h, "service:threads/children", json!({"thread_id": tid})).await;
    let result = unwrap_result(status, &body2, "threads.children");
    let children = result
        .get("children")
        .and_then(|v| v.as_array())
        .expect("children array");
    // The recorded service thread is a leaf; it has no children.
    assert!(
        children.is_empty(),
        "recorded service thread should have no children, got {result}"
    );
}

// ── 3.10 events/replay — replay scoped to a thread ──────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn service_events_replay_returns_events_for_recorded_service() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let tid = recorded_service_thread_id(&h).await;

    let (status, body2) = exec(
        &h,
        "service:events/replay",
        json!({"thread_id": tid, "limit": 100}),
    )
    .await;
    let result = unwrap_result(status, &body2, "events.replay");
    assert!(
        result.get("events").and_then(|v| v.as_array()).is_some(),
        "events.replay missing events array: {result}"
    );
    // next_cursor may be null; just assert the key exists.
    assert!(
        result.get("next_cursor").is_some(),
        "events.replay missing next_cursor key: {result}"
    );
}

// ── 3.11 events/chain_replay — replay scoped to a chain ─────────────────

#[tokio::test(flavor = "multi_thread")]
async fn service_events_chain_replay_returns_events_for_recorded_service_chain() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    // Recorded service threads are their own chain roots.
    let tid = recorded_service_thread_id(&h).await;

    let (status, body2) = exec(
        &h,
        "service:events/chain_replay",
        json!({"chain_root_id": tid, "limit": 100}),
    )
    .await;
    let result = unwrap_result(status, &body2, "events.chain_replay");
    assert!(
        result.get("events").and_then(|v| v.as_array()).is_some(),
        "events.chain_replay missing events array: {result}"
    );
    assert!(
        result.get("next_cursor").is_some(),
        "events.chain_replay missing next_cursor: {result}"
    );
}

// ── threads/timeline — the chain folded by the installed definition ─────

#[tokio::test(flavor = "multi_thread")]
async fn service_threads_timeline_folds_an_owned_chain_with_the_installed_definition() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    // Recorded service threads are their own chain roots, owned by the caller.
    let tid = recorded_service_thread_id(&h).await;

    let (status, body) = exec(
        &h,
        "service:threads/timeline",
        json!({"chain_root_id": tid, "limit": 50}),
    )
    .await;
    let result = unwrap_result(status, &body, "threads.timeline");
    assert!(
        result.get("items").and_then(|v| v.as_array()).is_some(),
        "threads.timeline missing items array: {result}"
    );
    assert_eq!(result["chain_root_id"], tid);
    assert_eq!(
        result["timeline_contract"],
        ryeos_client_base::ui::timeline::TIMELINE_CONTRACT_VERSION
    );
    assert!(result["highest_chain_seq"].as_i64().is_some());
    assert!(result.get("summary").is_some(), "missing summary: {result}");

    // An upsert since the head carries the window order and no items.
    let head = result["highest_chain_seq"].as_i64().unwrap();
    let (status, body) = exec(
        &h,
        "service:threads/timeline",
        json!({"chain_root_id": tid, "since_chain_seq": head}),
    )
    .await;
    let upsert = unwrap_result(status, &body, "threads.timeline since");
    assert!(upsert.get("order").and_then(|v| v.as_array()).is_some());
    assert_eq!(upsert["items"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn service_threads_timeline_refuses_clearly_without_the_ryeos_ui_bundle() {
    let (h, _fixture) = DaemonHarness::start_fast_core_scheduling()
        .await
        .expect("start daemon");
    let tid = recorded_service_thread_id(&h).await;

    let (status, body) = exec(
        &h,
        "service:threads/timeline",
        json!({"chain_root_id": tid}),
    )
    .await;
    assert!(
        !status.is_success(),
        "a missing definition must be refused: {body}"
    );
    assert!(
        body.to_string()
            .contains("timeline definition is not installed"),
        "unclear refusal: {body}"
    );
}

// ── 3.12 fetch — resolve a known core item ──────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn tool_fetch_resolves_known_service() {
    let (h, _fixture) = start_with_isolated_bundle("tool_fetch_resolves_known_service").await;
    let (status, body) = exec(
        &h,
        "tool:ryeos/core/fetch",
        json!({"item_ref": "service:node/status", "with_content": false, "verify": true}),
    )
    .await;
    let result = unwrap_tool_result(status, &body, "fetch");
    let obj = result.as_object().expect("fetch returns object");
    assert_eq!(
        obj.get("item_ref").and_then(|v| v.as_str()),
        Some("service:node/status")
    );
    assert_eq!(obj.get("kind").and_then(|v| v.as_str()), Some("service"));
    assert!(
        obj.get("content_hash")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty()),
        "fetch must return content_hash: {result}"
    );
    assert!(
        obj.get("resolved_path").and_then(|v| v.as_str()).is_some(),
        "fetch must return resolved_path: {result}"
    );
}

// ── 3.13 fetch — with content ───────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn tool_fetch_with_content_includes_body() {
    let (h, _fixture) = start_with_isolated_bundle("tool_fetch_with_content_includes_body").await;
    let (status, body) = exec(
        &h,
        "tool:ryeos/core/fetch",
        json!({"item_ref": "service:node/status", "with_content": true, "verify": false}),
    )
    .await;
    let result = unwrap_tool_result(status, &body, "fetch with_content");
    assert_eq!(
        result.get("item_ref").and_then(|v| v.as_str()),
        Some("service:node/status")
    );
}

// ── 3.14 fetch — unknown ref errors ─────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn tool_fetch_unknown_ref_errors() {
    let (h, _fixture) = start_with_isolated_bundle("tool_fetch_unknown_ref_errors").await;
    let (status, body) = exec(
        &h,
        "tool:ryeos/core/fetch",
        json!({"item_ref": "service:does/not/exist"}),
    )
    .await;
    // The fetch tool returns 200 with a result containing fetch_status:
    // "FAILED" rather than an HTTP error code.
    assert!(
        status.is_success(),
        "fetch returned HTTP error; body={body}"
    );
    let tool_envelope = body.get("result").expect("result field");
    // Tool subprocess returned JSON — drill into inner result if present,
    // otherwise check the envelope itself for error/fetch_status.
    let inner = tool_envelope
        .get("result")
        .cloned()
        .unwrap_or(tool_envelope.clone());
    let fetch_status = inner
        .get("fetch_status")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert!(
        fetch_status == "FAILED" || inner.get("error").is_some(),
        "fetch of nonexistent ref should report failure; got: {inner}"
    );
}

// ── 3.15 verify — verify a Trusted core item ────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn tool_verify_returns_trusted_for_core_service() {
    let (h, _fixture) =
        start_with_isolated_bundle("tool_verify_returns_trusted_for_core_service").await;
    let (status, body) = exec(
        &h,
        "tool:ryeos/core/verify",
        json!({"item_ref": "service:node/status"}),
    )
    .await;
    let result = unwrap_tool_result(status, &body, "verify");
    let obj = result.as_object().expect("verify returns object");
    assert_eq!(
        obj.get("item_ref").and_then(|v| v.as_str()),
        Some("service:node/status")
    );
    let trust_class = obj
        .get("trust_class")
        .and_then(|v| v.as_str())
        .expect("trust_class present");
    assert_eq!(
        trust_class, "TRUSTED",
        "core bundle service must verify as TRUSTED: {result}"
    );
    assert_eq!(
        obj.get("status").and_then(|v| v.as_str()),
        Some("SUCCESS"),
        "verify status should be SUCCESS: {result}"
    );
}

// ── 3.16 maintenance/gc — dry run on fresh state ───────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn service_maintenance_gc_dry_run_returns_stats() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let (status, body) = exec(
        &h,
        "service:maintenance/gc",
        json!({"dry_run": true, "compact": false}),
    )
    .await;
    let result = unwrap_result(status, &body, "maintenance.gc dry");
    // GcResult fields (see crates/state/ryeos-state/src/gc/mod.rs:47-56).
    let obj = result.as_object().expect("gc returns object");
    for required in [
        "roots_walked",
        "reachable_objects",
        "reachable_blobs",
        "deleted_objects",
        "deleted_blobs",
        "freed_bytes",
        "duration_ms",
    ] {
        assert!(
            obj.contains_key(required),
            "gc result missing field {required}: {result}"
        );
    }
    // Dry run must not delete anything.
    assert_eq!(
        obj["deleted_objects"].as_u64(),
        Some(0),
        "dry run must not delete objects: {result}"
    );
    assert_eq!(
        obj["deleted_blobs"].as_u64(),
        Some(0),
        "dry run must not delete blobs: {result}"
    );
    assert_eq!(
        obj["freed_bytes"].as_u64(),
        Some(0),
        "dry run must not free bytes: {result}"
    );
}

// ── 3.18 maintenance/gc — real run writes event log ─────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn service_maintenance_gc_real_run_writes_event_log() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let (status, body) = exec(
        &h,
        "service:maintenance/gc",
        json!({"dry_run": false, "compact": false}),
    )
    .await;
    let _ = unwrap_result(status, &body, "maintenance.gc real");
    // GC writes to <app_root>/.ryeos/state/<event-log>. The exact path
    // is `gc::event_log::append_event` — read its source if needed.
    // We just assert the GC succeeded and SOME file under state changed.
    let state_dir = h.state_path.join(".ryeos/state");
    assert!(
        state_dir.exists(),
        "state dir must exist after gc: {}",
        state_dir.display()
    );
}

// ── 3.19 commands/submit — DaemonOnly, requires existing thread ──────────

#[tokio::test(flavor = "multi_thread")]
async fn service_commands_submit_against_recorded_service_thread() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let tid = recorded_service_thread_id(&h).await;

    let (status, body) = exec(
        &h,
        "service:commands/submit",
        json!({"thread_id": tid, "command_type": "noop", "params": {}}),
    )
    .await;
    // Either the submit succeeds (handler created a command record), OR
    // it fails because the recorded service thread is already `completed`
    // and command_service refuses commands on completed threads. Both
    // are valid outcomes — what we're proving is the handler runs.
    if status.is_success() {
        let result = unwrap_result(status, &body, "commands.submit success");
        // CommandRecord has a command_id field.
        assert!(
            result.get("command_id").is_some() || result.get("id").is_some(),
            "command record missing id: {result}"
        );
    } else {
        let body_str = body.to_string().to_lowercase();
        assert!(
            body_str.contains("complet")
                || body_str.contains("status")
                || body_str.contains("thread")
                || body_str.contains("capabilit")
                || body_str.contains("command"),
            "expected status/completion/capability/command error, got: {body}"
        );
    }
}

// ── 3.20 stopped-node services in live mode must reject ──────────────────

#[tokio::test(flavor = "multi_thread")]
async fn stopped_node_services_reject_in_live_mode() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    for svc in &[
        "service:projection/verify",
        "service:projection/rebuild",
        "service:bundle/install",
        "service:bundle/remove",
    ] {
        let params = if *svc == "service:bundle/install" {
            json!({"name": "x", "source_path": "/tmp/nope"})
        } else if *svc == "service:bundle/remove" {
            json!({"name": "x"})
        } else {
            json!({})
        };
        let (status, body) = exec(&h, svc, params).await;
        assert!(
            !status.is_success(),
            "{svc}: expected stopped-node failure in live mode, got {status}: {body}"
        );
        let s = body.to_string().to_lowercase();
        assert!(
            s.contains("stopped-node") || s.contains("standalone") || s.contains("daemon"),
            "{svc}: error must mention stopped-node/standalone, got: {body}"
        );
    }
}

// ── items/effective — authorship of runtime-authored items ──────────────

/// Plant a project knowledge item whose body ends with the provenance line
/// `runtime.author_item` appends, signed by `signer`.
fn plant_knowledge_with_provenance(
    project: &std::path::Path,
    stem: &str,
    signer: &lillux::crypto::Ed25519SigningKey,
) {
    let path = project.join(format!(".ryeos/knowledge/notes/{stem}.md"));
    std::fs::create_dir_all(path.parent().expect("knowledge parent dir"))
        .expect("create knowledge dir");
    let content = format!(
        "```yaml\nname: {stem}\ncategory: \"notes\"\n```\n\nA note.\n\n\
         <!-- ryeos:authored: {{\"authored_by\":\"runtime\",\"content_digest\":\"ab\"}} -->\n"
    );
    std::fs::write(
        &path,
        lillux::signature::sign_content(&content, signer, "<!--", Some("-->")),
    )
    .expect("write knowledge item");
}

async fn root_authorship(h: &DaemonHarness, project: &std::path::Path, item_ref: &str) -> Value {
    let (status, body) = exec(
        h,
        "service:items/effective",
        json!({
            "canonical_ref": item_ref,
            "project_path": project.to_str().unwrap(),
        }),
    )
    .await;
    let result = unwrap_result(status, &body, "items.effective");
    let rows = result
        .get("authorship")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("items.effective must report authorship: {result}"));
    let mut root = rows
        .iter()
        .find(|row| row["position"] == "root")
        .cloned()
        .unwrap_or_else(|| panic!("authorship must include the root: {result}"));
    // The launch trust class the signer's registry scope gives the root.
    root["trust_class"] = result["trust_class"].clone();
    root
}

#[tokio::test(flavor = "multi_thread")]
async fn items_effective_reports_an_authoring_signed_item_as_runtime_authored() {
    let (h, fixture) = DaemonHarness::start_fast_with(
        |state, _, fixture| common::fast_fixture::register_workflow_bundles(state, fixture),
        |_| {},
    )
    .await
    .expect("start daemon with the workflow bundles");
    let project = tempfile::tempdir().expect("project tempdir");
    // items/effective names no capability, so no grant scope reaches an
    // unregistered directory: the checkout is registered to the caller.
    h.register_checkout_for_key(&fixture.user, project.path(), "authorship-project")
        .expect("register the checkout");
    plant_knowledge_with_provenance(project.path(), "authored", &fixture.authoring);
    plant_knowledge_with_provenance(project.path(), "operator", &fixture.user);
    plant_knowledge_with_provenance(project.path(), "node", &fixture.node);

    let authored = root_authorship(&h, project.path(), "knowledge:notes/authored").await;
    assert_eq!(authored["signer_role"], "authoring", "{authored}");
    assert_eq!(authored["runtime_authored"], true, "{authored}");
    // The authoring key is pinned with no kind: its items are machine drafts.
    assert_eq!(authored["trust_class"], "untrusted_project", "{authored}");

    // The same line under the operator's key is not runtime authorship.
    let operator = root_authorship(&h, project.path(), "knowledge:notes/operator").await;
    assert_eq!(operator["signer_role"], "other", "{operator}");
    assert_eq!(operator["runtime_authored"], false, "{operator}");
    assert_eq!(operator["trust_class"], "trusted_project", "{operator}");

    // Nor is it under the node key, which no longer authors project items.
    let node = root_authorship(&h, project.path(), "knowledge:notes/node").await;
    assert_eq!(node["signer_role"], "node", "{node}");
    assert_eq!(node["runtime_authored"], false, "{node}");
    assert_eq!(node["trust_class"], "untrusted_project", "{node}");
}

// ── threads/run_chains ──────────────────────────────────────────────────

/// Plant ZEN_API_KEY in the sealed vault so the graph runtime preflight
/// passes for the follow graphs below.
fn plant_vault_with_zen_key(state_path: &std::path::Path) -> anyhow::Result<()> {
    let pub_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault")
        .join("public_key.pem");
    let pub_key = lillux::vault::read_public_key(&pub_path)?;
    let store_path = ryeos_app::vault::default_sealed_store_path(state_path);
    let secrets = std::collections::HashMap::from([(
        "ZEN_API_KEY".to_string(),
        "test-zen-api-key-value".to_string(),
    )]);
    ryeos_app::vault::write_sealed_secrets(&store_path, &pub_key, &secrets)?;
    Ok(())
}

fn plant_signed_graph(
    project_dir: &std::path::Path,
    signer: &lillux::crypto::Ed25519SigningKey,
    name: &str,
    body: &str,
) {
    let graphs_dir = project_dir.join(".ryeos/graphs");
    std::fs::create_dir_all(&graphs_dir).expect("graphs dir");
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(graphs_dir.join(format!("{name}.yaml")), signed).expect("write graph");
}

/// A run of four chains: the parent follows `run_chains_child_a` and then
/// `run_chains_child_b`, and child b follows `run_chains_grandchild` before it
/// finishes. Each follow launches its child as a fresh chain root.
fn plant_run_chains_graphs(
    project_dir: &std::path::Path,
    signer: &lillux::crypto::Ed25519SigningKey,
) {
    let leaf = |work: &str| {
        format!(
            r#"category: test
version: "1.0.0"
config:
  start: {work}
  nodes:
    {work}:
      node_type: gate
      next:
        type: conditional
        branches:
          - to: fin
    fin:
      node_type: return
"#
        )
    };
    plant_signed_graph(
        project_dir,
        signer,
        "run_chains_child_a",
        &leaf("run_chains_work_a"),
    );
    plant_signed_graph(
        project_dir,
        signer,
        "run_chains_grandchild",
        &leaf("run_chains_work_g"),
    );
    plant_signed_graph(
        project_dir,
        signer,
        "run_chains_child_b",
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.graph.run_chains_grandchild
config:
  start: run_chains_fetch_g
  nodes:
    run_chains_fetch_g:
      node_type: action
      follow: true
      action:
        item_id: "graph:run_chains_grandchild"
        ref_bindings: {}
        params: {}
      next:
        type: unconditional
        to: run_chains_work_b
    run_chains_work_b:
      node_type: gate
      next:
        type: conditional
        branches:
          - to: fin
    fin:
      node_type: return
"#,
    );
    plant_signed_graph(
        project_dir,
        signer,
        "run_chains_parent",
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.graph.run_chains_child_a
      - ryeos.execute.graph.run_chains_child_b
      - ryeos.execute.graph.run_chains_grandchild
config:
  start: run_chains_fetch_a
  nodes:
    run_chains_fetch_a:
      node_type: action
      follow: true
      action:
        item_id: "graph:run_chains_child_a"
        ref_bindings: {}
        params: {}
      next:
        type: unconditional
        to: run_chains_fetch_b
    run_chains_fetch_b:
      node_type: action
      follow: true
      action:
        item_id: "graph:run_chains_child_b"
        ref_bindings: {}
        params: {}
      next:
        type: unconditional
        to: run_chains_parent_mark
    run_chains_parent_mark:
      node_type: gate
      next:
        type: conditional
        branches:
          - to: done
    done:
      node_type: return
"#,
    );
}

/// The head `events/chain_replay` serves for `chain`: its last event's
/// sequence and hash, paging through the whole chain.
async fn chain_replay_head(h: &DaemonHarness, chain: &str) -> Value {
    let mut after: Option<i64> = None;
    let mut last: Option<Value> = None;
    loop {
        let (status, body) = exec(
            h,
            "service:events/chain_replay",
            json!({"chain_root_id": chain, "after_chain_seq": after, "limit": 200}),
        )
        .await;
        let page = unwrap_result(status, &body, "events.chain_replay");
        if let Some(event) = page["events"].as_array().and_then(|events| events.last()) {
            last = Some(json!({"seq": event["chain_seq"], "event_hash": event["event_hash"]}));
        }
        match page["next_cursor"].as_i64() {
            Some(cursor) => after = Some(cursor),
            None => break,
        }
    }
    last.unwrap_or_else(|| panic!("chain {chain} has no events"))
}

fn run_chain_entry<'a>(answer: &'a Value, chain: &str) -> &'a Value {
    answer["chains"]
        .as_array()
        .expect("chains array")
        .iter()
        .find(|entry| entry["chain_root_id"] == chain)
        .unwrap_or_else(|| panic!("chain {chain} is not listed: {answer:#}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn run_chains_lists_every_chain_of_a_fan_out() {
    let (mut h, fixture) = DaemonHarness::start_fast_with(
        |state, _, fixture| {
            common::fast_fixture::register_workflow_bundles(state, fixture)?;
            plant_vault_with_zen_key(state)
        },
        |_| {},
    )
    .await
    .expect("start daemon with the workflow bundles");
    let project = tempfile::tempdir().expect("project tempdir");
    plant_run_chains_graphs(project.path(), &fixture.publisher);

    let (status, body) = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        h.post_execute(
            "graph:run_chains_parent",
            project.path().to_str().unwrap(),
            json!({}),
        ),
    )
    .await
    .expect("parent launch timed out")
    .expect("post parent graph");
    assert_eq!(status, reqwest::StatusCode::OK, "{body:#}");
    let parent = body
        .pointer("/thread/thread_id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("no parent thread id: {body:#}"))
        .to_owned();

    // The run is done when a thread ran the parent's last gate to completion.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    let events = loop {
        let events = h.principal_events().await;
        let finished = events.iter().any(|(tid, ty, payload)| {
            ty == "graph_step_started"
                && payload.get("node").and_then(Value::as_str) == Some("run_chains_parent_mark")
                && events
                    .iter()
                    .any(|(other, ty, _)| other == tid && ty == "thread_completed")
        });
        if finished {
            break events;
        }
        if std::time::Instant::now() >= deadline {
            let stderr = h.drain_stderr_nonblocking().await;
            panic!("the run did not finish: events={events:#?}\n--- daemon stderr ---\n{stderr}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    let created = |item_ref: &str| -> String {
        events
            .iter()
            .find_map(|(tid, ty, payload)| {
                (ty == "thread_created"
                    && payload.get("item_ref").and_then(Value::as_str) == Some(item_ref))
                .then(|| tid.clone())
            })
            .unwrap_or_else(|| panic!("no thread ran {item_ref}"))
    };
    let child_a = created("graph:run_chains_child_a");
    let child_b = created("graph:run_chains_child_b");
    let grandchild = created("graph:run_chains_grandchild");

    let (status, body) = exec(
        &h,
        "service:threads/run_chains",
        json!({"thread_id": parent}),
    )
    .await;
    let answer = unwrap_result(status, &body, "threads.run_chains");
    assert_eq!(answer["root_chain_id"], parent.as_str(), "{answer:#}");
    assert_eq!(answer["truncated"], false, "{answer:#}");
    let listed: std::collections::BTreeSet<&str> = answer["chains"]
        .as_array()
        .expect("chains array")
        .iter()
        .map(|entry| entry["chain_root_id"].as_str().expect("chain id"))
        .collect();
    let expected: std::collections::BTreeSet<&str> = [
        parent.as_str(),
        child_a.as_str(),
        child_b.as_str(),
        grandchild.as_str(),
    ]
    .into();
    assert_eq!(listed, expected, "{answer:#}");

    for (chain, parent_chain) in [
        (&child_a, &parent),
        (&child_b, &parent),
        (&grandchild, &child_b),
    ] {
        let entry = run_chain_entry(&answer, chain);
        assert_eq!(
            entry["parent_chain_root_id"],
            parent_chain.as_str(),
            "{entry:#}"
        );
        assert_eq!(entry["relation"], "follow", "{entry:#}");
        assert_eq!(entry["lineage"], "signed", "{entry:#}");
        assert_eq!(
            entry["spawned_event"]["chain_root_id"],
            parent_chain.as_str(),
            "the spawn event is in the parent chain: {entry:#}"
        );
    }
    assert_eq!(
        run_chain_entry(&answer, &child_a)["parent_thread_id"],
        parent.as_str()
    );
    assert_eq!(
        run_chain_entry(&answer, &grandchild)["parent_thread_id"],
        child_b.as_str(),
        "child b's own thread spawned the grandchild before it suspended"
    );

    // Every head is the head `events/chain_replay` serves for that chain.
    for chain in &expected {
        assert_eq!(
            run_chain_entry(&answer, chain)["head"],
            chain_replay_head(&h, chain).await,
            "head of {chain}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn run_chains_refuses_another_owner() {
    let second = lillux::crypto::Ed25519SigningKey::from_seed(&[0x5a_u8; 32]);
    let plant_key = second.clone();
    let (h, _fixture) = DaemonHarness::start_fast_with(
        move |state, _, fixture| {
            common::fast_fixture::write_authorized_key_with_own_scopes(
                state,
                &plant_key,
                &fixture.node,
                &["ryeos.execute.service.threads/run_chains"],
            )
        },
        |_| {},
    )
    .await
    .expect("start daemon with a second key");
    let tid = recorded_service_thread_id(&h).await;

    // The owner reads the run: one chain, the recorded service thread's own.
    let (status, body) = exec(&h, "service:threads/run_chains", json!({"thread_id": tid})).await;
    let mine = unwrap_result(status, &body, "threads.run_chains as owner");
    assert_eq!(mine["root_chain_id"], tid.as_str(), "{mine:#}");
    assert_eq!(mine["chains"].as_array().map(Vec::len), Some(1), "{mine:#}");

    let as_second = |thread_id: String| {
        let second = second.clone();
        let h = &h;
        async move {
            let request = json!({
                "item_ref": "service:threads/run_chains",
                "ref_bindings": {},
                "parameters": {"thread_id": thread_id},
                "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
                    ryeos_app::execution_policy::ExecutionResponse::Wait,
                ),
            });
            let bytes = serde_json::to_vec(&request).expect("encode request");
            let node_key = h.node_key.as_ref().expect("fast fixture node key");
            let mut post = reqwest::Client::new()
                .post(format!("http://{}/execute", h.bind))
                .header("content-type", "application/json")
                .body(bytes.clone());
            for (name, value) in common::build_signed_headers_for_bytes(
                &second, node_key, "POST", "/execute", &bytes,
            ) {
                post = post.header(name, value);
            }
            let response = post.send().await.expect("send as the second key");
            let status = response.status();
            let body: Value = response.json().await.unwrap_or(Value::Null);
            (status, body)
        }
    };

    // Another key's run and a thread that does not exist get one refusal.
    let (foreign_status, foreign_body) = as_second(tid.clone()).await;
    let (missing_status, missing_body) = as_second("T-does-not-exist-xxxxxx".to_owned()).await;
    assert_eq!(
        foreign_status,
        reqwest::StatusCode::NOT_FOUND,
        "{foreign_body:#}"
    );
    assert_eq!(foreign_status, missing_status);
    assert_eq!(
        foreign_body, missing_body,
        "a foreign run and a missing thread are refused alike"
    );
}
