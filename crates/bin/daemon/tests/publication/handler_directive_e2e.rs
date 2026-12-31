//! HTTP end-to-end coverage for a handler route whose tool runs a directive.
//!
//! A signed handler route lists one exact directive under
//! `source_config.authority.dispatch`. Its fixed tool asks the daemon, through
//! the callback channel, to run that directive as a detached child. The child
//! is its own root, started as a key of the identity that installed the
//! route's bundle and owned by that identity, and it runs only while that
//! identity's live grant holds the directive:
//!
//!   * with the grant in place, the installer's own thread list shows the
//!     child, requested by the installer's key, its own chain root;
//!   * after the grant is narrowed to another directive, the same kind of
//!     request starts no child.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{FAST_FIXTURE_TIME, FastFixture};
use lillux::crypto::Ed25519SigningKey;
use ryeos_node_runtime::grant_body::{GrantCapability, GrantScope};
use serde_json::{Value, json};

const REFUSAL: &str = "handler_directive_owner_not_granted";
const BUNDLE: &str = "a27-fixture";
const DIRECTIVE: &str = "directive:a27-fixture/check";
const OTHER_DIRECTIVE: &str = "ryeos.execute.directive.a27-fixture/other";
const PROBE_BINARY: &str = env!("CARGO_BIN_EXE_ryeos-callback-probe");

fn installer_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x61_u8; 32])
}

fn sign(content: &str, fixture: &FastFixture) -> String {
    lillux::signature::sign_content_at(content, &fixture.publisher, "#", None, FAST_FIXTURE_TIME)
}

fn write_signed(path: &Path, content: &str, fixture: &FastFixture) -> anyhow::Result<()> {
    std::fs::create_dir_all(path.parent().expect("fixture file has a parent"))?;
    std::fs::write(path, sign(content, fixture))?;
    Ok(())
}

fn route(name: &str) -> String {
    format!(
        "id: {name}\npath: /{name}\nmethods:\n  - GET\nauth: ryeos_signed\nlimits:\n  \
         body_bytes_max: 0\n  timeout_ms: 30000\n  concurrent_max: 4\nresponse:\n  \
         mode: handler\n  source: tool:{BUNDLE}/{name}\n  source_config:\n    authority:\n      \
         dispatch:\n        - {DIRECTIVE}\n"
    )
}

/// The occurrence a route's tool asks for, as the daemon's lowercase digest
/// form.
fn operation_id(name: &str) -> String {
    let digit = if name == "first" { '1' } else { '2' };
    std::iter::repeat_n(digit, 64).collect()
}

/// The route's fixed tool: it asks for one detached run of the declared
/// directive and prints what the daemon answered.
fn tool(name: &str) -> String {
    let request = json!({
        "callback": "dispatch_action",
        "params": {
            "item_id": DIRECTIVE,
            "thread": "detached",
            "operation_id": operation_id(name),
            "params": {},
        },
    });
    format!(
        "category: \"{BUNDLE}\"\nversion: \"1.0.0\"\ntool_type: \"subprocess\"\n\
         executor_id: \"@subprocess\"\n\
         execution_protocol: \"protocol:ryeos/core/tool_callback\"\n\
         description: \"asks the daemon to run a directive\"\n\
         config:\n  command: /bin/sh\n  args: {}\n  input_data: {}\n  timeout_secs: 60\n\
         requires:\n  capabilities:\n    manifest:\n      runtime_authority: {{}}\n",
        // A node runs a command only from the live project or the system
        // runtime surface, so the shell starts the probe.
        // The report goes to the tool's stderr, which the daemon logs when
        // the tool fails, so a run that starts nothing says why.
        json!(["-c", "\"$1\" >&2; exit 3", "sh", PROBE_BINARY]),
        serde_json::to_string(&request.to_string()).unwrap(),
    )
}

/// The directive's model: a local mock provider that needs no secret, routed
/// from the bundle itself so the run has no project to name one.
fn plant_mock_model(
    bundle_root: &Path,
    base_url: &str,
    fixture: &FastFixture,
) -> anyhow::Result<()> {
    let config = bundle_root.join(".ryeos/config/ryeos-runtime");
    let provider = format!(
        "family: chat_completions\ncapabilities: {{seed: true, temperature: true}}\n\
         reviewed: unreviewed\ntransport:\n  kind: remote_http\n  base_url: \"{base_url}\"\n\
         body_template:\n  model: \"{{model}}\"\n  messages: \"{{messages}}\"\n  \
         tools: \"{{tools}}\"\n  stream: \"{{stream}}\"\nauth: {{}}\nheaders: {{}}\n\
         schemas:\n  accounting:\n    require_usage: true\n  streaming:\n    mode: delta_merge\n  \
         output_limit:\n    path: max_tokens\n    semantics: provider_native_output_tokens\n\
         pricing:\n  input_per_million: \"0.0\"\n  output_per_million: \"0.0\"\n"
    );
    write_signed(
        &config.join("model-providers/mock.yaml"),
        &provider,
        fixture,
    )?;
    write_signed(
        &config.join("model_routing.yaml"),
        "tiers:\n  cheap:\n    provider: mock\n    model: mock-model\n    context_window: 200000\n",
        fixture,
    )
}

fn plant(state: &Path, fixture: &FastFixture, base_url: &str) -> anyhow::Result<()> {
    let bundle_root = state.join(".ryeos/bundles").join(BUNDLE);
    plant_mock_model(&bundle_root, base_url, fixture)?;
    for name in ["first", "second"] {
        write_signed(
            &bundle_root.join(format!(".ryeos/node/routes/{name}.yaml")),
            &route(name),
            fixture,
        )?;
        write_signed(
            &bundle_root.join(format!(".ryeos/tools/{BUNDLE}/{name}.yaml")),
            &tool(name),
            fixture,
        )?;
    }
    for name in ["check", "other"] {
        let path = bundle_root.join(format!(".ryeos/directives/{BUNDLE}/{name}.md"));
        std::fs::create_dir_all(path.parent().expect("directive has a parent"))?;
        std::fs::write(
            path,
            lillux::signature::sign_content_at(
                "---\ndescription: \"Fixture directive a handler tool may run.\"\nversion: \"1.0.0\"\nmodel:\n  tier: cheap\neffects: recorded\nlimits:\n  turns: 1\n  tokens: 64\n  spend_usd: \"0.01\"\ncontinuation: false\n---\n\nReply OK.\n",
                &fixture.publisher,
                "<!--",
                Some("-->"),
                FAST_FIXTURE_TIME,
            ),
        )?;
    }
    common::fast_fixture::register_fixture_bundle(state, BUNDLE, &bundle_root, fixture)?;
    // The record names the installer: a key with its own grant.
    common::fast_fixture::admit_fixture_bundle_as_key(
        state,
        BUNDLE,
        &bundle_root.canonicalize()?,
        &fixture.node,
        &installer_key(),
    )?;
    grant_installer(state, fixture, "ryeos.execute.directive.a27-fixture/check")
}

fn read_own(service: &str) -> GrantCapability {
    let mut capability = GrantCapability::any(format!("ryeos.execute.service.{service}"));
    capability.scope = GrantScope::Own;
    capability
}

fn grant_installer(state: &Path, fixture: &FastFixture, directive_cap: &str) -> anyhow::Result<()> {
    common::fast_fixture::write_authorized_key_with_capabilities(
        state,
        &installer_key(),
        &fixture.node,
        &[
            GrantCapability::any(directive_cap),
            read_own("threads/list"),
            read_own("threads/get"),
        ],
    )
}

/// Remove the installer's grant file.
fn remove_installer(state: &Path) {
    let fingerprint = lillux::signature::compute_fingerprint(&installer_key().public_key());
    let dir = state.join(".ryeos/node/auth/authorized_keys");
    for entry in std::fs::read_dir(&dir).expect("authorized keys dir") {
        let path = entry.expect("entry").path();
        if std::fs::read_to_string(&path).is_ok_and(|text| text.contains(&fingerprint)) {
            std::fs::remove_file(path).expect("remove the old grant");
        }
    }
}

/// Replace the installer's grant with one holding only `directive_cap`.
fn narrow_installer(state: &Path, fixture: &FastFixture, directive_cap: &str) {
    remove_installer(state);
    grant_installer(state, fixture, directive_cap).expect("write the narrowed grant");
}

fn signed_get(h: &DaemonHarness, key: &Ed25519SigningKey, target: &str) -> reqwest::RequestBuilder {
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new().get(format!("http://{}{target}", h.bind));
    for (name, value) in common::build_signed_headers_for_bytes(key, node_key, "GET", target, b"") {
        request = request.header(name, value);
    }
    request
}

async fn installer_post(h: &DaemonHarness, service: &str, parameters: Value) -> Value {
    let body = json!({
        "item_ref": format!("service:{service}"),
        "ref_bindings": {},
        "parameters": parameters,
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait
        ),
    });
    let bytes = serde_json::to_vec(&body).expect("encode request");
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in common::build_signed_headers_for_bytes(
        &installer_key(),
        node_key,
        "POST",
        "/execute",
        &bytes,
    ) {
        request = request.header(name, value);
    }
    let response = request.send().await.expect("send the installer's request");
    let status = response.status();
    let value: Value = response.json().await.unwrap_or(Value::Null);
    assert!(status.is_success(), "{service}: {status} {value:#}");
    value
}

/// The directive's threads the installer can see, with a bounded wait.
async fn installer_threads(h: &DaemonHarness, wait: bool) -> Vec<Value> {
    for _ in 0..if wait { 100 } else { 1 } {
        let body = installer_post(h, "threads/list", json!({"limit": 50})).await;
        let rows: Vec<Value> = body
            .pointer("/result/rows")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|row| row["item_ref"].as_str() == Some(DIRECTIVE))
            .collect();
        if !rows.is_empty() {
            return rows;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Vec::new()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_handlers_directive_runs_as_the_installer_and_stops_when_the_grant_is_narrowed() {
    let mock = common::mock_provider::MockProvider::start(Vec::new()).await;
    let url = mock.base_url.clone();
    let (h, fixture) = DaemonHarness::start_fast_with(
        move |state, _user, fixture| plant(state, fixture, &url),
        |_cmd| {},
    )
    .await
    .expect("start daemon with the handler bundle");
    let fingerprint = lillux::signature::compute_fingerprint(&installer_key().public_key());

    // Any verified caller may hit the route; the run belongs to the installer.
    let user_key = h.user_key.as_ref().expect("fast fixture operator key");
    let response = signed_get(&h, user_key, "/first")
        .send()
        .await
        .expect("send");
    let (status, body) = (response.status(), response.text().await.unwrap_or_default());
    eprintln!("first request: {status} {body}\n{}", h.stderr_tail(40));

    let rows = installer_threads(&h, true).await;
    assert_eq!(
        rows.len(),
        1,
        "the installer sees one directive run: {rows:?}"
    );
    let row = &rows[0];
    assert!(
        row["requested_by"]
            .as_str()
            .is_some_and(|by| by.contains(&fingerprint)),
        "the run is requested by the installer's key: {row:#}"
    );
    assert_eq!(
        row["thread_id"], row["chain_root_id"],
        "the run is its own root: {row:#}"
    );

    // The grant is narrowed to another directive: the next request starts
    // nothing and the tool is told why.
    narrow_installer(&h.state_path, &fixture, OTHER_DIRECTIVE);
    let response = signed_get(&h, user_key, "/second")
        .send()
        .await
        .expect("send");
    assert_eq!(
        response.status(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(
        refused_with(&h, REFUSAL).await,
        "the tool is refused with {REFUSAL} after the grant was narrowed"
    );
    let after = installer_threads(&h, false).await;
    assert_eq!(after.len(), 1, "no second run started: {after:?}");

    // The grant is removed altogether: the same refusal.
    remove_installer(&h.state_path);
    let before = h.stderr_tail(4000).matches(REFUSAL).count();
    let response = signed_get(&h, user_key, "/second")
        .send()
        .await
        .expect("send");
    assert_eq!(
        response.status(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
    );
    let mut refused_again = false;
    for _ in 0..50 {
        if h.stderr_tail(4000).matches(REFUSAL).count() > before {
            refused_again = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        refused_again,
        "the tool is refused with {REFUSAL} after the grant was removed"
    );
}

/// Whether the daemon's log shows a tool told `code`, with a bounded wait.
async fn refused_with(h: &DaemonHarness, code: &str) -> bool {
    for _ in 0..50 {
        if h.stderr_tail(4000).contains(code) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    false
}
