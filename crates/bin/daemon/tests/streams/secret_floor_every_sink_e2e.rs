//! End-to-end: the secret floor holds at every sink a non-operator key can
//! read a run's output through.
//!
//! A node vault value is planted, and a run launched by a registry
//! Operator-role signer that is not the node's configured operator is
//! delivered it. The mock provider answers with the value itself, so the
//! run's output, events and result all carry it. Each sink in [`SINKS`] is
//! then read as that same signer. The floor applies to everything that signer
//! reads, because only the configured operator is the operator for
//! disclosure, even though the signer may receive the node's secrets into its
//! own launches. A sink must do one of four things, and none may ever show the
//! raw value:
//!
//! - `Masked`: answer, with the value replaced in place by the fixed marker;
//! - `Withheld`: refuse the whole answer with 403 and `secret_floor_withheld`;
//! - `Refused`: refuse the read for any other reason (scope or floor);
//! - `Clean`: answer without the value, because the sink's disclosure tier
//!   never names the field that carries run output.
//!
//! The configured operator reading its own run's result through
//! `threads/result` sees the value unmasked, which shows the planted value
//! really is in the output the other rows are masking.
//!
//! Sinks not exercised over HTTP here:
//! - `commands/get`: a directive run submits no command, so there is no
//!   command record to read.
//! - the browser-session sinks (`ui/timeline/raw`, `ui/thread/inspect`,
//!   `ui/events/chain`, the seat history stream): reaching them needs a
//!   claimed browser session and seat. Their masking is covered by the unit
//!   tests in `crates/daemon/ryeos-ui/src/seat_stream_policy.rs` and
//!   `crates/daemon/ryeos-ui/src/invokers/seat_history_invocation.rs`, and the
//!   service answers they serve pass the same executor floor the service rows
//!   below exercise.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
};
use common::mock_provider::{MockProvider, MockResponse};
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::execution_policy::{
    ExecutionPolicy, ExecutionResponse, LIVE_PROJECT_WRITE_CAPABILITY, OPERATOR_VAULT_CAPABILITY,
};
use serde_json::{Value, json};

// The planted provider's own key name: the directive runtime's signed
// contract allows it, as it allows no invented name.
const SECRET_NAME: &str = "ZEN_API_KEY";
/// High entropy, well past the floor's minimum matched length.
const SECRET_VALUE: &str = "zk-live-7f3a9c2e51b84d60a1e9c3d7b5f2046891ac";
const MARKER: &str = "[withheld]";
const ITEM_REF: &str = "directive:test/floor_sink";
const TERMINAL_EVENTS: [&str; 5] = [
    "thread_completed",
    "thread_failed",
    "thread_cancelled",
    "thread_killed",
    "thread_timed_out",
];

#[derive(Clone, Copy, Debug)]
enum Expect {
    Masked,
    Withheld,
    Refused,
    Clean,
}

/// What a service row names as its argument.
#[derive(Clone, Copy, Debug)]
enum Arg {
    Thread,
    ChainRoot,
    Launch,
}

#[derive(Clone, Copy, Debug)]
enum Read {
    /// A fresh synchronous launch through the execute route.
    ExecuteLaunch,
    /// The frames of the launch through the execute-stream route.
    ExecuteStream,
    ThreadEventsStream,
    ChainEventsStream,
    /// A service called through the execute route.
    Service(&'static str, Arg),
    /// A raw read of the run's stored event objects under its own thread root.
    ObjectsGet,
}

struct Sink {
    name: &'static str,
    read: Read,
    expect: Expect,
}

const SINKS: &[Sink] = &[
    Sink {
        name: "execute (synchronous launch result)",
        read: Read::ExecuteLaunch,
        expect: Expect::Withheld,
    },
    Sink {
        name: "execute-stream",
        read: Read::ExecuteStream,
        expect: Expect::Masked,
    },
    Sink {
        name: "thread/events-stream",
        read: Read::ThreadEventsStream,
        expect: Expect::Masked,
    },
    Sink {
        name: "chain/events-stream",
        read: Read::ChainEventsStream,
        expect: Expect::Masked,
    },
    Sink {
        name: "service threads/result",
        read: Read::Service("service:threads/result", Arg::Thread),
        expect: Expect::Withheld,
    },
    Sink {
        name: "service threads/get",
        read: Read::Service("service:threads/get", Arg::Thread),
        expect: Expect::Clean,
    },
    Sink {
        name: "service threads/timeline",
        read: Read::Service("service:threads/timeline", Arg::ChainRoot),
        expect: Expect::Clean,
    },
    Sink {
        name: "service threads/tail",
        read: Read::Service("service:threads/tail", Arg::Thread),
        expect: Expect::Clean,
    },
    Sink {
        name: "service threads/chain",
        read: Read::Service("service:threads/chain", Arg::Thread),
        expect: Expect::Clean,
    },
    Sink {
        name: "service events/replay",
        read: Read::Service("service:events/replay", Arg::Thread),
        expect: Expect::Clean,
    },
    Sink {
        name: "service events/chain_replay",
        read: Read::Service("service:events/chain_replay", Arg::ChainRoot),
        expect: Expect::Clean,
    },
    Sink {
        name: "service launch/status",
        read: Read::Service("service:launch/status", Arg::Launch),
        expect: Expect::Clean,
    },
    Sink {
        name: "objects/get of the run's event objects",
        read: Read::ObjectsGet,
        expect: Expect::Refused,
    },
];

fn principal_of(key: &Ed25519SigningKey) -> String {
    format!("fp:{}", key.fingerprint().to_hex())
}

fn plant_sealed_vault_secrets(state_path: &Path) -> anyhow::Result<()> {
    let vault_dir = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault");
    let sk = lillux::vault::VaultSecretKey::generate();
    lillux::vault::write_secret_key(&vault_dir.join("private_key.pem"), &sk)?;
    let pk = sk.public_key();
    lillux::vault::write_public_key(&vault_dir.join("public_key.pem"), &pk)?;
    let secrets =
        std::collections::HashMap::from([(SECRET_NAME.to_owned(), SECRET_VALUE.to_owned())]);
    ryeos_app::vault::write_sealed_secrets(
        &ryeos_app::vault::default_sealed_store_path(state_path),
        &pk,
        &secrets,
    )?;
    Ok(())
}

/// The node-signed `sealed_vault_names` policy: the operator and the signer
/// may receive the value; only the operator may write it.
fn write_sealed_vault_names(
    state_path: &Path,
    node: &Ed25519SigningKey,
    recipients: &[&str],
    writers: &[&str],
) -> anyhow::Result<()> {
    let list = |principals: &[&str]| json!({"principals": principals, "capabilities": []});
    let body = serde_yaml::to_string(&json!({
        "schema": 1,
        "names": [{
            "name": SECRET_NAME,
            "recipients": list(recipients),
            "writers": list(writers),
        }],
    }))?;
    let signed = lillux::signature::sign_content(&body, node, "#", None);
    std::fs::write(
        state_path.join(".ryeos/node/policies/sealed_vault_names.yaml"),
        signed,
    )?;
    Ok(())
}

fn plant_mock_provider(
    root: &Path,
    mock_base_url: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime/model-providers");
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        r#"family: chat_completions
transport:
  kind: remote_http
  base_url: "{mock_base_url}"
body_template:
  model: "{{model}}"
  messages: "{{messages}}"
  tools: "{{tools}}"
  stream: "{{stream}}"
auth:
  env_var: "{SECRET_NAME}"
  header_name: "Authorization"
  prefix: "Bearer "
headers: {{}}
schemas:
  streaming:
    mode: delta_merge
  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
pricing:
  input_per_million: "0.0"
  output_per_million: "0.0"
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join("mock.yaml"), signed)?;
    Ok(())
}

fn plant_project(root: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime");
    std::fs::create_dir_all(&dir)?;
    let routing = "tiers:\n  general:\n    provider: mock\n    model: mock-model\n    context_window: 200000\n";
    std::fs::write(
        dir.join("model_routing.yaml"),
        lillux::signature::sign_content(routing, signer, "#", None),
    )?;
    let directive_dir = root.join(".ryeos/directives/test");
    std::fs::create_dir_all(&directive_dir)?;
    let body = format!(
        "---\nname: floor_sink\ncategory: \"test\"\ndescription: \"Secret floor sink fixture\"\n\
         inputs:\n  - name: name\n    type: string\n    required: true\nmodel:\n  tier: general\n\
         required_secrets:\n  - {SECRET_NAME}\n---\nSay hello to ${{inputs.name}}.\n"
    );
    std::fs::write(
        directive_dir.join("floor_sink.md"),
        lillux::signature::sign_content(&body, signer, "<!--", Some("-->")),
    )?;
    Ok(())
}

/// A signed request as `key`, returning the status and the raw body text.
async fn request_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    method: reqwest::Method,
    path: &str,
    body: Option<&Value>,
) -> (reqwest::StatusCode, String) {
    let bytes = body
        .map(|body| serde_json::to_vec(body).unwrap())
        .unwrap_or_default();
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request =
        reqwest::Client::new().request(method.clone(), format!("http://{}{path}", h.bind));
    if body.is_some() {
        request = request
            .header("content-type", "application/json")
            .body(bytes.clone());
    }
    for (name, value) in
        common::build_signed_headers_for_bytes(key, node_key, method.as_str(), path, &bytes)
    {
        request = request.header(name, value);
    }
    let response = tokio::time::timeout(Duration::from_secs(60), request.send())
        .await
        .unwrap_or_else(|_| panic!("{path} timed out"))
        .unwrap_or_else(|error| panic!("{path} send failed: {error}"));
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    (status, text)
}

/// A signed request whose answer is a server-sent stream: read until a
/// terminal event is seen, the stream closes, or the deadline passes. Chain
/// tails stay open after a terminal head, so a full-body read would hang.
async fn stream_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    method: reqwest::Method,
    path: &str,
    body: Option<&Value>,
) -> (reqwest::StatusCode, String) {
    let bytes = body
        .map(|body| serde_json::to_vec(body).unwrap())
        .unwrap_or_default();
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request =
        reqwest::Client::new().request(method.clone(), format!("http://{}{path}", h.bind));
    if body.is_some() {
        request = request
            .header("content-type", "application/json")
            .body(bytes.clone());
    }
    for (name, value) in
        common::build_signed_headers_for_bytes(key, node_key, method.as_str(), path, &bytes)
    {
        request = request.header(name, value);
    }
    let mut response = tokio::time::timeout(Duration::from_secs(60), request.send())
        .await
        .unwrap_or_else(|_| panic!("{path} timed out"))
        .unwrap_or_else(|error| panic!("{path} send failed: {error}"));
    let status = response.status();
    let mut buffer: Vec<u8> = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining.min(Duration::from_secs(2)), response.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                buffer.extend_from_slice(&chunk);
                if has_terminal_event(&String::from_utf8_lossy(&buffer)) {
                    break;
                }
            }
            Ok(Ok(None)) | Ok(Err(_)) => break,
            Err(_) => continue,
        }
    }
    (status, String::from_utf8_lossy(&buffer).into_owned())
}

fn has_terminal_event(frames: &str) -> bool {
    frames.lines().any(|line| {
        line.strip_prefix("event:")
            .is_some_and(|name| TERMINAL_EVENTS.contains(&name.trim()))
    })
}

/// The JSON of the first `data:` line of the first frame named `event`.
/// The data of the first SSE event named `event`. An event is one block of
/// lines ended by a blank line; its `event:` and `data:` lines may come in
/// either order.
fn frame_data(frames: &str, event: &str) -> Option<Value> {
    frames.split("\n\n").find_map(|block| {
        let mut name = None;
        let mut data = None;
        for line in block.lines() {
            if let Some(value) = line.strip_prefix("event:") {
                name = Some(value.trim());
            } else if let Some(value) = line.strip_prefix("data:") {
                data = Some(value.trim());
            }
        }
        if name == Some(event) {
            serde_json::from_str(data?).ok()
        } else {
            None
        }
    })
}

fn launch_body(project: &Path) -> Value {
    json!({
        "item_ref": ITEM_REF,
        "ref_bindings": {"model": ITEM_REF},
        "project_path": project.to_str().unwrap(),
        "parameters": {"name": "World"},
        "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait),
    })
}

async fn service_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    service: &str,
    parameters: Value,
) -> (reqwest::StatusCode, String) {
    request_as(
        h,
        key,
        reqwest::Method::POST,
        "/execute",
        Some(&json!({
            "item_ref": service,
            "ref_bindings": {},
            "parameters": parameters,
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        })),
    )
    .await
}

/// The ids of the signer's run, and what its launch stream carried.
struct Run {
    thread_id: String,
    launch_id: String,
    stream_status: reqwest::StatusCode,
    stream_frames: String,
    event_hashes: Vec<String>,
}

fn clipped(text: &str) -> String {
    text.chars().take(240).collect()
}

/// Judge one sink's answer against its expectation, returning why it fails.
fn judge(expect: Expect, status: reqwest::StatusCode, text: &str) -> Result<(), String> {
    if text.contains(SECRET_VALUE) {
        return Err("the raw secret value is in the answer".to_owned());
    }
    let shown = || format!("status {status}, body {}", clipped(text));
    match expect {
        Expect::Masked if status.is_success() && text.contains(MARKER) => Ok(()),
        Expect::Masked => Err(format!(
            "expected the marker in a served answer: {}",
            shown()
        )),
        Expect::Withheld if status.as_u16() == 403 && text.contains("secret_floor_withheld") => {
            Ok(())
        }
        Expect::Withheld => Err(format!("expected 403 secret_floor_withheld: {}", shown())),
        Expect::Refused if !status.is_success() => Ok(()),
        Expect::Refused => Err(format!("expected a refusal: {}", shown())),
        Expect::Clean if status.is_success() => Ok(()),
        Expect::Clean => Err(format!("expected an answer without the value: {}", shown())),
    }
}

async fn read_sink(
    h: &DaemonHarness,
    signer: &Ed25519SigningKey,
    project: &Path,
    run: &Run,
    read: Read,
) -> (reqwest::StatusCode, String) {
    match read {
        Read::ExecuteLaunch => {
            request_as(
                h,
                signer,
                reqwest::Method::POST,
                "/execute",
                Some(&launch_body(project)),
            )
            .await
        }
        Read::ExecuteStream => (run.stream_status, run.stream_frames.clone()),
        Read::ThreadEventsStream => {
            stream_as(
                h,
                signer,
                reqwest::Method::GET,
                &format!("/threads/{}/events/stream", run.thread_id),
                None,
            )
            .await
        }
        Read::ChainEventsStream => {
            // A root thread is its own chain root.
            stream_as(
                h,
                signer,
                reqwest::Method::GET,
                &format!("/chains/{}/events/stream", run.thread_id),
                None,
            )
            .await
        }
        Read::Service(service, arg) => {
            let parameters = match arg {
                Arg::Thread => json!({"thread_id": run.thread_id}),
                Arg::ChainRoot => json!({"chain_root_id": run.thread_id}),
                Arg::Launch => json!({"launch_id": run.launch_id}),
            };
            service_as(h, signer, service, parameters).await
        }
        Read::ObjectsGet => {
            service_as(
                h,
                signer,
                "service:objects/get",
                json!({
                    "root": {"kind": "thread_result", "thread_id": run.thread_id},
                    "object_hashes": run.event_hashes,
                }),
            )
            .await
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn secret_floor_holds_at_every_sink_for_a_non_operator_key() {
    // The signer is pinned as an Operator-role registry signer and listed as a
    // recipient, so its own launch is delivered the value; it is still not the
    // node's configured operator.
    let signer_seed = [0x5c_u8; 32];
    let signer = Ed25519SigningKey::from_seed(&signer_seed);

    // One answer per launch: the signer's stream launch, the signer's
    // synchronous launch, and the operator's control launch.
    let mock = MockProvider::start(vec![
        MockResponse::Text(SECRET_VALUE.into()),
        MockResponse::Text(SECRET_VALUE.into()),
        MockResponse::Text(SECRET_VALUE.into()),
    ])
    .await;
    let mock_url = mock.base_url.clone();

    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            let signer_for_plant = Ed25519SigningKey::from_seed(&signer_seed);
            register_workflow_bundles(state_path, fixture)?;
            register_config_fixture_bundle(
                state_path,
                "fixture-floor-sink-model-config",
                fixture,
                |bundle_root| plant_mock_provider(bundle_root, &mock_url, &fixture.publisher),
            )?;
            plant_sealed_vault_secrets(state_path)?;
            common::fast_fixture::write_authorized_key_with_scopes(
                state_path,
                &signer_for_plant,
                &fixture.node,
                &[
                    "ryeos.execute.*",
                    LIVE_PROJECT_WRITE_CAPABILITY,
                    OPERATOR_VAULT_CAPABILITY,
                ],
            )?;
            common::pin_signer(
                state_path,
                &signer_for_plant.public_key(),
                ryeos_engine::trust::SignerRole::Operator,
                ryeos_engine::trust::SignerScope::operator_default(),
            );
            let operator = format!("fp:{}", fixture.user_fp());
            let signer_id = principal_of(&signer_for_plant);
            let mut recipients = [operator.as_str(), signer_id.as_str()];
            recipients.sort();
            write_sealed_vault_names(state_path, &fixture.node, &recipients, &[&operator])
        };
    let (h, fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start daemon with a node secret and an operator signer");
    let operator_key = h.user_key.clone().expect("fast fixture operator key");

    let project = tempfile::tempdir().expect("project tempdir");
    plant_project(project.path(), &fixture.publisher).expect("plant project");
    // A key that is not the operator runs a live project only at a checkout
    // registered to its owner.
    h.register_checkout_for_key(&signer, project.path(), "floor-sink-project")
        .expect("register the signer's checkout");

    // The signer's launch through execute-stream gives the ids every other
    // row reads.
    let (stream_status, stream_frames) = stream_as(
        &h,
        &signer,
        reqwest::Method::POST,
        "/execute/stream",
        Some(&launch_body(project.path())),
    )
    .await;
    assert!(stream_status.is_success(), "launch stream: {stream_status}");
    let thread_id = frame_data(&stream_frames, "stream_started")
        .and_then(|data| data.get("thread_id")?.as_str().map(str::to_owned))
        .unwrap_or_else(|| panic!("no stream_started thread id: {}", clipped(&stream_frames)));
    let launch_id = frame_data(&stream_frames, "execution_planning")
        .and_then(|data| data.get("launch_id")?.as_str().map(str::to_owned))
        .unwrap_or_else(|| {
            panic!(
                "no execution_planning launch id: {}",
                clipped(&stream_frames)
            )
        });

    // The stored event hashes come from the metadata tier of events/replay,
    // which the signer may read; the raw objects behind them are the sink.
    let (status, replay) = service_as(
        &h,
        &signer,
        "service:events/replay",
        json!({"thread_id": thread_id}),
    )
    .await;
    assert!(status.is_success(), "events/replay: {}", clipped(&replay));
    let replayed: Value = serde_json::from_str(&replay).expect("events/replay is JSON");
    let events = replayed
        .pointer("/result/events")
        .or_else(|| replayed.get("events"))
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("events/replay carries no events: {}", clipped(&replay)));
    let event_hashes: Vec<String> = events
        .iter()
        .filter_map(|event| event.get("event_hash")?.as_str().map(str::to_owned))
        .collect();
    assert!(!event_hashes.is_empty(), "the run stored no events");

    let run = Run {
        thread_id,
        launch_id,
        stream_status,
        stream_frames,
        event_hashes,
    };

    let mut failures = Vec::new();
    for sink in SINKS {
        let (status, text) = read_sink(&h, &signer, project.path(), &run, sink.read).await;
        if let Err(reason) = judge(sink.expect, status, &text) {
            failures.push(format!("{} ({:?}): {reason}", sink.name, sink.expect));
        }
    }

    // The provider's auth header proves the vault value reached each launch
    // of the signer, so the rows above are masking a value that was really
    // delivered and echoed.
    let captured = mock.captured_headers().await;
    let delivered = format!("Bearer {SECRET_VALUE}");
    if captured.len() < 2
        || captured
            .iter()
            .any(|headers| headers.get("authorization") != Some(&delivered))
    {
        failures.push(format!(
            "the signer's launches were not delivered the value: {} provider calls",
            captured.len()
        ));
    }

    // Positive control: the configured operator's own run result carries the
    // value unmasked, so the masking above is not vacuous. The operator reads
    // its own run: a thread belongs only to the key that launched it.
    let (status, body) = request_as(
        &h,
        &operator_key,
        reqwest::Method::POST,
        "/execute",
        Some(&launch_body(project.path())),
    )
    .await;
    assert!(status.is_success(), "operator launch: {}", clipped(&body));
    let launched: Value = serde_json::from_str(&body).expect("operator launch is JSON");
    let operator_thread = launched
        .pointer("/thread/thread_id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("operator launch carries no thread id: {}", clipped(&body)));
    let (status, result) = service_as(
        &h,
        &operator_key,
        "service:threads/result",
        json!({"thread_id": operator_thread}),
    )
    .await;
    assert!(
        status.is_success(),
        "operator threads/result: {}",
        clipped(&result)
    );
    assert!(
        result.contains(SECRET_VALUE),
        "the operator sees the planted value in its run result: {}",
        clipped(&result)
    );

    assert!(
        failures.is_empty(),
        "secret floor failures at {} of {} sinks:\n{}",
        failures.len(),
        SINKS.len(),
        failures.join("\n")
    );

    drop(project);
    drop(mock);
}
