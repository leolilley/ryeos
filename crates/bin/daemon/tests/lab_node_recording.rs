//! Records what a real node answers, for the UI lab's made-up node.
//!
//! A measurement, not a gate: the test is `#[ignore]` and prints `RECORD`
//! lines. It starts a real node whose model is the scripted `ryeos-chat-stub`
//! server, so a run spends nothing and talks to no real provider. Four
//! directive runs are launched on one project: one left running inside a
//! tool, one whose provider refuses, one with a tool call and one with text
//! only. Then every service item marked `ui_read_only: true` is called and
//! its answer printed, with the files the node wrote under its own root.

use ryeosd::test_support as common;

#[path = "common/stub_rig.rs"]
mod stub_rig;
use stub_rig::*;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::Engine as _;
use lillux::crypto::SigningKey;
use serde_json::{Value, json};

/// Longest piece of one printed line, in characters.
const PIECE: usize = 3000;

/// Largest file whose text is printed, in bytes.
const MAX_FILE_BYTES: u64 = 24 * 1024;

/// Most files listed under the node's root.
const MAX_LISTED_FILES: usize = 6000;

struct Recorder {
    seq: usize,
}

impl Recorder {
    /// Print one record as numbered pieces. Each line ends with `|`, so a
    /// piece that ends in a space survives a log that trims its lines.
    fn put(&mut self, value: Value) {
        self.seq += 1;
        let seq = self.seq;
        let chars: Vec<char> = value.to_string().chars().collect();
        let pieces: Vec<String> = chars
            .chunks(PIECE)
            .map(|chunk| chunk.iter().collect())
            .collect();
        let total = pieces.len();
        for (index, piece) in pieces.iter().enumerate() {
            println!("RECORD {seq} {}/{total} {piece}|", index + 1);
        }
    }
}

struct ReadItem {
    item_ref: String,
    /// Each input's name and whether the item requires it.
    inputs: Vec<(String, bool)>,
}

fn yaml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            yaml_files(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("yaml") {
            out.push(path);
        }
    }
}

/// Every shipped service item that declares `ui_read_only: true`, by ref.
fn read_only_services() -> Vec<ReadItem> {
    let bundles = common::workspace_root().join("bundles");
    let mut found: BTreeMap<String, Vec<(String, bool)>> = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(&bundles) else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let services = entry.path().join(".ryeos/services");
        let mut files = Vec::new();
        yaml_files(&services, &mut files);
        for file in files {
            let Ok(raw) = std::fs::read_to_string(&file) else {
                continue;
            };
            let body = lillux::signature::strip_signature_lines(&raw);
            let Ok(item) = serde_yaml::from_str::<serde_yaml::Value>(&body) else {
                continue;
            };
            let read_only = item
                .get("ui_read_only")
                .and_then(serde_yaml::Value::as_bool)
                .unwrap_or(false);
            if !read_only {
                continue;
            }
            let Ok(relative) = file.strip_prefix(&services) else {
                continue;
            };
            let name = relative.with_extension("");
            let Some(name) = name.to_str() else {
                continue;
            };
            let mut inputs: Vec<(String, bool)> = Vec::new();
            if let Some(schema) = item.get("schema").and_then(serde_yaml::Value::as_mapping) {
                for (key, kind) in schema.iter() {
                    let Some(key) = key.as_str() else {
                        continue;
                    };
                    let required = !kind.as_str().unwrap_or("").ends_with('?');
                    inputs.push((key.to_string(), required));
                }
            }
            found.insert(format!("service:{name}"), inputs);
        }
    }
    found
        .into_iter()
        .map(|(item_ref, inputs)| ReadItem { item_ref, inputs })
        .collect()
}

/// The parameters for one call: every required input from `known`, and the
/// optional ones too when `fill_optional` is set. `Err` names a required
/// input that `known` does not hold.
fn params_for(
    item: &ReadItem,
    known: &BTreeMap<String, Value>,
    fill_optional: bool,
) -> Result<Value, String> {
    let mut params = serde_json::Map::new();
    for (name, required) in &item.inputs {
        match known.get(name) {
            Some(value) if *required || fill_optional => {
                params.insert(name.clone(), value.clone());
            }
            Some(_) => {}
            None if *required => return Err(name.clone()),
            None => {}
        }
    }
    Ok(Value::Object(params))
}

async fn call(rig: &Rig, recorder: &mut Recorder, pass: &str, item_ref: &str, params: Value) {
    let outcome = tokio::time::timeout(
        Duration::from_secs(60),
        rig.h.post_execute(item_ref, ".", params.clone()),
    )
    .await;
    let record = match outcome {
        Err(_) => json!({
            "record": "read",
            "pass": pass,
            "read": item_ref,
            "params": params,
            "error": "no answer in 60 seconds",
        }),
        Ok(Ok((status, body))) => json!({
            "record": "read",
            "pass": pass,
            "read": item_ref,
            "params": params,
            "status": status.as_u16(),
            "body": body,
        }),
        Ok(Err(error)) => json!({
            "record": "read",
            "pass": pass,
            "read": item_ref,
            "params": params,
            "error": format!("{error:#}"),
        }),
    };
    recorder.put(record);
}

fn list_files(root: &Path, dir: &Path, out: &mut Vec<(String, u64)>) {
    if out.len() >= MAX_LISTED_FILES {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    paths.sort();
    for path in paths {
        if out.len() >= MAX_LISTED_FILES {
            return;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            list_files(root, &path, out);
        } else if meta.is_file() {
            let relative = path.strip_prefix(root).unwrap_or(&path);
            out.push((relative.to_string_lossy().into_owned(), meta.len()));
        }
    }
}

/// Whether a file's text may be printed: small, a text form, and nothing
/// that holds a private key or a secret.
/// One act on the node (not a read), recorded with its answer under the pass
/// `acts`. Returns the answer's body when the node gave one.
async fn act(
    rig: &Rig,
    recorder: &mut Recorder,
    item_ref: &str,
    project: &str,
    params: Value,
) -> Option<Value> {
    let outcome = tokio::time::timeout(
        Duration::from_secs(120),
        rig.h.post_execute(item_ref, project, params.clone()),
    )
    .await;
    let (record, body) = match outcome {
        Err(_) => (
            json!({"record": "read", "pass": "acts", "read": item_ref, "params": params,
                   "error": "no answer in 120 seconds"}),
            None,
        ),
        Ok(Err(error)) => (
            json!({"record": "read", "pass": "acts", "read": item_ref, "params": params,
                   "error": format!("{error:#}")}),
            None,
        ),
        Ok(Ok((status, body))) => (
            json!({"record": "read", "pass": "acts", "read": item_ref, "params": params,
                   "status": status.as_u16(), "body": body.clone()}),
            Some(body),
        ),
    };
    recorder.put(record);
    body
}

/// One call signed by `key` instead of the node's first holder, with no
/// project, recorded under `pass`.
async fn call_as(
    rig: &Rig,
    recorder: &mut Recorder,
    pass: &str,
    key: &SigningKey,
    item_ref: &str,
    params: Value,
) {
    let path = "/execute";
    let request_body = json!({
        "item_ref": item_ref,
        "ref_bindings": {},
        "project_path": null,
        "parameters": params,
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    let bytes = serde_json::to_vec(&request_body).expect("the request body serialises");
    let node_key = rig.h.node_key.as_ref().expect("node key");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}{path}", rig.h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in common::build_signed_headers_for_bytes(key, node_key, "POST", path, &bytes)
    {
        request = request.header(name, value);
    }
    let record = match tokio::time::timeout(Duration::from_secs(60), request.send()).await {
        Err(_) => json!({"record": "read", "pass": pass, "read": item_ref, "params": params,
                         "error": "no answer in 60 seconds"}),
        Ok(Err(error)) => json!({"record": "read", "pass": pass, "read": item_ref,
                                 "params": params, "error": format!("{error:#}")}),
        Ok(Ok(response)) => {
            let status = response.status().as_u16();
            let body: Value = response.json().await.unwrap_or_else(|_| json!({}));
            json!({"record": "read", "pass": pass, "read": item_ref, "params": params,
                   "status": status, "body": body})
        }
    };
    recorder.put(record);
}

/// The name in a "missing field `name`" refusal, when an answer carries one.
fn missing_field(body: &Value) -> Option<String> {
    let text = body.get("error")?.as_str()?;
    let rest = text.split("missing field `").nth(1)?;
    Some(rest.split('`').next()?.to_string())
}

fn printable(relative: &str, size: u64) -> bool {
    if size > MAX_FILE_BYTES {
        return false;
    }
    let lower = relative.to_ascii_lowercase();
    if lower.contains("private")
        || lower.contains("secret")
        || lower.contains("/vault/")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
    {
        return false;
    }
    // Installed bundle content is the repository's own; only the node's own
    // records are worth printing. The node's record of each installed bundle
    // is one of those.
    let registration = lower.starts_with(".ryeos/node/bundles/");
    if (lower.contains("/bundles/") && !registration) || lower.contains("/objects/") {
        return false;
    }
    [".yaml", ".yml", ".json", ".jsonl", ".toml", ".md"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn record_files(recorder: &mut Recorder, label: &str, root: &Path) {
    let mut files = Vec::new();
    list_files(root, root, &mut files);
    let listing: Vec<Value> = files
        .iter()
        .map(|(path, size)| json!({"path": path, "bytes": size}))
        .collect();
    recorder.put(json!({
        "record": "files",
        "root": label,
        "truncated": files.len() >= MAX_LISTED_FILES,
        "files": listing,
    }));
    for (relative, size) in &files {
        if !printable(relative, *size) {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(root.join(relative)) {
            recorder.put(json!({
                "record": "file",
                "root": label,
                "path": relative,
                "text": text,
            }));
        }
    }
}

async fn wait_for_requests(rig: &Rig, want: usize, max: Duration) -> usize {
    let start = Instant::now();
    loop {
        let seen = rig.stub.requests().await.len();
        if seen >= want || start.elapsed() >= max {
            return seen;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "measurement"]
async fn record_a_node() {
    let script = r#"steps:
  - reasoning: "The check is slow. I will start it and wait for it."
    text: "Starting the long check now."
    tool_calls:
      - { name: nap_nap, arguments: {} }
    usage: { prompt_tokens: 1840, completion_tokens: 96 }
  - fail: { status: 400, body: "the request was refused" }
  - reasoning: "The header has three parts. I should read the layout first."
    text: "Reading the layout file before changing it."
    tool_calls:
      - { name: noop_noop, arguments: {} }
    usage: { prompt_tokens: 2210, completion_tokens: 71 }
  - repeat: 40
    text: "Done. The header folds to one line under 900 px, and two files changed."
    usage: { prompt_tokens: 2480, completion_tokens: 142 }
"#;
    let rig = start_rig(
        script,
        RigOptions {
            header_extra: "provider_contact: repeatable\nlimits:\n  spend_usd: \"3\"\n",
            paid_provider: true,
            nap_seconds: 1200.0,
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    let mut recorder = Recorder { seq: 0 };

    // Four runs, one after another, so each takes the script steps meant for it.
    let mut runs: Vec<(String, String, String)> = Vec::new();
    let waiting = launch_on(&rig)
        .await
        .expect("launch the run that waits in a tool");
    let seen = wait_for_requests(&rig, 1, Duration::from_secs(120)).await;
    let waiting_status = status_of(&rig.h, &waiting).await;
    runs.push((
        "waits_in_a_tool".to_string(),
        waiting.clone(),
        format!("requests_seen={seen} status={waiting_status}"),
    ));
    for label in ["provider_refuses", "one_tool_call", "text_only"] {
        match launch_on(&rig).await {
            Ok(id) => {
                let (status, took) = wait_terminal(&rig.h, &id, Duration::from_secs(240)).await;
                runs.push((
                    label.to_string(),
                    id,
                    format!("status={status} seconds={:.1}", took.as_secs_f64()),
                ));
            }
            Err(error) => runs.push((label.to_string(), String::new(), format!("{error:#}"))),
        }
    }
    // A fifth run, started the way a person starts one: by an input, with no
    // title given, so the node stamps one.
    let launched = act(
        &rig,
        &mut recorder,
        "service:threads/input",
        &rig.project_str(),
        json!({
            "input": "Fold the page header to one line on a narrow screen.",
            "target": {
                "kind": "fresh",
                "item_ref": "directive:probe/run",
                "project_path": rig.project_str(),
                "ref_bindings": {},
            },
        }),
    )
    .await;
    if let Some(id) = launched
        .as_ref()
        .and_then(|body| body.pointer("/result/thread_id"))
        .and_then(Value::as_str)
    {
        let (status, took) = wait_terminal(&rig.h, id, Duration::from_secs(240)).await;
        runs.push((
            "started_by_input".to_string(),
            id.to_string(),
            format!("status={status} seconds={:.1}", took.as_secs_f64()),
        ));
    }

    // A second key that holds four capabilities and nothing else.
    let second = SigningKey::from_bytes(&[0x74_u8; 32]);
    let second_public = format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(second.verifying_key().as_bytes())
    );
    act(
        &rig,
        &mut recorder,
        "service:identity/authorize-key",
        ".",
        json!({
            "public_key": second_public,
            "label": "second key, four capabilities",
            "scopes": [
                "ryeos.execute.service.identity/grants/list",
                "ryeos.execute.service.scheduler/list",
                "ryeos.execute.service.threads/get",
                "ryeos.execute.service.threads/list",
            ],
        }),
    )
    .await;

    // A name in the vault. The value is not a secret.
    act(
        &rig,
        &mut recorder,
        "service:vault/set",
        ".",
        json!({"name": "LAB_EXAMPLE_NAME", "value": "not-a-secret"}),
    )
    .await;

    // Two schedules of the project's own tool: one that fires in a few
    // seconds, and one that only stands registered.
    let schedule_of = |schedule_id: &str, schedule_type: &str, expression: String| {
        json!({
            "schedule_id": schedule_id,
            "item_ref": "tool:noop/noop",
            "ref_bindings": {},
            "schedule_type": schedule_type,
            "expression": expression,
            "params": {},
            "timezone": "UTC",
            "misfire_policy": "skip",
            "overlap_policy": "skip",
            "lateness_grace_secs": 60,
            "enabled": true,
            "project_root": rig.project_str(),
            "capabilities": [
                "ryeos.execute.tool.noop/noop",
                ryeos_app::execution_policy::LIVE_PROJECT_READ_CAPABILITY,
            ],
            "execution_policy": {
                "schema_version": 2,
                "ownership": "daemon_owned",
                "recovery": "restart_recoverable",
                "response": "accepted",
                "target": {"kind": "here"},
                "environment": {"kind": "none"},
                "project": {
                    "kind": "live_direct",
                    "access": "read_only",
                    "child_policy": {"kind": "inherit"}
                }
            },
        })
    };
    let fire_at = ryeos_effect_contract::rfc3339::format_unix_millis(
        lillux::time::timestamp_millis() + 4_000,
    )
    .unwrap_or_default();
    act(
        &rig,
        &mut recorder,
        "service:scheduler/register",
        ".",
        schedule_of("lab-fires-once", "at", fire_at),
    )
    .await;
    act(
        &rig,
        &mut recorder,
        "service:scheduler/register",
        ".",
        schedule_of("lab-every-hour", "interval", "3600".to_string()),
    )
    .await;
    // A third schedule, of a tool the core bundle ships, on a project of its
    // own that holds what that tool reads.
    let doctor_project = tempfile::tempdir().expect("a folder for the doctor schedule's project");
    let doctor_root = doctor_project
        .path()
        .canonicalize()
        .expect("resolve the doctor project");
    let doctor_source = doctor_root.join(".ryeos/fixtures/lab-doctor-probe");
    std::fs::create_dir_all(doctor_source.join(".ryeos")).expect("create the doctor probe source");
    std::fs::write(
        doctor_root.join(".ryeos/manifest.source.yaml"),
        "name: lab-doctor-project\nversion: \"0.1.0\"\n",
    )
    .expect("write the doctor project's manifest");
    std::fs::write(
        doctor_source.join(".ryeos/manifest.source.yaml"),
        "name: lab-doctor-probe\nversion: \"0.1.0\"\n",
    )
    .expect("write the doctor probe's manifest");
    let doctor_fire_at = ryeos_effect_contract::rfc3339::format_unix_millis(
        lillux::time::timestamp_millis() + 6_000,
    )
    .unwrap_or_default();
    act(
        &rig,
        &mut recorder,
        "service:scheduler/register",
        ".",
        json!({
            "schedule_id": "lab-doctor-once",
            "item_ref": "tool:ryeos/core/node/doctor",
            "ref_bindings": {},
            "schedule_type": "at",
            "expression": doctor_fire_at,
            "params": {
                "source": ".ryeos/fixtures/lab-doctor-probe",
                "registry_roots": [rig.h.state_path.join(".ryeos/bundles/core").to_string_lossy()],
            },
            "timezone": "UTC",
            "misfire_policy": "skip",
            "overlap_policy": "skip",
            "lateness_grace_secs": 60,
            "enabled": true,
            "project_root": doctor_root.to_string_lossy(),
            "capabilities": [
                "ryeos.execute.tool.ryeos/core/node/doctor",
                ryeos_app::execution_policy::LIVE_PROJECT_READ_CAPABILITY,
            ],
            "execution_policy": {
                "schema_version": 2,
                "ownership": "daemon_owned",
                "recovery": "restart_recoverable",
                "response": "accepted",
                "target": {"kind": "here"},
                "environment": {"kind": "none"},
                "project": {
                    "kind": "live_direct",
                    "access": "read_only",
                    "child_policy": {"kind": "inherit"}
                }
            },
        }),
    )
    .await;
    // Long enough for both one-shot schedules to come due, be dispatched and end.
    tokio::time::sleep(Duration::from_secs(40)).await;

    // What the node kept of each fire, and how it explains it.
    for schedule_id in ["lab-fires-once", "lab-doctor-once", "lab-every-hour"] {
        let fires = act(
            &rig,
            &mut recorder,
            "service:scheduler/show_fires",
            ".",
            json!({"schedule_id": schedule_id}),
        )
        .await;
        act(
            &rig,
            &mut recorder,
            "service:scheduler/explain",
            ".",
            json!({"schedule_id": schedule_id}),
        )
        .await;
        let fire_ids: Vec<String> = fires
            .as_ref()
            .and_then(|body| body["result"]["fires"].as_array())
            .map(|fires| {
                fires
                    .iter()
                    .filter_map(|fire| fire["fire_id"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        for fire_id in fire_ids {
            act(
                &rig,
                &mut recorder,
                "service:scheduler/explain_fire",
                ".",
                json!({"fire_id": fire_id}),
            )
            .await;
        }
    }

    let run_list: Vec<Value> = runs
        .iter()
        .map(|(label, id, note)| json!({"label": label, "thread_id": id, "note": note}))
        .collect();
    let stub_requests = rig.stub.requests().await.len();
    recorder.put(json!({
        "record": "runs",
        "project": rig.project_str(),
        "state_path": rig.h.state_path.to_string_lossy(),
        "stub_requests": stub_requests,
        "runs": run_list,
    }));

    let services = read_only_services();
    let service_list: Vec<Value> = services
        .iter()
        .map(|item| json!({"read": item.item_ref, "inputs": item.inputs}))
        .collect();
    recorder.put(json!({"record": "services", "services": service_list}));

    // Pass one: each read with only what it requires.
    let mut known: BTreeMap<String, Value> = BTreeMap::new();
    known.insert("window".to_string(), json!("today"));
    known.insert("record_kind".to_string(), json!("capability_report"));
    known.insert("schedule_id".to_string(), json!("lab-fires-once"));
    if let Some((_, id, _)) = runs.iter().find(|(label, _, _)| label == "one_tool_call") {
        known.insert("thread_id".to_string(), json!(id));
        known.insert("chain_root_id".to_string(), json!(id));
    }
    for item in &services {
        match params_for(item, &known, false) {
            Ok(mut params) => {
                // Some reads name an input only in their handler: fill what a
                // refusal asks for, when its value is known, and ask again.
                for _ in 0..4 {
                    let outcome = tokio::time::timeout(
                        Duration::from_secs(60),
                        rig.h.post_execute(&item.item_ref, ".", params.clone()),
                    )
                    .await;
                    let asked = match &outcome {
                        Ok(Ok((status, body))) if status.as_u16() == 400 => missing_field(body),
                        _ => None,
                    };
                    let found =
                        asked.and_then(|name| known.get(&name).cloned().map(|value| (name, value)));
                    match found {
                        Some((name, value)) if params.is_object() => {
                            params[name.as_str()] = value;
                        }
                        _ => break,
                    }
                }
                call(&rig, &mut recorder, "required_only", &item.item_ref, params).await
            }
            Err(missing) => recorder.put(json!({
                "record": "skipped",
                "read": item.item_ref,
                "needs": missing,
            })),
        }
    }

    // Pass two: each read that takes a thread or a chain, once for each run.
    for (label, id, _) in &runs {
        if id.is_empty() {
            continue;
        }
        known.insert("thread_id".to_string(), json!(id));
        known.insert("chain_root_id".to_string(), json!(id));
        for item in &services {
            let takes_a_run = item
                .inputs
                .iter()
                .any(|(name, _)| name == "thread_id" || name == "chain_root_id");
            if !takes_a_run {
                continue;
            }
            if let Ok(params) = params_for(item, &known, true) {
                call(&rig, &mut recorder, label, &item.item_ref, params).await;
            }
        }
    }

    // Pass three: the whole event chain of every thread the node lists, with
    // its folded timeline and its detail. A tool a run calls is a thread of
    // its own, so this reaches chains the runs above did not name.
    let listed = tokio::time::timeout(
        Duration::from_secs(60),
        rig.h.post_execute("service:threads/list", ".", json!({})),
    )
    .await;
    let mut roots: Vec<String> = Vec::new();
    if let Ok(Ok((_, body))) = listed {
        let rows = body
            .pointer("/result/rows")
            .or_else(|| body.pointer("/rows"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for row in rows {
            if let Some(root) = row.get("chain_root_id").and_then(Value::as_str) {
                if !roots.iter().any(|seen| seen == root) {
                    roots.push(root.to_string());
                }
            }
        }
    }
    for root in &roots {
        let chain = json!({"chain_root_id": root});
        call(
            &rig,
            &mut recorder,
            "every_chain",
            "service:events/chain_replay",
            chain.clone(),
        )
        .await;
        call(
            &rig,
            &mut recorder,
            "every_chain",
            "service:threads/timeline",
            chain,
        )
        .await;
        call(
            &rig,
            &mut recorder,
            "every_chain",
            "service:threads/get",
            json!({"thread_id": root}),
        )
        .await;
    }

    // Pass four: every read again, asked by the second key. What it is told
    // and what it is refused show the check from the narrow side.
    for item in &services {
        if let Ok(params) = params_for(item, &known, false) {
            call_as(
                &rig,
                &mut recorder,
                "second_key",
                &second,
                &item.item_ref,
                params,
            )
            .await;
        }
    }

    record_files(&mut recorder, "node", &rig.h.state_path);
    record_files(&mut recorder, "project", rig.project.path());
    let records = recorder.seq;
    recorder.put(json!({"record": "end", "records": records}));
}
