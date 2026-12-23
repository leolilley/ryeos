//! A contract fixture for a provider route that runs through an admitted
//! local worker, for daemon tests that need no model and no network.
//!
//! The bundle plants one signed provider record whose transport is
//! `admitted_local_worker`, the signed worker it names (a script that speaks
//! the persistent-session wire protocol, the same kind of script the other
//! daemon session fixtures use) and nothing else. It is a contract fixture, not a model: it
//! checks the route's records, never a model's output. Each answer names the
//! worker's process and the request's position in it, so a replayed answer is
//! the only way two runs can carry equal bytes.
//!
//! This is test support only. It adds no production path.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

use super::fast_fixture::{self, FAST_FIXTURE_TIME, FastFixture};

pub const BUNDLE: &str = "local-worker-route-fixture";
/// The provider id a directive's `model.provider` names.
pub const PROVIDER_ID: &str = "local-route-fixture";
/// What every answer of the worker starts with.
pub const ANSWER_PREFIX: &str = "local route fixture answer";
const WORKER_REF: &str = "worker:local-worker-route-fixture/route";

fn source_directory_digest(files: &BTreeMap<String, Vec<u8>>) -> Result<String> {
    let entries = files
        .iter()
        .map(|(path, bytes)| ryeos_state::objects::SourceClosureFile {
            root: "source".to_owned(),
            path: path.clone(),
            blob_hash: lillux::sha256_hex(bytes),
            size: u64::try_from(bytes.len()).expect("fixture source length fits u64"),
            mode: ryeos_state::objects::SourceFileMode::ReadOnly,
        })
        .collect();
    ryeos_state::objects::SourceClosureManifest::new(
        vec![ryeos_state::objects::LogicalSourceRoot {
            id: "source".to_owned(),
        }],
        entries,
    )?
    .digest()
}

fn write_signed(path: &Path, body: &str, fixture: &FastFixture) -> Result<()> {
    std::fs::create_dir_all(path.parent().context("fixture file has no parent")?)?;
    std::fs::write(
        path,
        lillux::signature::sign_content_at(body, &fixture.publisher, "#", None, FAST_FIXTURE_TIME),
    )?;
    Ok(())
}

/// The worker: sends `ready`, then answers every `request` frame with one
/// `final` frame holding a fixed text that names this process and the
/// request's position in it, and answers `cancel` with an `error` frame.
const WORKER_SCRIPT: &str = r##"#!/usr/bin/python3
import json, os, struct
fd = int(os.environ['RYEOS_SESSION_FD'])
def read_exact(size):
    value = b''
    while len(value) < size:
        part = os.read(fd, size - len(value))
        if not part:
            raise SystemExit(0)
        value += part
    return value
def receive():
    return json.loads(read_exact(struct.unpack('>I', read_exact(4))[0]))
def send(kind, request_id, body):
    value = {'protocol':'ryeos.persistent-session','version':1,'kind':kind,'request_id':request_id,'body':body}
    raw = json.dumps(value, separators=(',', ':'), allow_nan=False).encode()
    framed = struct.pack('>I', len(raw)) + raw
    offset = 0
    while offset < len(framed):
        offset += os.write(fd, framed[offset:])
send('ready', None, None)
served = 0
while True:
    frame = receive()
    if frame['kind'] == 'request':
        served += 1
        digest = frame['body']['request_body_sha256']
        text = 'local route fixture answer from process %d request %d' % (os.getpid(), served)
        send('final', frame['request_id'], {
            'answer': {'message': {'role': 'assistant', 'parts': [{'type': 'text', 'text': text}]}, 'finish_reason': 'stop'},
            'usage': {'input_tokens': 1, 'output_tokens': 1, 'reasoning_tokens': None},
            'response_id': 'local-' + digest[:24],
        })
    elif frame['kind'] == 'cancel':
        send('error', frame['request_id'], {'message': 'cancelled'})
    else:
        raise SystemExit(4)
"##;

/// Plant the fixture bundle. Call it from the `plant` closure of a harness start, after the workflow
/// bundles are registered.
pub fn plant(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    let bundle_root = state_path.join(".ryeos/bundles").join(BUNDLE);
    fast_fixture::install_signed_bundle_binary(
        &bundle_root,
        "local-route-worker",
        WORKER_SCRIPT.as_bytes(),
        &fixture.publisher,
    )?;
    let source = BTreeMap::from([("baseline.conf".to_owned(), b"fixture=true\n".to_vec())]);
    let source_root = bundle_root.join(".ryeos/workers/local-worker-route-fixture/lib/portable");
    for (path, bytes) in &source {
        let destination = source_root.join(path);
        std::fs::create_dir_all(destination.parent().context("source path has no parent")?)?;
        std::fs::write(destination, bytes)?;
    }
    let worker_body = format!(
        r#"category: "local-worker-route-fixture"
version: "1.0.0"
executor_id: "@subprocess"
description: "A contract fixture worker that answers every request with one fixed text."
execution_protocol: protocol:ryeos/core/persistent_session
external_product_slots: []
supported_target:
  os: linux
  arch: x86_64
  resources: []
source:
  root: "lib/portable"
  entry: "baseline.conf"
  digest: "{}"
external_content: []
config:
  command: "bin:{BUNDLE}/local-route-worker"
  args: ["${{source.entry}}"]
  env:
    PATH: ""
    LANG: "C"
    LC_ALL: "C"
  timeout_secs: 0
"#,
        source_directory_digest(&source)?,
    );
    write_signed(
        &bundle_root.join(".ryeos/workers/local-worker-route-fixture/route.yaml"),
        &worker_body,
        fixture,
    )?;
    let provider_body = format!(
        r#"# Contract fixture only: a route that exercises the provider contract; it is not a model.
category: "ryeos-runtime/model-providers"
family: chat_completions
capabilities: {{seed: true, temperature: true}}
transport:
  kind: admitted_local_worker
  execute: {WORKER_REF}
  effect_class_ceiling: recorded
auth: {{}}
schemas:
  accounting: {{require_usage: true}}
  messages:
    role_map: {{user: user, assistant: assistant, system: system, tool: tool}}
    content_key: content
    system_message: {{mode: message_role}}
    tool_result:
      role: tool
      wrap_mode: direct
      block_template:
        tool_call_id: "{{tool_call_id}}"
        content: "{{content}}"
    tool_call_block_template:
      id: "{{id}}"
      type: function
      function:
        name: "{{name}}"
        arguments: "{{input_json}}"
  tools:
    template:
      type: function
      function:
        name: "{{name}}"
        description: "{{description}}"
        parameters: "{{schema}}"
  streaming:
    mode: delta_merge
    metadata:
      usage:
        path: usage
        input_tokens_path: input_tokens
        output_tokens_path: output_tokens
        reasoning_tokens_path: reasoning_tokens
        reasoning_included_in_output: true
        aggregation: latest_snapshot
        single_snapshot: true
      finish_reason_path: finish_reason
      response_id_path: response_id
  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
  reasoning:
    mode:
      path: enable_thinking
      values: {{enabled: true, disabled: false}}
body_template:
  model: "{{model}}"
  messages: "{{messages}}"
  tools: "{{tools}}"
  stream: "{{stream}}"
  stream_options:
    include_usage: true
body_extra:
  max_tokens: 256
pricing:
  explicitly_free: true
  input_per_million: "0"
  output_per_million: "0"
"#
    );
    write_signed(
        &bundle_root.join(format!(
            ".ryeos/config/ryeos-runtime/model-providers/{PROVIDER_ID}.yaml"
        )),
        &provider_body,
        fixture,
    )?;
    fast_fixture::register_fixture_bundle(state_path, BUNDLE, &bundle_root, fixture)
}

/// Plant a directive at `<project>/.ryeos/directives/<rel>.md` that names the
/// fixture route and asks for one turn.
pub fn plant_directive(project: &Path, rel: &str, fixture: &FastFixture) -> Result<PathBuf> {
    let path = project.join(format!(".ryeos/directives/{rel}.md"));
    std::fs::create_dir_all(path.parent().context("directive has no parent")?)?;
    let stem = Path::new(rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .context("directive has no name")?;
    let body = format!(
        r#"---
name: {stem}
category: ""
description: "Runs one turn through the local worker route fixture."
model:
  provider: {PROVIDER_ID}
  name: fixture
  context_window: 2048
  reasoning:
    mode: disabled
effects: recorded
limits:
  turns: 1
  tokens: 512
  spend_usd: "0.01"
continuation: false
---
Say anything.
"#
    );
    std::fs::write(
        &path,
        lillux::signature::sign_content_at(
            &body,
            &fixture.publisher,
            "<!--",
            Some("-->"),
            FAST_FIXTURE_TIME,
        ),
    )?;
    Ok(path)
}

/// The signed provider record names this worker: checked from the record.
pub fn assert_transport(state_path: &Path) -> Result<()> {
    let path = state_path.join(".ryeos/bundles").join(BUNDLE).join(format!(
        ".ryeos/config/ryeos-runtime/model-providers/{PROVIDER_ID}.yaml"
    ));
    let signed = std::fs::read_to_string(&path)?;
    let record: Value = serde_yaml::from_str(&lillux::signature::strip_signature_lines(&signed))?;
    ensure!(
        record.pointer("/transport/kind") == Some(&json!("admitted_local_worker")),
        "the fixture provider record does not name an admitted local worker"
    );
    Ok(())
}
